"""Unified Model Inference Service for XRL-IDARS.

Integrates production tabular detectors:
1. Random Forest (single-flow baseline detector on R10/R4).
2. XGBoost (single-flow champion detector with sub-millisecond line-rate latency).

Note: LSTM and score-level fusion have been decommissioned due to empirical dataset
ineligibility and lack of genuine temporal dynamics in tabular CSV exports.
"""

from __future__ import annotations

import logging
import math
import time
from collections import defaultdict, deque
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Mapping

import joblib
import numpy as np
import pandas as pd

from xrlids.features.definitions import R4_FEATURES, R10_FEATURES
from xrlids.features.enterprise_79col import ENTERPRISE_78_FEATURES
from xrlids.models.xgboost_detector import XGBoostDetector
from xrlids.preprocessing.pipeline import Preprocessor

logger = logging.getLogger("xrlids.models.inference_service")

REPO_ROOT = Path(__file__).resolve().parents[3]


@dataclass
class UnifiedInferenceResult:
    """Structured result containing RF and XGBoost outputs with latency and provenance."""

    prediction: int  # 0 = Benign, 1 = Attack
    prediction_label: str  # "BENIGN" or "ATTACK"
    attack_score: float  # Operational attack probability used for decision
    rf_score: float  # P_RF(ATTACK)
    lstm_score: float | None = None  # Decommissioned (always None)
    fusion_score: float | None = None  # Decommissioned (always None)
    xgb_score: float | None = None  # P_XGB(ATTACK)
    inference_source: str = "XGBOOST"  # "XGBOOST" or "RANDOM_FOREST"
    sequence_length_available: int = 1
    sequence_required: int = 1
    benchmark: str = "cicids2017"
    feature_contract: str = "R10"
    rf_model_id: str = "random_forest_cicids2017.joblib"
    lstm_model_id: str | None = None
    xgb_model_id: str | None = None
    latency_ms: float = 0.0
    features_validated: dict[str, float] | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class SequenceBufferManager:
    """Maintains isolated sliding-window flow history per session or host key."""

    def __init__(self, seq_len: int = 5, max_sessions: int = 10000) -> None:
        self.seq_len = seq_len
        self.max_sessions = max_sessions
        self._buffers: dict[str, deque[np.ndarray]] = defaultdict(lambda: deque(maxlen=self.seq_len))

    def add_flow_vector(self, session_key: str, scaled_vector: np.ndarray) -> tuple[np.ndarray | None, int]:
        """Add flow vector to session buffer.

        Returns (sequence_array, current_length).
        If current_length == seq_len, sequence_array has shape (1, T, F).
        Otherwise sequence_array is None.
        """
        buf = self._buffers[session_key]
        buf.append(scaled_vector)
        curr_len = len(buf)

        if curr_len == self.seq_len:
            seq = np.stack(list(buf), axis=0)[np.newaxis, ...]
            return seq, curr_len
        return None, curr_len

    def clear(self) -> None:
        self._buffers.clear()


class UnifiedInferenceService:
    """Thread-safe unified inference service combining Random Forest and XGBoost."""

    def __init__(self, repo_root: Path | None = None) -> None:
        self.repo_root = repo_root or REPO_ROOT
        self._rf_models: dict[str, Any] = {}
        self._xgb_models: dict[str, XGBoostDetector] = {}
        self._preprocessors: dict[str, Any] = {}
        self._seq_managers: dict[str, SequenceBufferManager] = defaultdict(lambda: SequenceBufferManager(seq_len=5))

    def load_rf(self, benchmark: str) -> tuple[Any, Any]:
        """Load and cache Random Forest model and matching preprocessor."""
        bench = benchmark.lower().strip()
        if bench in self._rf_models and bench in self._preprocessors:
            return self._rf_models[bench], self._preprocessors[bench]

        if bench in ("cicids2017", "cic-ids2017"):
            rf_path = self.repo_root / "models" / "rf" / "random_forest_cicids2017.joblib"
            prep_path = self.repo_root / "results" / "experiments" / "EXP-P1-CIC2017-R10-001" / "preprocessor.joblib"
        elif bench in ("cse2018", "cse_cic_ids2018"):
            rf_path = self.repo_root / "models" / "rf" / "random_forest_cse2018.joblib"
            prep_path = self.repo_root / "results" / "experiments" / "EXP-P1-CSE2018-R10-MULTI-001" / "preprocessor.joblib"
        elif bench in ("unswnb15", "unsw_nb15"):
            rf_path = self.repo_root / "models" / "rf" / "random_forest_unswnb15.joblib"
            prep_path = self.repo_root / "results" / "experiments" / "EXP-P1-UNSWNB15-R10-MULTI-001" / "preprocessor.joblib"
        else:
            raise ValueError(f"Unsupported benchmark for RF: '{benchmark}'")

        rf = joblib.load(rf_path)
        prep = joblib.load(prep_path)
        self._rf_models[bench] = rf
        self._preprocessors[bench] = prep
        return rf, prep

    def load_xgb(self, benchmark: str) -> XGBoostDetector:
        """Load and cache XGBoost detector candidate."""
        bench = benchmark.lower().strip()
        if bench in self._xgb_models:
            return self._xgb_models[bench]

        if bench in ("cicids2017", "cic-ids2017"):
            xgb_path = self.repo_root / "models" / "xgboost" / "xgboost_cicids2017.json"
        elif bench in ("cse2018", "cse_cic_ids2018"):
            xgb_path = self.repo_root / "models" / "xgboost" / "xgboost_cse2018.json"
        elif bench in ("unswnb15", "unsw_nb15"):
            xgb_path = self.repo_root / "models" / "xgboost" / "xgboost_unswnb15.json"
        else:
            raise ValueError(f"Unsupported benchmark for XGBoost: '{benchmark}'")

        detector = XGBoostDetector.load(xgb_path)
        self._xgb_models[bench] = detector
        return detector

    def load_rf_r78(self, benchmark: str) -> tuple[Any, Any]:
        """Load and cache Enterprise 79-column (R78) Random Forest challenger and preprocessor."""
        bench = benchmark.lower().strip()
        ds_key = "cse_cic_ids2018" if "cse" in bench or "2018" in bench else "cicids2017"
        cache_key = f"{ds_key}_r78"
        if cache_key in self._rf_models and cache_key in self._preprocessors:
            return self._rf_models[cache_key], self._preprocessors[cache_key]

        rf_path = self.repo_root / "models" / "rf" / f"random_forest_{ds_key}_r78.joblib"
        prep_dir = self.repo_root / "results" / "feature_sweep" / ds_key / "r78"
        rf = joblib.load(rf_path)
        prep = Preprocessor.load(prep_dir)
        self._rf_models[cache_key] = rf
        self._preprocessors[cache_key] = prep
        return rf, prep

    def load_xgb_r78(self, benchmark: str) -> XGBoostDetector:
        """Load and cache Enterprise 79-column (R78) XGBoost champion."""
        bench = benchmark.lower().strip()
        ds_key = "cse_cic_ids2018" if "cse" in bench or "2018" in bench else "cicids2017"
        cache_key = f"{ds_key}_r78"
        if cache_key in self._xgb_models:
            return self._xgb_models[cache_key]

        xgb_path = self.repo_root / "models" / "xgboost" / f"xgboost_{ds_key}_r78.json"
        detector = XGBoostDetector.load(xgb_path)
        self._xgb_models[cache_key] = detector
        return detector

    def validate_features(self, features: Mapping[str, Any], contract: str) -> dict[str, float]:
        """Validate feature presence, numerical validity, rejecting NaN/inf."""
        if contract == "R78":
            expected = ENTERPRISE_78_FEATURES
        elif contract == "R10":
            expected = R10_FEATURES
        else:
            expected = R4_FEATURES
        missing = [f for f in expected if f not in features or features[f] is None]
        if missing:
            raise ValueError(f"Missing required features for contract {contract}: {missing}")

        cleaned = {}
        for f in expected:
            val = float(features[f])
            if math.isnan(val) or math.isinf(val):
                raise ValueError(f"Feature '{f}' has invalid value: {val}")
            cleaned[f] = val
        return cleaned

    def infer(
        self,
        features: Mapping[str, Any],
        session_key: str = "default_session",
        benchmark: str = "cicids2017",
        threshold: float = 0.50,
        enable_lstm_fusion: bool = False,
        primary_detector: str = "xgboost",
        contract: str | None = None,
    ) -> UnifiedInferenceResult:
        """Perform single-flow tabular inference using XGBoost (champion) or RF (challenger)."""
        t0 = time.perf_counter()
        bench_key = "cicids2017" if "cic" in benchmark.lower() and "cse" not in benchmark.lower() else (
            "cse2018" if "cse" in benchmark.lower() else "unswnb15"
        )
        if contract is None:
            if bench_key in ("cicids2017", "cse2018") and all(f in features for f in ENTERPRISE_78_FEATURES):
                contract = "R78"
            else:
                contract = "R4" if bench_key == "unswnb15" else "R10"

        if contract == "R78":
            expected_cols = list(ENTERPRISE_78_FEATURES)
            valid_feats = self.validate_features(features, "R78")
            rf_detector, preprocessor = self.load_rf_r78(bench_key)
            ds_key = "cse_cic_ids2018" if bench_key == "cse2018" else "cicids2017"
            rf_model_id = f"random_forest_{ds_key}_r78.joblib"
            xgb_id_candidate = f"xgboost_{ds_key}_r78.json"
        else:
            expected_cols = list(R4_FEATURES if contract == "R4" else R10_FEATURES)
            valid_feats = self.validate_features(features, contract)
            rf_detector, preprocessor = self.load_rf(bench_key)
            rf_model_id = f"random_forest_{bench_key}.joblib"
            xgb_id_candidate = f"xgboost_{bench_key}.json"

        # Build single-row DataFrame and scale
        raw_df = pd.DataFrame([[valid_feats[f] for f in expected_cols]], columns=expected_cols)
        scaled_df = preprocessor.transform(raw_df)
        scaled_arr = scaled_df.to_numpy(dtype=np.float32)[0]

        # 1. Random Forest Inference
        inner_rf = rf_detector.model if hasattr(rf_detector, "model") else rf_detector
        rf_score = 0.0
        if hasattr(inner_rf, "predict_proba"):
            probs = inner_rf.predict_proba(scaled_df.to_numpy(dtype=float))
            if probs.ndim == 2 and probs.shape[1] >= 2:
                classes = getattr(inner_rf, "classes_", np.array([0, 1]))
                for idx, c in enumerate(classes):
                    if c == 1:
                        rf_score = float(probs[0, idx])
                        break
            else:
                rf_score = float(np.ravel(probs)[0])
        elif hasattr(rf_detector, "predict_proba"):
            rf_score = float(np.ravel(rf_detector.predict_proba(scaled_df))[0])

        # 2. XGBoost Inference (if available on disk)
        xgb_score: float | None = None
        xgb_id: str | None = None
        try:
            xgb_detector = (
                self.load_xgb_r78(bench_key)
                if contract == "R78"
                else self.load_xgb(bench_key)
            )
            xgb_id = xgb_id_candidate
            xgb_score = float(xgb_detector.predict_proba(scaled_df)[0])
        except Exception as exc:
            logger.debug("XGBoost inference bypassed for %s (%s): %s", bench_key, contract, exc)

        # Operational decision selection
        if primary_detector.lower() in ("xgboost", "xgb") and xgb_score is not None:
            final_score = xgb_score
            inference_source = "XGBOOST"
        else:
            final_score = rf_score
            inference_source = "RANDOM_FOREST"

        pred_class = 1 if final_score >= threshold else 0
        pred_label = "ATTACK" if pred_class == 1 else "BENIGN"

        # Buffer tracking for session continuity (if monitored)
        seq_mgr = self._seq_managers[f"{bench_key}_{contract}"]
        _, seq_available = seq_mgr.add_flow_vector(session_key, scaled_arr)

        t1 = time.perf_counter()
        latency_ms = round((t1 - t0) * 1000.0, 3)

        return UnifiedInferenceResult(
            prediction=pred_class,
            prediction_label=pred_label,
            attack_score=round(final_score, 4),
            rf_score=round(rf_score, 4),
            lstm_score=None,
            fusion_score=None,
            xgb_score=round(xgb_score, 4) if xgb_score is not None else None,
            inference_source=inference_source,
            sequence_length_available=seq_available,
            sequence_required=1,
            benchmark=bench_key,
            feature_contract=contract,
            rf_model_id=rf_model_id,
            lstm_model_id=None,
            xgb_model_id=xgb_id,
            latency_ms=latency_ms,
            features_validated=valid_feats,
        )


# Global singleton inference service
DEFAULT_INFERENCE_SERVICE = UnifiedInferenceService()
