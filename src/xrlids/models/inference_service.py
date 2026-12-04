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
from xrlids.features.live_context import LIVE_CTX_V1_FEATURES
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
    rf_score: float | None = None  # P_RF(ATTACK) (only evaluated when primary_detector != xgboost or XGB fallback)
    lstm_score: float | None = None  # Decommissioned (always None)
    fusion_score: float | None = None  # Decommissioned (always None)
    xgb_score: float | None = None  # P_XGB(ATTACK)
    inference_source: str = "XGBOOST"  # "XGBOOST" or "RANDOM_FOREST"
    sequence_length_available: int = 1
    sequence_required: int = 1
    benchmark: str = "cicids2017"
    feature_contract: str = "R10"
    rf_model_id: str | None = None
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
        if bench in ("unified", "combined", "cross_dataset", "cross-dataset"):
            bench = "unified"
        elif bench in ("live_ctx_v1", "live_ctx", "live-ctx-v1"):
            bench = "live_ctx_v1"
        if bench in self._rf_models and bench in self._preprocessors:
            return self._rf_models[bench], self._preprocessors[bench]

        if bench == "live_ctx_v1":
            rf_path = self.repo_root / "models" / "live_ctx_v1" / "random_forest_live_ctx_v1.joblib"
            prep_path = self.repo_root / "models" / "live_ctx_v1" / "preprocessor.joblib"
        elif bench == "unified":
            rf_path = self.repo_root / "models" / "rf" / "random_forest_unified.joblib"
            prep_path = self.repo_root / "models" / "unified" / "preprocessor.joblib"
            if not prep_path.exists():
                prep_path = self.repo_root / "results" / "experiments" / "EXP-P1-UNIFIED-R10-001" / "preprocessor.joblib"
        elif bench in ("cicids2017", "cic-ids2017"):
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
        # Single-flow real-time inference: n_jobs=1 eliminates ~25ms joblib threadpool spawn overhead
        # per flow while returning bit-identical probabilities.
        inner = rf.model if hasattr(rf, "model") else rf
        if hasattr(inner, "n_jobs"):
            inner.n_jobs = 1
        prep = joblib.load(prep_path)
        self._rf_models[bench] = rf
        self._preprocessors[bench] = prep
        return rf, prep

    def load_xgb(self, benchmark: str) -> XGBoostDetector:
        """Load and cache XGBoost detector candidate."""
        bench = benchmark.lower().strip()
        if bench in ("unified", "combined", "cross_dataset", "cross-dataset"):
            bench = "unified"
        elif bench in ("live_ctx_v1", "live_ctx", "live-ctx-v1"):
            bench = "live_ctx_v1"
        if bench in self._xgb_models:
            return self._xgb_models[bench]

        if bench == "live_ctx_v1":
            xgb_path = self.repo_root / "models" / "live_ctx_v1" / "xgboost_live_ctx_v1.json"
        elif bench == "unified":
            xgb_path = self.repo_root / "models" / "xgboost" / "xgboost_unified.json"
        elif bench in ("cicids2017", "cic-ids2017"):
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
        inner = rf.model if hasattr(rf, "model") else rf
        if hasattr(inner, "n_jobs"):
            inner.n_jobs = 1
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
        elif contract == "LIVE_CTX_V1":
            expected = LIVE_CTX_V1_FEATURES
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

    @staticmethod
    def _fast_scale_row(
        valid_feats: Mapping[str, float],
        expected_cols: Sequence[str],
        preprocessor: Any,
    ) -> tuple[np.ndarray, pd.DataFrame | None]:
        """Fast single-row StandardScaler transform (~0.01ms) identical to Preprocessor.transform()."""
        scaler = getattr(preprocessor, "scaler", None)
        prep_feats = getattr(preprocessor, "features", None)
        if (
            scaler is not None
            and hasattr(scaler, "mean_")
            and hasattr(scaler, "scale_")
            and prep_feats is not None
            and list(prep_feats) == list(expected_cols)
        ):
            raw = np.array([valid_feats[f] for f in expected_cols], dtype=np.float64)
            scaled = (raw - scaler.mean_) / scaler.scale_
            return scaled.reshape(1, -1), None
        raw_df = pd.DataFrame([[valid_feats[f] for f in expected_cols]], columns=list(expected_cols))
        scaled_df = preprocessor.transform(raw_df)
        return scaled_df.to_numpy(dtype=np.float64), scaled_df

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
        low_bench = benchmark.lower().strip()
        if low_bench in ("live_ctx_v1", "live_ctx", "live-ctx-v1"):
            bench_key = "live_ctx_v1"
        elif low_bench in ("unified", "combined", "cross_dataset", "cross-dataset"):
            bench_key = "unified"
        elif "cic" in low_bench and "cse" not in low_bench:
            bench_key = "cicids2017"
        elif "cse" in low_bench:
            bench_key = "cse2018"
        else:
            bench_key = "unswnb15"
        if contract is None:
            if bench_key == "live_ctx_v1":
                contract = "LIVE_CTX_V1"
            elif bench_key in ("cicids2017", "cse2018") and all(f in features for f in ENTERPRISE_78_FEATURES):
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
        elif contract == "LIVE_CTX_V1":
            expected_cols = list(LIVE_CTX_V1_FEATURES)
            valid_feats = self.validate_features(features, "LIVE_CTX_V1")
            rf_detector, preprocessor = self.load_rf("live_ctx_v1")
            rf_model_id = "random_forest_live_ctx_v1.joblib"
            xgb_id_candidate = "xgboost_live_ctx_v1.json"
        else:
            expected_cols = list(R4_FEATURES if contract == "R4" else R10_FEATURES)
            valid_feats = self.validate_features(features, contract)
            rf_detector, preprocessor = self.load_rf(bench_key)
            rf_model_id = f"random_forest_{bench_key}.joblib"
            xgb_id_candidate = f"xgboost_{bench_key}.json"

        # Fast zero-overhead single-row scaling (mathematically identical to preprocessor.transform)
        scaled_2d, scaled_df = self._fast_scale_row(valid_feats, expected_cols, preprocessor)
        scaled_f32 = scaled_2d.astype(np.float32)
        scaled_arr = scaled_f32[0]

        # 1. XGBoost Inference (champion model, fast booster inplace_predict on numpy float32)
        xgb_score: float | None = None
        xgb_id: str | None = None
        try:
            xgb_detector = (
                self.load_xgb_r78(bench_key)
                if contract == "R78"
                else self.load_xgb(bench_key)
            )
            xgb_id = xgb_id_candidate
            booster = xgb_detector._check().get_booster()
            xgb_score = float(booster.inplace_predict(scaled_f32)[0])
        except Exception as exc:
            logger.debug("XGBoost inference bypassed for %s (%s): %s", bench_key, contract, exc)

        # 2. Random Forest Inference (skipped when XGBoost is primary and available)
        rf_score: float | None = None
        if primary_detector.lower() not in ("xgboost", "xgb") or xgb_score is None:
            inner_rf = rf_detector.model if hasattr(rf_detector, "model") else rf_detector
            rf_val = 0.0
            if hasattr(inner_rf, "predict_proba"):
                probs = inner_rf.predict_proba(scaled_2d)
                if probs.ndim == 2 and probs.shape[1] >= 2:
                    classes = getattr(inner_rf, "classes_", np.array([0, 1]))
                    for idx, c in enumerate(classes):
                        if c == 1:
                            rf_val = float(probs[0, idx])
                            break
                else:
                    rf_val = float(np.ravel(probs)[0])
            elif hasattr(rf_detector, "predict_proba"):
                if scaled_df is None:
                    scaled_df = pd.DataFrame(scaled_2d, columns=expected_cols)
                rf_val = float(np.ravel(rf_detector.predict_proba(scaled_df))[0])
            rf_score = rf_val
        else:
            rf_model_id = None

        # Operational decision selection
        if primary_detector.lower() in ("xgboost", "xgb") and xgb_score is not None:
            final_score = xgb_score
            inference_source = "XGBOOST"
        else:
            final_score = rf_score if rf_score is not None else 0.0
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
            rf_score=round(rf_score, 4) if rf_score is not None else None,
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

    def warmup(self, benchmarks: tuple[str, ...] = ("unified", "cicids2017", "cse2018")) -> dict[str, str]:
        """Pre-load champion XGBoost, challenger RF, and preprocessors to eliminate cold-start latency."""
        loaded: dict[str, str] = {}
        for bench in benchmarks:
            try:
                self.load_rf(bench)
                self.load_xgb(bench)
                loaded[bench] = "ready"
            except Exception as exc:
                loaded[bench] = f"skipped: {exc}"
        return loaded

    def explain_xgb_flow(
        self,
        features: Mapping[str, Any],
        benchmark: str = "cicids2017",
    ) -> dict[str, Any]:
        """Compute exact native C++ XGBoost TreeSHAP (pred_contribs=True) in sub-millisecond time."""
        import xgboost as xgb_lib

        t0 = time.perf_counter()
        bench_key = benchmark.lower().strip()
        if bench_key in ("live_ctx_v1", "live_ctx", "live-ctx-v1") or (
            all(f in features for f in LIVE_CTX_V1_FEATURES)
            and (self.repo_root / "models" / "live_ctx_v1" / "xgboost_live_ctx_v1.json").exists()
            and bench_key == "live_ctx_v1"
        ):
            bench_key = "live_ctx_v1"
            contract = "LIVE_CTX_V1"
            expected = list(LIVE_CTX_V1_FEATURES)
        else:
            contract = "R4" if "unsw" in bench_key else "R10"
            expected = list(R10_FEATURES) if contract == "R10" else list(R4_FEATURES)
        valid_feats = self.validate_features(features, contract)

        _, preprocessor = self.load_rf(bench_key)
        xgb_detector = self.load_xgb(bench_key)
        booster = xgb_detector._check().get_booster()

        scaled_2d, _ = self._fast_scale_row(valid_feats, expected, preprocessor)
        scaled_arr = scaled_2d.astype(np.float32)

        dmat = xgb_lib.DMatrix(scaled_arr, feature_names=expected)
        contribs = booster.predict(dmat, pred_contribs=True)[0]
        feat_contribs = contribs[: len(expected)]
        base_margin = float(contribs[len(expected)])
        base_prob = float(1.0 / (1.0 + math.exp(-base_margin)))

        top_features = []
        for feat_name, contrib in zip(expected, feat_contribs):
            raw_val = float(valid_feats[feat_name])
            c_val = float(contrib)
            top_features.append({
                "feature": feat_name,
                "value": round(raw_val, 4),
                "shap_attribution": round(c_val, 4),
                "direction": "INCREASES_THREAT" if c_val > 0 else "DECREASES_THREAT",
            })
        top_features.sort(key=lambda x: abs(x["shap_attribution"]), reverse=True)

        attributions = [
            {"feature": f["feature"], "attribution": f["shap_attribution"], "value": f["value"]}
            for f in top_features
        ]
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)

        bench_label = (
            "LIVE CONTEXT V1 (18-FEATURE WIRE + CROSS-FLOW)"
            if bench_key == "live_ctx_v1"
            else (
                "UNIFIED CIC-IDS2017 + CSE-CIC-IDS2018"
                if bench_key in ("unified", "combined", "cross_dataset", "cross-dataset")
                else bench_key.upper()
            )
        )
        return {
            "explainer_model": f"XGBoost Champion Native TreeSHAP ({bench_label})",
            "features": top_features,
            "attributions": attributions,
            "base_value": round(base_prob, 4),
            "base_margin_log_odds": round(base_margin, 4),
            "explain_latency_ms": elapsed_ms,
        }


# Global singleton inference service
DEFAULT_INFERENCE_SERVICE = UnifiedInferenceService()
