"""Central Model Manager for XRL-IDARS (Phase 5).

Loads registered champion models (Random Forest or XGBoost) alongside train-fitted
preprocessors, validates feature schemas, and executes high-performance flow inference.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
import json
from pathlib import Path
import time
from typing import Any, Mapping

import numpy as np
import pandas as pd

from xrlids.features.definitions import R10_FEATURES
from xrlids.features.enterprise_79col import ENTERPRISE_78_FEATURES
from xrlids.features.validator import FeatureSchemaValidator, FeatureValidationError
from xrlids.models.multiclass_detector import MulticlassAttackClassifier
try:
    from xrlids.models.xgboost_detector import XGBoostDetector
    XGBOOST_AVAILABLE = True
except ImportError:
    XGBOOST_AVAILABLE = False
from xrlids.preprocessing.pipeline import Preprocessor
from xrlids.utils.logging_utils import get_logger

logger = get_logger(__name__)

REPO_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_REGISTRY_PATH = REPO_ROOT / "models" / "registry" / "champion_registry.json"


@dataclass
class FlowInferenceResult:
    """Standardized inference output for an individual network flow."""

    flow_id: str
    prediction: int  # 0 = Benign, 1 = Attack
    prediction_label: str  # "BENIGN" or "ATTACK"
    attack_score: float  # Continuous score P(ATTACK) in [0.0, 1.0]
    raw_probabilities: dict[str, float]
    model_name: str
    model_type: str  # "rf" or "xgboost"
    feature_contract: str  # "R10"
    features_validated: dict[str, float]
    inference_time_ms: float
    decision_threshold: float = 0.50
    attack_family: str | None = None
    attack_family_confidence: float = 0.0
    family_probabilities: dict[str, float] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class ModelManager:
    """Manages active ML detectors and execution of verified flow inference."""

    def __init__(
        self,
        registry_path: Path | str | None = None,
        repo_root: Path | str | None = None,
        force_model_type: str | None = None,
        feature_contract: str = "R10",
        dataset: str = "cicids2017",
    ) -> None:
        self.repo_root = Path(repo_root or REPO_ROOT)
        self.registry_path = Path(registry_path or DEFAULT_REGISTRY_PATH)
        self.force_model_type = force_model_type
        self.feature_contract = feature_contract.upper()
        self.dataset = dataset.lower()

        self.validator = (
            FeatureSchemaValidator("R10")
            if self.feature_contract == "R10"
            else None
        )
        self.champion_metadata: dict[str, Any] = {}
        self.model: Any = None
        self.preprocessor: Preprocessor | None = None
        self.model_name: str = "Unknown"
        self.model_type: str = "xgboost"
        self.decision_threshold: float = 0.50

        self._load_champion_and_preprocessor()

    def _load_champion_and_preprocessor(self) -> None:
        """Load champion configuration and instantiate model and preprocessor."""
        if self.registry_path.exists():
            try:
                registry = json.loads(self.registry_path.read_text(encoding="utf-8"))
                self.champion_metadata = registry.get("champion", registry)
            except Exception as e:
                logger.warning("Could not read champion registry from %s: %s", self.registry_path, e)

        default_type = self.champion_metadata.get("model_type", "xgboost")
        model_type = (self.force_model_type or default_type or "xgboost").lower()
        if model_type in ("xgb", "xgboost"):
            model_type = "xgboost"
        elif model_type in ("rf", "random_forest"):
            model_type = "rf"
        self.model_type = model_type
        self.decision_threshold = float(self.champion_metadata.get("decision_threshold", 0.50))

        # 1. Load Preprocessor
        if self.feature_contract == "R78":
            ds_key = "cse_cic_ids2018" if "2018" in self.dataset else "cicids2017"
            preproc_rel = f"results/feature_sweep/{ds_key}/r78"
        else:
            preproc_rel = self.champion_metadata.get(
                "preprocessor_path",
                "results/experiments/EXP-P1-CIC2017-R10-001/preprocessor.joblib",
            )
        preproc_path = self.repo_root / preproc_rel
        if preproc_path.is_dir() and (preproc_path / "preprocessor.joblib").is_file():
            self.preprocessor = Preprocessor.load(preproc_path)
        elif preproc_path.is_file():
            self.preprocessor = Preprocessor.load(preproc_path.parent)
        elif (preproc_path.parent / "preprocessor.joblib").is_file():
            self.preprocessor = Preprocessor.load(preproc_path.parent)
        else:
            logger.warning("Preprocessor not found at %s; unscaled inference will be used", preproc_path)

        # 2. Load Model
        if model_type == "xgboost" and XGBOOST_AVAILABLE:
            if self.feature_contract == "R78":
                ds_key = "cse_cic_ids2018" if "2018" in self.dataset else "cicids2017"
                xgb_rel = f"models/xgboost/xgboost_{ds_key}_r78.json"
            else:
                cand_rel = self.champion_metadata.get(
                    "xgb_model_path",
                    self.champion_metadata.get("model_path", "models/xgboost/xgboost_cicids2017.json"),
                )
                xgb_rel = (
                    cand_rel
                    if str(cand_rel).endswith(".json")
                    else "models/xgboost/xgboost_cicids2017.json"
                )
            xgb_path = self.repo_root / xgb_rel
            if not xgb_path.exists():
                xgb_path = self.repo_root / "models" / "xgboost" / "xgboost_cicids2017.json"
            self.model = XGBoostDetector.load(xgb_path)
            self.model_name = (
                f"XGBoost Enterprise 79-Column Champion ({self.dataset.upper()})"
                if self.feature_contract == "R78"
                else "XGBoost Production Champion Detector"
            )
            self.model_type = "xgboost"
        else:
            if self.feature_contract == "R78":
                ds_key = "cse_cic_ids2018" if "2018" in self.dataset else "cicids2017"
                rf_rel = f"models/rf/random_forest_{ds_key}_r78.joblib"
            else:
                cand_rel = self.champion_metadata.get(
                    "rf_model_path",
                    self.champion_metadata.get("model_path", "models/rf/random_forest_cicids2017.joblib"),
                )
                rf_rel = (
                    cand_rel
                    if str(cand_rel).endswith(".joblib")
                    else "models/rf/random_forest_cicids2017.joblib"
                )
            rf_path = self.repo_root / rf_rel
            if not rf_path.exists():
                rf_path = self.repo_root / "models" / "rf" / "random_forest_cicids2017.joblib"
            import joblib
            self.model = joblib.load(rf_path)
            self.model_name = (
                f"Random Forest Enterprise 79-Column Challenger ({self.dataset.upper()})"
                if self.feature_contract == "R78"
                else "Random Forest Challenger Detector"
            )
            self.model_type = "rf"

        # 3. Load Multiclass Attack Classifier if available
        self.multiclass_classifier: MulticlassAttackClassifier | None = None
        mc_path = self.repo_root / "models" / "multiclass" / "multiclass_rf_champion.joblib"
        if mc_path.is_file():
            try:
                self.multiclass_classifier = MulticlassAttackClassifier.load(mc_path)
                logger.info("Loaded MulticlassAttackClassifier from %s", mc_path)
            except Exception as e:
                logger.warning("Could not load multiclass classifier from %s: %s", mc_path, e)

        logger.info("ModelManager initialized with model '%s' (%s, %s)", self.model_name, self.model_type, self.feature_contract)

    @property
    def features(self) -> list[str]:
        """Expected feature column names for the model."""
        if self.feature_contract == "R78":
            return list(ENTERPRISE_78_FEATURES)
        return list(R10_FEATURES)

    def predict_flow(
        self,
        features: Mapping[str, Any],
        flow_id: str | None = None,
    ) -> FlowInferenceResult:
        """Run single-flow inference under strict contract validation."""
        t0 = time.perf_counter()

        # 1. Validate Schema
        expected_cols = self.features
        if self.validator is not None:
            valid_res = self.validator.validate(dict(features))
            row_df = valid_res.dataframe[expected_cols]
        else:
            row_dict = {col: float(features.get(col, 0.0)) for col in expected_cols}
            row_df = pd.DataFrame([row_dict], columns=expected_cols)
        feat_dict = dict(row_df.iloc[0])

        # 3. Transform via fitted Preprocessor
        if self.preprocessor is not None:
            transformed_df = self.preprocessor.transform(row_df)
        else:
            transformed_df = row_df

        # 4. Predict Attack Probability
        score_arr = self.model.predict_proba(transformed_df)
        if score_arr.ndim == 2 and score_arr.shape[1] >= 2:
            attack_score = float(score_arr[0, 1])
        else:
            attack_score = float(np.ravel(score_arr)[0])
        pred_label = 1 if attack_score >= self.decision_threshold else 0
        label_str = "ATTACK" if pred_label == 1 else "BENIGN"

        # 5. Multiclass Attack Family Attribution
        attack_family: str | None = None
        attack_family_confidence = 0.0
        family_probabilities: dict[str, float] = {}

        if self.multiclass_classifier is not None and all(k in feat_dict for k in R10_FEATURES):
            r10_sub = {k: feat_dict[k] for k in R10_FEATURES}
            mc_res = self.multiclass_classifier.predict_family(r10_sub)
            family_probabilities = mc_res.family_probabilities
            if pred_label == 1 or attack_score >= self.decision_threshold:
                attack_family = mc_res.predicted_family
                attack_family_confidence = mc_res.confidence
            else:
                attack_family = "BENIGN"
                attack_family_confidence = family_probabilities.get("BENIGN", 1.0 - attack_score)

        t1 = time.perf_counter()
        infer_time_ms = (t1 - t0) * 1000.0

        return FlowInferenceResult(
            flow_id=flow_id or f"flow-{int(time.time()*1000)}",
            prediction=pred_label,
            prediction_label=label_str,
            attack_score=attack_score,
            raw_probabilities={
                "BENIGN": 1.0 - attack_score,
                "ATTACK": attack_score,
            },
            model_name=self.model_name,
            model_type=self.model_type,
            feature_contract=self.feature_contract,
            features_validated=feat_dict,
            inference_time_ms=infer_time_ms,
            decision_threshold=self.decision_threshold,
            attack_family=attack_family,
            attack_family_confidence=attack_family_confidence,
            family_probabilities=family_probabilities,
        )

    def predict_batch(self, features_df: pd.DataFrame) -> np.ndarray:
        """Predict continuous attack probabilities across a batch of flows."""
        expected_cols = self.features
        if self.validator is not None:
            valid_res = self.validator.validate(features_df)
            df_clean = valid_res.dataframe[expected_cols]
        else:
            df_clean = features_df[expected_cols].astype(float)
        if self.preprocessor is not None:
            df_trans = self.preprocessor.transform(df_clean)
        else:
            df_trans = df_clean
        probs = self.model.predict_proba(df_trans)
        if probs.ndim == 2 and probs.shape[1] >= 2:
            return probs[:, 1]
        return np.ravel(probs)
