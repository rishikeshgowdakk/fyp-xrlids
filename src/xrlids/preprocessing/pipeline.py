"""Preprocessing pipeline (build spec sections 13, 22; scientific RULE 6).

The scaler is fit on TRAINING DATA ONLY and then applied unchanged to validation, test
and (later) live data. Fitting on all data is a leakage bug and is impossible here by
construction: :meth:`Preprocessor.fit` accepts only the training matrix.

Artifacts record feature list, feature order, scaler type, fitted dataset, training
population size, version, hash, timestamp and Git commit, so a model can never be loaded
without knowing exactly how its inputs were transformed.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Sequence

import joblib
import numpy as np
import pandas as pd
from sklearn.preprocessing import StandardScaler

from xrlids.artifacts.metadata import ArtifactMetadata
from xrlids.utils.env import git_commit
from xrlids.utils.hashing import dict_hash, feature_schema_hash

PREPROCESSOR_VERSION = "1.0.0"


class PreprocessingError(ValueError):
    """Raised on schema mismatch or invalid fitted state."""


@dataclass
class Preprocessor:
    """Impute (train medians) -> scale (train statistics), with frozen feature order."""

    features: list[str]
    dataset: str
    missing_policy: str = "median_train"
    scaler_type: str = "StandardScaler"

    scaler: StandardScaler | None = field(default=None, repr=False)
    medians: pd.Series | None = field(default=None, repr=False)
    n_train_rows: int = 0
    fitted_at: str | None = None
    git_commit_sha: str | None = None
    feature_schema_hash_: str | None = None
    version: str = PREPROCESSOR_VERSION

    # ------------------------------------------------------------------- fitting
    def fit(self, train_frame: pd.DataFrame, *, train_labels: pd.Series | None = None) -> "Preprocessor":
        """Fit imputation statistics and the scaler on the TRAINING population only.

        ``train_labels`` is accepted only so the training class balance can be recorded;
        it never influences the transform.
        """
        missing = [f for f in self.features if f not in train_frame.columns]
        if missing:
            raise PreprocessingError(f"training frame is missing features: {missing}")
        if len(train_frame) == 0:
            raise PreprocessingError("cannot fit on an empty training population")

        X = train_frame[self.features].astype(float)

        if self.missing_policy == "median_train":
            self.medians = X.median(axis=0)
            X = X.fillna(self.medians)
        elif self.missing_policy == "error":
            if X.isna().any().any():
                raise PreprocessingError("training frame contains NaN and missing_policy='error'")
        else:
            raise PreprocessingError(f"unknown missing_policy '{self.missing_policy}'")

        self.scaler = StandardScaler()
        self.scaler.fit(X.to_numpy(dtype=float))
        self.n_train_rows = int(len(train_frame))
        self.fitted_at = datetime.now(timezone.utc).isoformat()
        self.git_commit_sha = git_commit()
        self.feature_schema_hash_ = feature_schema_hash(self.features)
        return self

    # ---------------------------------------------------------------- transform
    def transform(self, frame: pd.DataFrame, *, strict: bool = True) -> pd.DataFrame:
        """Apply the fitted transform. Column order is fixed by ``self.features``."""
        if self.scaler is None or (self.medians is None and self.missing_policy == "median_train"):
            raise PreprocessingError("preprocessor is not fitted")

        missing = [f for f in self.features if f not in frame.columns]
        if missing:
            if strict:
                raise PreprocessingError(f"input frame is missing features: {missing}")
            for m in missing:
                frame = frame.assign(**{m: np.nan})

        X = frame[self.features].astype(float)
        if self.missing_policy == "median_train":
            X = X.fillna(self.medians)
        if X.isna().any().any():
            raise PreprocessingError("NaN remained after imputation; refusing to transform")
        scaled = self.scaler.transform(X.to_numpy(dtype=float))
        return pd.DataFrame(scaled, columns=self.features, index=frame.index)

    # -------------------------------------------------------------- persistence
    def metadata(self) -> dict[str, Any]:
        payload = {
            "preprocessor_version": self.version,
            "dataset": self.dataset,
            "feature_list": self.features,
            "n_features": len(self.features),
            "feature_order": list(range(len(self.features))),
            "scaler_type": self.scaler_type,
            "missing_policy": self.missing_policy,
            "n_train_rows": self.n_train_rows,
            "fitted_at": self.fitted_at,
            "git_commit": self.git_commit_sha,
            "feature_schema_hash": self.feature_schema_hash_,
            "scaler_params": {
                "mean": self.scaler.mean_.tolist() if self.scaler is not None else None,
                "scale": self.scaler.scale_.tolist() if self.scaler is not None else None,
                "var": self.scaler.var_.tolist() if self.scaler is not None else None,
            },
            "imputation_medians": None if self.medians is None else self.medians.to_dict(),
        }
        payload["preprocessor_hash"] = dict_hash(
            {
                "features": self.features,
                "missing_policy": self.missing_policy,
                "n_train_rows": self.n_train_rows,
                "medians": payload["imputation_medians"],
                "mean": payload["scaler_params"]["mean"],
                "scale": payload["scaler_params"]["scale"],
            }
        )
        return payload

    def save(self, directory: str | Path, *, experiment_id: str = "unassigned") -> Path:
        directory = Path(directory)
        directory.mkdir(parents=True, exist_ok=True)
        blob = directory / "preprocessor.joblib"
        joblib.dump(self, blob)
        meta = self.metadata()
        meta_path = directory / "preprocessor.meta.json"
        import json

        meta_path.write_text(
            json.dumps(
                {
                    "metadata": ArtifactMetadata(
                        experiment_id=experiment_id,
                        feature_schema_hash=self.feature_schema_hash_,
                        seed=None,
                        extra={"preprocessor_hash": meta["preprocessor_hash"]},
                    ).to_dict(),
                    **meta,
                },
                indent=2,
                default=str,
            ),
            encoding="utf-8",
        )
        return blob

    @staticmethod
    def load(directory: str | Path) -> "Preprocessor":
        """Load a fitted preprocessor, reconstructing it from its audited metadata if needed.

        The JSON sidecar stores the exact fitted StandardScaler statistics and training
        medians. This fallback keeps inference reproducible when binary joblib artifacts
        are intentionally excluded from a source checkout, without refitting on new data.
        """
        import json

        directory = Path(directory)
        blob = directory / "preprocessor.joblib"
        if blob.is_file():
            return joblib.load(blob)

        meta_path = directory / "preprocessor.meta.json"
        if not meta_path.is_file():
            raise FileNotFoundError(
                f"Neither fitted preprocessor artifact nor metadata exists: {blob} / {meta_path}"
            )

        payload = json.loads(meta_path.read_text(encoding="utf-8"))
        features = payload.get("feature_list")
        scaler_params = payload.get("scaler_params") or {}
        medians_data = payload.get("imputation_medians")
        n_train_rows = int(payload.get("n_train_rows") or 0)
        missing_policy = payload.get("missing_policy", "median_train")

        if not isinstance(features, list) or not features or len(features) != len(set(features)):
            raise PreprocessingError(f"Invalid feature_list in {meta_path}")

        mean = np.asarray(scaler_params.get("mean"), dtype=np.float64)
        scale = np.asarray(scaler_params.get("scale"), dtype=np.float64)
        var = np.asarray(scaler_params.get("var"), dtype=np.float64)
        expected_shape = (len(features),)
        if any(values.shape != expected_shape for values in (mean, scale, var)):
            raise PreprocessingError(
                f"Scaler statistics in {meta_path} must each contain {len(features)} values"
            )
        if (
            not np.isfinite(mean).all()
            or not np.isfinite(scale).all()
            or not np.isfinite(var).all()
            or np.any(scale <= 0)
            or np.any(var < 0)
        ):
            raise PreprocessingError(f"Scaler statistics in {meta_path} contain invalid values")

        if missing_policy == "median_train":
            if not isinstance(medians_data, dict) or set(medians_data) != set(features):
                raise PreprocessingError(
                    f"Training imputation medians in {meta_path} do not match feature_list"
                )
            medians = pd.Series(
                {name: float(medians_data[name]) for name in features},
                index=features,
                dtype=float,
            )
            if not np.isfinite(medians.to_numpy()).all():
                raise PreprocessingError(f"Training imputation medians in {meta_path} are invalid")
        elif missing_policy == "error":
            medians = None
        else:
            raise PreprocessingError(f"Unknown missing_policy '{missing_policy}' in {meta_path}")

        expected_schema_hash = feature_schema_hash(features)
        if payload.get("feature_schema_hash") != expected_schema_hash:
            raise PreprocessingError(f"Feature schema hash mismatch in {meta_path}")

        expected_preprocessor_hash = dict_hash(
            {
                "features": features,
                "missing_policy": missing_policy,
                "n_train_rows": n_train_rows,
                "medians": medians_data,
                "mean": scaler_params.get("mean"),
                "scale": scaler_params.get("scale"),
            }
        )
        if payload.get("preprocessor_hash") != expected_preprocessor_hash:
            raise PreprocessingError(f"Preprocessor metadata hash mismatch in {meta_path}")

        preprocessor = Preprocessor(
            features=list(features),
            dataset=str(payload.get("dataset", "unknown")),
            missing_policy=missing_policy,
            scaler_type=str(payload.get("scaler_type", "StandardScaler")),
        )
        scaler = StandardScaler()
        scaler.mean_ = mean
        scaler.scale_ = scale
        scaler.var_ = var
        scaler.n_features_in_ = len(features)
        scaler.n_samples_seen_ = max(n_train_rows, 1)
        preprocessor.scaler = scaler
        preprocessor.medians = medians
        preprocessor.n_train_rows = n_train_rows
        preprocessor.fitted_at = payload.get("fitted_at")
        preprocessor.git_commit_sha = payload.get("git_commit")
        preprocessor.feature_schema_hash_ = expected_schema_hash
        preprocessor.version = str(payload.get("preprocessor_version", PREPROCESSOR_VERSION))
        return preprocessor
