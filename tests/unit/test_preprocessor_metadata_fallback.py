"""Tests for reconstructing fitted preprocessors from audited JSON sidecars."""

from __future__ import annotations

import json

import numpy as np
import pandas as pd
import pytest

from xrlids.preprocessing.pipeline import PreprocessingError, Preprocessor


def test_load_reconstructs_fitted_preprocessor_from_metadata(tmp_path):
    features = ["duration", "packet_rate", "flag_count"]
    training = pd.DataFrame(
        {
            "duration": [1.0, 2.0, 4.0, 8.0],
            "packet_rate": [10.0, 20.0, 40.0, 80.0],
            "flag_count": [0.0, 1.0, 0.0, 1.0],
        }
    )
    preprocessor = Preprocessor(features=features, dataset="unit-test").fit(training)
    probe = pd.DataFrame(
        {
            "duration": [3.0, 6.0],
            "packet_rate": [30.0, 60.0],
            "flag_count": [1.0, 0.0],
        }
    )
    expected = preprocessor.transform(probe)

    preprocessor.save(tmp_path, experiment_id="metadata-fallback-test")
    (tmp_path / "preprocessor.joblib").unlink()

    restored = Preprocessor.load(tmp_path)
    actual = restored.transform(probe)

    np.testing.assert_allclose(actual.to_numpy(), expected.to_numpy(), rtol=1e-12, atol=1e-12)
    assert restored.features == features
    assert restored.dataset == "unit-test"
    assert restored.n_train_rows == len(training)


def test_metadata_fallback_rejects_modified_scaler_statistics(tmp_path):
    training = pd.DataFrame({"a": [1.0, 2.0, 3.0], "b": [4.0, 5.0, 6.0]})
    preprocessor = Preprocessor(features=["a", "b"], dataset="unit-test").fit(training)
    preprocessor.save(tmp_path)
    (tmp_path / "preprocessor.joblib").unlink()

    metadata_path = tmp_path / "preprocessor.meta.json"
    payload = json.loads(metadata_path.read_text(encoding="utf-8"))
    payload["scaler_params"]["mean"][0] += 100.0
    metadata_path.write_text(json.dumps(payload), encoding="utf-8")

    with pytest.raises(PreprocessingError, match="metadata hash mismatch"):
        Preprocessor.load(tmp_path)
