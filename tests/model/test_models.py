"""Model tests: Random Forest and XGBoost on tiny deterministic fixtures."""

from __future__ import annotations

import numpy as np
import pandas as pd
import pytest

from xrlids.models.random_forest import RandomForestDetector, RandomForestError
from xrlids.models.xgboost_detector import XGBoostDetector, XGBoostError


def _xy(n=120, seed=0):
    rng = np.random.default_rng(seed)
    X = pd.DataFrame(rng.normal(size=(n, 4)), columns=["a", "b", "c", "d"])
    y = pd.Series((X["a"] + X["b"] > 0).astype(int))
    return X, y


# --------------------------------------------------------------------- Random Forest
def test_rf_trains_and_scores_continuously():
    X, y = _xy()
    rf = RandomForestDetector(params={"n_estimators": 20}).fit(X, y)
    scores = rf.predict_proba(X)
    assert scores.shape == (len(X),)
    assert scores.min() >= 0.0 and scores.max() <= 1.0
    assert not np.all(np.isin(scores, [0.0, 1.0]))  # continuous, not hard labels


def test_rf_rejects_feature_order_mismatch():
    X, y = _xy()
    rf = RandomForestDetector(params={"n_estimators": 10}).fit(X, y)
    with pytest.raises(RandomForestError, match="order"):
        rf.predict_proba(X[["b", "a", "c", "d"]])


def test_rf_rejects_single_class():
    X, _ = _xy()
    with pytest.raises(RandomForestError):
        RandomForestDetector().fit(X, pd.Series(np.zeros(len(X), dtype=int)))


def test_rf_feature_importances_sum_to_one():
    X, y = _xy()
    rf = RandomForestDetector(params={"n_estimators": 10}).fit(X, y)
    assert rf.feature_importances()["importance"].sum() == pytest.approx(1.0)


# --------------------------------------------------------------------- XGBoost
def test_xgb_trains_and_scores_continuously():
    X, y = _xy()
    xgb = XGBoostDetector(params={"n_estimators": 10, "max_depth": 3}).fit(X, y)
    scores = xgb.predict_proba(X)
    assert scores.shape == (len(X),)
    assert scores.min() >= 0.0 and scores.max() <= 1.0
    assert not np.all(np.isin(scores, [0.0, 1.0]))


def test_xgb_rejects_single_class():
    X, _ = _xy()
    with pytest.raises(XGBoostError):
        XGBoostDetector().fit(X, pd.Series(np.zeros(len(X), dtype=int)))


def test_xgb_feature_importances_exist():
    X, y = _xy()
    xgb = XGBoostDetector(params={"n_estimators": 10, "max_depth": 3}).fit(X, y)
    fi = xgb.feature_importances()
    assert len(fi) == 4
    assert list(fi.columns) == ["feature", "importance"]
