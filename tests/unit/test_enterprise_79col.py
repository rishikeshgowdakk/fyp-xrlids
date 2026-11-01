"""Unit tests for the Enterprise 79-Column (78 Features + 1 Label) Feature Architecture."""

from __future__ import annotations

import numpy as np
import pandas as pd
import pytest

from xrlids.features.enterprise_79col import (
    ENTERPRISE_78_FEATURE_CATALOG,
    ENTERPRISE_RUNGS,
    FEATURE_SPEC_BY_NAME,
    R4_FEATURES,
    R10_FEATURES,
    R15_FEATURES,
    R20_FEATURES,
    R30_FEATURES,
    R45_FEATURES,
    R60_FEATURES,
    R78_FEATURES,
    extract_enterprise_features,
)


def test_enterprise_79_column_catalog_completeness() -> None:
    """Verify 78 predictive features + 1 target Label = 79 columns total."""
    assert len(ENTERPRISE_78_FEATURE_CATALOG) == 78
    assert len(R78_FEATURES) == 78
    # 78 features + 1 Label column = 79 columns
    assert len(R78_FEATURES) + 1 == 79

    indices = [s.index for s in ENTERPRISE_78_FEATURE_CATALOG]
    assert indices == list(range(1, 79))

    names = [s.name for s in ENTERPRISE_78_FEATURE_CATALOG]
    assert len(set(names)) == 78
    assert tuple(names) == R78_FEATURES


def test_progressive_rungs_are_strictly_nested() -> None:
    """Verify R4 -> R10 -> R15 -> R20 -> R30 -> R45 -> R60 -> R78 nesting."""
    expected_sizes = [
        ("R4", 4),
        ("R10", 10),
        ("R15", 15),
        ("R20", 20),
        ("R30", 30),
        ("R45", 45),
        ("R60", 60),
        ("R78", 78),
    ]
    for r_name, exp_len in expected_sizes:
        assert len(ENTERPRISE_RUNGS[r_name]) == exp_len

    r_order = [r for r, _ in expected_sizes]
    for i in range(len(r_order) - 1):
        smaller = ENTERPRISE_RUNGS[r_order[i]]
        larger = ENTERPRISE_RUNGS[r_order[i + 1]]
        assert larger[: len(smaller)] == smaller


def test_unsw_nb15_is_strictly_rejected() -> None:
    """Verify UNSW-NB15 is rejected by architectural policy."""
    df = pd.DataFrame({"dur": [1.0]})
    with pytest.raises(ValueError, match="UNSW-NB15 is excluded"):
        extract_enterprise_features(df, "unsw_nb15")


def test_extract_enterprise_features_cic2017_and_cse2018() -> None:
    """Verify extraction of all 78 features on synthetic CIC-IDS2017 and CSE-CIC-IDS2018 rows."""
    cic_row = {spec.cic2017_col: float(spec.index * 10) for spec in ENTERPRISE_78_FEATURE_CATALOG if not spec.cic2017_col.startswith("Derived")}
    cse_row = {spec.cse2018_col: float(spec.index * 10) for spec in ENTERPRISE_78_FEATURE_CATALOG if not spec.cse2018_col.startswith("Derived")}

    df_cic = pd.DataFrame([cic_row])
    df_cse = pd.DataFrame([cse_row])

    out_cic = extract_enterprise_features(df_cic, "cicids2017", R78_FEATURES)
    out_cse = extract_enterprise_features(df_cse, "cse_cic_ids2018", R78_FEATURES)

    assert out_cic.shape == (1, 78)
    assert out_cse.shape == (1, 78)
    assert np.isfinite(out_cic.to_numpy()).all()
    assert np.isfinite(out_cse.to_numpy()).all()
    np.testing.assert_allclose(out_cic.to_numpy(), out_cse.to_numpy(), rtol=1e-5)


def test_full_population_enterprise_models_and_audit_report() -> None:
    """Verify full-population (sample_limit=None) training artifacts and 178/178 practical audit checks."""
    import json
    from pathlib import Path
    import joblib
    from xrlids.models.xgboost_detector import XGBoostDetector

    repo_root = Path(__file__).resolve().parents[2]
    summary_path = repo_root / "results" / "feature_sweep" / "feature_sweep_master_summary.json"
    audit_path = repo_root / "results" / "feature_sweep" / "enterprise_79col_practical_audit_report.json"

    assert summary_path.is_file()
    assert audit_path.is_file()

    master = json.loads(summary_path.read_text(encoding="utf-8"))
    audit = json.loads(audit_path.read_text(encoding="utf-8"))

    assert master["training_regime"] == "FULL_POPULATION"
    assert master["sample_limit"] is None
    assert list(master["datasets"].keys()) == ["cicids2017", "cse_cic_ids2018"]
    assert master["datasets"]["cicids2017"]["split_counts"]["total"] == 1775411
    assert master["datasets"]["cse_cic_ids2018"]["split_counts"]["total"] == 4145235

    assert audit["summary"]["status"] == "PASSED_100_PERCENT"
    assert audit["summary"]["checks_failed"] == 0
    assert audit["summary"]["checks_passed"] == 178

    for d_key in ("cicids2017", "cse_cic_ids2018"):
        rf_path = repo_root / "models" / "rf" / f"random_forest_{d_key}_r78.joblib"
        xgb_path = repo_root / "models" / "xgboost" / f"xgboost_{d_key}_r78.json"
        assert rf_path.is_file()
        assert xgb_path.is_file()

        rf_det = joblib.load(rf_path)
        xgb_det = XGBoostDetector.load(xgb_path)
        assert list(rf_det.feature_names) == list(R78_FEATURES)
        assert list(xgb_det.feature_names) == list(R78_FEATURES)
        X_dummy = pd.DataFrame(np.zeros((2, 78), dtype=np.float32), columns=list(R78_FEATURES))
        rf_scores = rf_det.predict_proba(X_dummy)
        xgb_scores = xgb_det.predict_proba(X_dummy)
        assert rf_scores.shape == (2,)
        assert xgb_scores.shape == (2,)
        assert np.all((rf_scores >= 0.0) & (rf_scores <= 1.0))
        assert np.all((xgb_scores >= 0.0) & (xgb_scores <= 1.0))
