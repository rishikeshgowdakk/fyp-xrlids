#!/usr/bin/env python3
"""Train the Unified Cross-Dataset Production Detector (CIC-IDS2017 + CSE-CIC-IDS2018, R10).

Trains a single real production XGBoost Champion + Random Forest Challenger +
train-fitted StandardScaler Preprocessor on the pooled clean populations of BOTH
CIC-IDS2017 and CSE-CIC-IDS2018 under the R10 live-capture feature contract.

Zero Data Leakage Protocol:
1. Each dataset (CIC-IDS2017 and CSE-CIC-IDS2018) is independently cleaned,
   deduplicated (Policy A), and split 60/20/20 (train / val / test) with seed=42.
2. Only train splits are pooled for fitting the Preprocessor, XGBoost, and RF.
3. Only validation splits are pooled for XGBoost early stopping.
4. Held-out test splits are NEVER touched during fitting and are evaluated:
   - Individually on CIC-IDS2017 held-out test flows
   - Individually on CSE-CIC-IDS2018 held-out test flows
   - Jointly on the Combined held-out test flows

Outputs:
- models/xgboost/xgboost_unified.json (+ _meta.json)
- models/rf/random_forest_unified.joblib
- models/unified/preprocessor.joblib
- results/experiments/EXP-P1-UNIFIED-R10-001/
    - preprocessor.joblib
    - random_forest.joblib
    - xgboost_unified.json
    - unified_metrics.json
"""

from __future__ import annotations

import gc
import json
import os
import sys
import time
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT / "src") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "src"))

import joblib
import numpy as np
import pandas as pd
from sklearn.model_selection import StratifiedShuffleSplit

from xrlids.datasets.population import PopulationConfig, load_dataset_population
from xrlids.evaluation.metrics import evaluate
from xrlids.features.definitions import R10_FEATURES
from xrlids.features.registry import load_feature_registry
from xrlids.labels.contract import load_label_contract
from xrlids.models.random_forest import RandomForestDetector
from xrlids.models.xgboost_detector import XGBoostDetector
from xrlids.preprocessing.pipeline import Preprocessor
from xrlids.splitting.splitter import SplitConfig, build_splits


def _load_dataset_splits(
    dataset_key: str,
    feature_names: list[str],
    contract: Any,
    registry: Any,
    seed: int = 42,
) -> tuple[pd.DataFrame, np.ndarray, pd.DataFrame, np.ndarray, pd.DataFrame, np.ndarray]:
    print(f"\n[LOAD] Loading clean full population for '{dataset_key}'...")
    t0 = time.time()
    pop_cfg = PopulationConfig(
        dataset=dataset_key,
        files="all_verified",
        require_verified_checksums=True,
        require_schema_validated=True,
        duplicate_policy="deduplicate_features",
        duplicate_conflict_policy="reject_conflicts",
        seed=seed,
    )
    pop = load_dataset_population(pop_cfg, feature_names, contract=contract, registry=registry)
    print(f"       Loaded {len(pop.features):,} clean deduplicated rows in {time.time() - t0:.1f}s.")

    split_cfg = SplitConfig(
        train=0.6,
        validation=0.2,
        test=0.2,
        seed=seed,
        stratify=True,
        duplicate_policy="deduplicate_features",
    )
    split_res = build_splits(
        pop.features,
        pop.labels,
        feature_names,
        split_cfg,
        dataset=dataset_key,
        provenance=pop.provenance,
        run_leakage_audit=True,
    )

    tr_X = split_res.splits["train"][feature_names].astype(np.float32).reset_index(drop=True)
    va_X = split_res.splits["validation"][feature_names].astype(np.float32).reset_index(drop=True)
    te_X = split_res.splits["test"][feature_names].astype(np.float32).reset_index(drop=True)

    tr_y = split_res.label_splits["train"].to_numpy(dtype=np.int32)
    va_y = split_res.label_splits["validation"].to_numpy(dtype=np.int32)
    te_y = split_res.label_splits["test"].to_numpy(dtype=np.int32)

    print(
        f"       Splits ({dataset_key}): "
        f"train={len(tr_X):,} (atk={int(tr_y.sum()):,}), "
        f"val={len(va_X):,} (atk={int(va_y.sum()):,}), "
        f"test={len(te_X):,} (atk={int(te_y.sum()):,})"
    )

    del pop, split_res
    gc.collect()
    return tr_X, tr_y, va_X, va_y, te_X, te_y


def _benchmark_latency(model: Any, X_sample: pd.DataFrame, n_iters: int = 200) -> dict[str, float]:
    n = min(n_iters, len(X_sample))
    for i in range(min(20, n)):
        _ = model.predict_proba(X_sample.iloc[[i]])
    lats = []
    for i in range(n):
        row = X_sample.iloc[[i]]
        t0 = time.perf_counter()
        _ = model.predict_proba(row)
        lats.append((time.perf_counter() - t0) * 1000.0)
    arr = np.asarray(lats, dtype=np.float64)
    return {
        "mean_ms": round(float(np.mean(arr)), 4),
        "median_ms": round(float(np.median(arr)), 4),
        "p95_ms": round(float(np.percentile(arr, 95)), 4),
    }


def main() -> int:
    seed = 42
    feature_names = list(R10_FEATURES)
    registry = load_feature_registry()
    contract = load_label_contract()

    t_all = time.time()
    print("=" * 72)
    print("  XRL-IDARS Unified Cross-Dataset Training (CIC-IDS2017 + CSE-CIC-IDS2018)")
    print("  Feature Contract: R10 (10 Live-Capture Features)")
    print("=" * 72)

    cic_tr_X, cic_tr_y, cic_va_X, cic_va_y, cic_te_X, cic_te_y = _load_dataset_splits(
        "cicids2017", feature_names, contract, registry, seed=seed
    )
    cse_tr_X, cse_tr_y, cse_va_X, cse_va_y, cse_te_X, cse_te_y = _load_dataset_splits(
        "cse_cic_ids2018", feature_names, contract, registry, seed=seed
    )

    # Pool train and validation splits (held-out test splits stay strictly isolated!)
    print("\n[POOL] Pooling train & validation splits across CIC-IDS2017 + CSE-CIC-IDS2018...")
    n_cic_tr = len(cic_tr_X)
    n_cse_tr = len(cse_tr_X)

    X_train_raw = pd.concat([cic_tr_X, cse_tr_X], axis=0, ignore_index=True)
    y_train = np.concatenate([cic_tr_y, cse_tr_y], axis=0)
    # Track dataset origin for balanced stratified RF sampling & domain weighting
    domain_train = np.concatenate([np.zeros(n_cic_tr, dtype=np.int32), np.ones(n_cse_tr, dtype=np.int32)])

    X_val_raw = pd.concat([cic_va_X, cse_va_X], axis=0, ignore_index=True)
    y_val = np.concatenate([cic_va_y, cse_va_y], axis=0)

    del cic_tr_X, cse_tr_X, cic_va_X, cse_va_X
    gc.collect()

    print(
        f"       Pooled Train: {len(X_train_raw):,} rows (CIC={n_cic_tr:,}, CSE={n_cse_tr:,}, Attack={int(y_train.sum()):,})"
    )
    print(f"       Pooled Val  : {len(X_val_raw):,} rows (Attack={int(y_val.sum()):,})")

    # Fit Preprocessor strictly on pooled training data
    print("\n[PREP] Fitting unified StandardScaler preprocessor on pooled training split...")
    preprocessor = Preprocessor(features=feature_names, dataset="unified_cic2017_cse2018").fit(X_train_raw)

    X_train = preprocessor.transform(X_train_raw).astype(np.float32)
    X_val = preprocessor.transform(X_val_raw).astype(np.float32)
    X_test_cic = preprocessor.transform(cic_te_X).astype(np.float32)
    X_test_cse = preprocessor.transform(cse_te_X).astype(np.float32)

    del X_train_raw, X_val_raw, cic_te_X, cse_te_X
    gc.collect()

    # 1. Train Unified XGBoost Champion on 100% of pooled training flows
    print("\n[XGB] Training Unified XGBoost Champion on 100% of pooled training flows...")
    xgb_params = {
        "n_estimators": 250,
        "max_depth": 8,
        "learning_rate": 0.08,
        "subsample": 0.8,
        "colsample_bytree": 0.8,
        "random_state": seed,
        "eval_metric": "logloss",
        "tree_method": "hist",
        "n_jobs": min(8, os.cpu_count() or 4),
    }
    t_xgb = time.time()
    xgb_detector = XGBoostDetector(params=xgb_params, feature_names=feature_names)
    xgb_detector.fit(
        X_train,
        y_train,
        eval_set=[(X_val, y_val)],
        early_stopping_rounds=15,
    )
    xgb_train_s = time.time() - t_xgb
    print(f"      Unified XGBoost trained in {xgb_train_s:.2f}s (rows={len(X_train):,}).")

    # 2. Train Unified Random Forest Challenger on domain+class stratified 400k rows
    #    (keeps artifact compact ~15-25 MB for fast loading & Windows portability)
    print("\n[RF]  Training Unified Random Forest Challenger (400k domain+class stratified rows)...")
    strata = domain_train * 2 + y_train  # 4 strata: (CIC benign, CIC atk, CSE benign, CSE atk)
    rf_sample_n = min(400_000, len(X_train))
    sss = StratifiedShuffleSplit(n_splits=1, train_size=rf_sample_n, random_state=seed)
    rf_idx, _ = next(sss.split(X_train, strata))
    X_rf_train = X_train.iloc[rf_idx].reset_index(drop=True)
    y_rf_train = y_train[rf_idx]

    t_rf = time.time()
    rf_detector = RandomForestDetector(
        params={
            "n_estimators": 80,
            "max_depth": 16,
            "min_samples_leaf": 4,
            "class_weight": "balanced_subsample",
            "random_state": seed,
            "n_jobs": min(8, os.cpu_count() or 4),
        },
        feature_names=feature_names,
    )
    rf_detector.fit(X_rf_train, pd.Series(y_rf_train))
    rf_train_s = time.time() - t_rf
    print(f"      Unified RF trained in {rf_train_s:.2f}s (rows={len(X_rf_train):,}).")

    del X_train, X_val, X_rf_train, y_rf_train, y_train, y_val, domain_train
    gc.collect()

    # 3. Held-out Test Evaluations (CIC-IDS2017, CSE-CIC-IDS2018, and Combined)
    print("\n[EVAL] Evaluating Unified models on untouched held-out test splits...")
    X_test_combined = pd.concat([X_test_cic, X_test_cse], axis=0, ignore_index=True)
    y_test_combined = np.concatenate([cic_te_y, cse_te_y], axis=0)

    def _eval_split(name: str, X_te: pd.DataFrame, y_te: np.ndarray) -> dict[str, Any]:
        xgb_p = xgb_detector.predict_proba(X_te)
        rf_p = rf_detector.predict_proba(X_te)
        xm = evaluate(y_te, xgb_p, threshold=0.50)
        rm = evaluate(y_te, rf_p, threshold=0.50)
        print(
            f"  {name:<18} | "
            f"XGB Acc={xm['accuracy']*100:6.2f}% F1={xm['f1']:.4f} FPR={xm['fpr']*100:5.2f}% AUC={xm['roc_auc']:.4f} | "
            f"RF Acc={rm['accuracy']*100:6.2f}% F1={rm['f1']:.4f} FPR={rm['fpr']*100:5.2f}%"
        )
        return {"n_flows": int(len(y_te)), "xgboost": xm, "random_forest": rm}

    eval_cic = _eval_split("CIC-IDS2017 Test", X_test_cic, cic_te_y)
    eval_cse = _eval_split("CSE-IDS2018 Test", X_test_cse, cse_te_y)
    eval_all = _eval_split("COMBINED Test", X_test_combined, y_test_combined)

    # Single-flow latency benchmark (with RF n_jobs=1 for real-time parity)
    if rf_detector.model is not None and hasattr(rf_detector.model, "n_jobs"):
        rf_detector.model.n_jobs = 1
    xgb_lat = _benchmark_latency(xgb_detector, X_test_combined.iloc[:200], n_iters=200)
    rf_lat = _benchmark_latency(rf_detector, X_test_combined.iloc[:100], n_iters=100)
    print(f"  Single-flow CPU latency: XGB median={xgb_lat['median_ms']:.3f}ms | RF median={rf_lat['median_ms']:.3f}ms")

    # 4. Save Canonical Artifacts
    xgb_path = REPO_ROOT / "models" / "xgboost" / "xgboost_unified.json"
    rf_path = REPO_ROOT / "models" / "rf" / "random_forest_unified.joblib"
    unified_dir = REPO_ROOT / "models" / "unified"
    exp_dir = REPO_ROOT / "results" / "experiments" / "EXP-P1-UNIFIED-R10-001"
    unified_dir.mkdir(parents=True, exist_ok=True)
    exp_dir.mkdir(parents=True, exist_ok=True)

    xgb_detector.save(xgb_path)
    xgb_detector.save(exp_dir / "xgboost_unified.json")
    joblib.dump(rf_detector, rf_path, compress=3)
    joblib.dump(rf_detector, exp_dir / "random_forest.joblib", compress=3)
    preprocessor.save(unified_dir)
    preprocessor.save(exp_dir)

    metrics_payload = {
        "model_id": "unified_cic2017_cse2018_r10",
        "datasets_pooled": ["cicids2017", "cse_cic_ids2018"],
        "feature_contract": "R10",
        "features": feature_names,
        "seed": seed,
        "trained_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "train_rows_xgb": int(n_cic_tr + n_cse_tr),
        "train_rows_cicids2017": int(n_cic_tr),
        "train_rows_cse2018": int(n_cse_tr),
        "train_rows_rf": int(rf_sample_n),
        "xgb_train_time_s": round(xgb_train_s, 2),
        "rf_train_time_s": round(rf_train_s, 2),
        "xgb_latency_ms": xgb_lat,
        "rf_latency_ms": rf_lat,
        "artifacts": {
            "xgboost_model_path": "models/xgboost/xgboost_unified.json",
            "rf_model_path": "models/rf/random_forest_unified.joblib",
            "preprocessor_path": "models/unified/preprocessor.joblib",
            "exp_dir": "results/experiments/EXP-P1-UNIFIED-R10-001",
        },
        "evaluations": {
            "cicids2017_test": eval_cic,
            "cse_cic_ids2018_test": eval_cse,
            "combined_test": eval_all,
        },
    }
    (exp_dir / "unified_metrics.json").write_text(json.dumps(metrics_payload, indent=2), encoding="utf-8")
    (unified_dir / "unified_metrics.json").write_text(json.dumps(metrics_payload, indent=2), encoding="utf-8")

    # Update champion_registry.json non-destructively (keep all existing keys intact!)
    reg_path = REPO_ROOT / "models" / "registry" / "champion_registry.json"
    if reg_path.exists():
        reg = json.loads(reg_path.read_text(encoding="utf-8"))
    else:
        reg = {}
    reg["unified_cross_dataset_r10"] = {
        "primary_algorithm": "xgboost",
        "challenger_algorithm": "random_forest",
        "datasets_pooled": ["cicids2017", "cse_cic_ids2018"],
        "rung": "R10",
        "feature_count": 10,
        "xgboost_model_path": "models/xgboost/xgboost_unified.json",
        "rf_model_path": "models/rf/random_forest_unified.joblib",
        "preprocessor_path": "models/unified/preprocessor.joblib",
        "train_rows": int(n_cic_tr + n_cse_tr),
        "combined_test_metrics": eval_all["xgboost"],
        "cicids2017_test_metrics": eval_cic["xgboost"],
        "cse2018_test_metrics": eval_cse["xgboost"],
        "rf_combined_test_metrics": eval_all["random_forest"],
        "xgb_latency_ms": xgb_lat,
        "rf_latency_ms": rf_lat,
        "trained_at": metrics_payload["trained_at"],
    }
    reg_path.write_text(json.dumps(reg, indent=2), encoding="utf-8")

    print("\n" + "=" * 72)
    print(f"DONE in {time.time() - t_all:.1f}s!")
    print(f"  XGBoost Unified : {xgb_path} ({xgb_path.stat().st_size / 1024:.1f} KB)")
    print(f"  RF Unified      : {rf_path} ({rf_path.stat().st_size / (1024*1024):.2f} MB)")
    print(f"  Preprocessor    : {unified_dir / 'preprocessor.joblib'}")
    print(f"  Metrics         : {exp_dir / 'unified_metrics.json'}")
    print("=" * 72)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
