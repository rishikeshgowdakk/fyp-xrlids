#!/usr/bin/env python
"""XRL-IDARS Enterprise 79-Column Progressive Feature-Rung Sweep & Classifier Benchmark.

Implements the Traditional Enterprise ML Training Lifecycle strictly on CIC-IDS2017
and CSE-CIC-IDS2018 (excluding UNSW-NB15 by architectural policy):
1. Progressive Hierarchical Feature Rung Sweep from minimal features up to all 79 columns
   (78 real CICFlowMeter features + 1 'Label' target column = 79 columns):
   - R4  (4 features  + Label = 5 columns):  Minimal Flow Core Volume & Rate
   - R10 (10 features + Label = 11 columns): Canonical Live Production Contract (D-002)
   - R15 (15 features + Label = 16 columns): Directional Asymmetry & Inter-Arrival Timing
   - R20 (20 features + Label = 21 columns): Subflow Volume & Activity/Idle Burst Windows
   - R30 (30 features + Label = 31 columns): Extended L4 Directional Rates, Headers & Flags
   - R45 (45 features + Label = 46 columns): Directional Volume, Size Extremes & IAT Bounds
   - R60 (60 features + Label = 61 columns): Backward IAT, Segment Sizes, TCP Windows & Subflows
   - R78 (78 features + Label = 79 columns): Complete 79-Column Enterprise CICFlowMeter Schema
2. Enterprise Model Ladder at every rung:
   - Baseline 0: Naive Majority-Class Baseline (DummyClassifier)
   - Baseline 1: Linear ML Baseline (L2-Regularized LogisticRegression)
   - Model 2:    Bagging Ensemble Baseline (RandomForestDetector)
   - Model 3:    Enterprise Gradient Boosting Champion (XGBoostDetector with Early Stopping)
   - Task A2:    Multiclass Attack-Type Attribution (RandomForest vs XGBoost)
3. Enterprise Rigor & Diagnostics:
   - Strict 60/20/20 Train/Val/Test split BEFORE fitting Preprocessor (StandardScaler + median imputation).
   - Train vs. Validation vs. Test metrics to diagnose underfitting/overfitting across rungs.
   - 95% Bootstrap Confidence Intervals on held-out Test Accuracy and F1-Score.
   - Slice-based per-attack-family recall analysis across all attack categories.
   - TreeSHAP / native C++ Shapley feature importance attribution (`pred_contribs`).
   - Operational viability: Single-flow CPU latency, throughput, training time, and model size.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import gc
import json
import os
from pathlib import Path
import shutil
import sys
import time
from typing import Any, Sequence

# Ensure src is on sys.path
REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT / "src") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "src"))

import joblib
import numpy as np
import pandas as pd
from sklearn.dummy import DummyClassifier
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    average_precision_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.preprocessing import LabelEncoder
import xgboost as xgb

from xrlids.datasets.population import PopulationConfig, load_dataset_population
from xrlids.features.enterprise_79col import (
    ENTERPRISE_78_FEATURE_CATALOG,
    ENTERPRISE_RUNGS,
    R4_FEATURES,
    R10_FEATURES,
    R15_FEATURES,
    R20_FEATURES,
    R30_FEATURES,
    R45_FEATURES,
    R60_FEATURES,
    R78_FEATURES,
)
from xrlids.features.registry import load_feature_registry
from xrlids.labels.contract import load_label_contract
from xrlids.models.multiclass_detector import MulticlassAttackClassifier
from xrlids.models.random_forest import RandomForestDetector
from xrlids.models.xgboost_detector import XGBoostDetector
from xrlids.preprocessing.pipeline import Preprocessor
from xrlids.splitting.splitter import SplitConfig, build_splits
from xrlids.utils.logging_utils import get_logger

logger = get_logger(__name__)

# Backward-compatible rung dictionary export
RUNGS: dict[str, tuple[str, ...]] = dict(ENTERPRISE_RUNGS)

DATASET_CONFIGS: dict[str, dict[str, Any]] = {
    "cicids2017": {
        "files": [
            "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv",
            "Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv",
            "Friday-WorkingHours-Morning.pcap_ISCX.csv",
            "Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv",
            "Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv",
            "Tuesday-WorkingHours.pcap_ISCX.csv",
            "Wednesday-workingHours.pcap_ISCX.csv",
        ],
        "feasible_rungs": ["R4", "R10", "R15", "R20", "R30", "R45", "R60", "R78"],
        "infeasible_rungs": {},
    },
    "cse_cic_ids2018": {
        "files": [
            "Wednesday-14-02-2018_TrafficForML_CICFlowMeter.csv",
            "Thursday-15-02-2018_TrafficForML_CICFlowMeter.csv",
            "Friday-16-02-2018_TrafficForML_CICFlowMeter.csv",
            "Wednesday-21-02-2018_TrafficForML_CICFlowMeter.csv",
            "Thursday-22-02-2018_TrafficForML_CICFlowMeter.csv",
            "Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv",
            "Friday-02-03-2018_TrafficForML_CICFlowMeter.csv",
        ],
        "feasible_rungs": ["R4", "R10", "R15", "R20", "R30", "R45", "R60", "R78"],
        "infeasible_rungs": {},
    },
}


def benchmark_single_flow_latency(
    model: Any,
    X_sample: pd.DataFrame | np.ndarray,
    n_iters: int = 100,
    is_multiclass: bool = False,
) -> dict[str, float]:
    """Measure single-flow inference latency across n_iters CPU evaluations."""
    latencies = []
    is_df = isinstance(X_sample, pd.DataFrame)
    sample_len = len(X_sample)

    # Warmup
    for i in range(min(20, sample_len)):
        row = X_sample.iloc[[i]] if is_df else X_sample[i : i + 1]
        _ = model.predict_proba(row)

    # Measurement loop
    iters = min(n_iters, sample_len)
    for i in range(iters):
        row = X_sample.iloc[[i]] if is_df else X_sample[i : i + 1]
        t0 = time.perf_counter()
        _ = model.predict_proba(row)
        t1 = time.perf_counter()
        latencies.append((t1 - t0) * 1000.0)

    arr = np.array(latencies)
    med = float(np.median(arr))
    return {
        "mean_ms": float(np.mean(arr)),
        "median_ms": med,
        "std_ms": float(np.std(arr)),
        "p95_ms": float(np.percentile(arr, 95)),
        "p99_ms": float(np.percentile(arr, 99)),
        "min_ms": float(np.min(arr)),
        "max_ms": float(np.max(arr)),
        "throughput_flows_per_s": float(1000.0 / max(med, 1e-6)),
        "n_samples": iters,
    }


def compute_bootstrap_ci(
    y_true: np.ndarray,
    y_pred: np.ndarray,
    n_bootstraps: int = 1000,
    seed: int = 42,
) -> dict[str, dict[str, float]]:
    """Compute exact 95% bootstrap confidence intervals for Accuracy and F1-Score via multinomial cell resampling."""
    rng = np.random.default_rng(seed)
    n = int(len(y_true))
    if n == 0:
        return {
            "accuracy_95ci": {"lower": 0.0, "upper": 0.0, "std": 0.0},
            "f1_95ci": {"lower": 0.0, "upper": 0.0, "std": 0.0},
        }
    tn = int(np.sum((y_true == 0) & (y_pred == 0)))
    fp = int(np.sum((y_true == 0) & (y_pred == 1)))
    fn = int(np.sum((y_true == 1) & (y_pred == 0)))
    tp = int(np.sum((y_true == 1) & (y_pred == 1)))
    probs = np.array([tn, fp, fn, tp], dtype=np.float64) / float(n)
    draws = rng.multinomial(n, probs, size=n_bootstraps)
    tn_b = draws[:, 0]
    fp_b = draws[:, 1]
    fn_b = draws[:, 2]
    tp_b = draws[:, 3]
    accs = (tp_b + tn_b) / float(n)
    denom = 2 * tp_b + fp_b + fn_b
    f1s = np.where(denom > 0, (2.0 * tp_b) / np.maximum(denom, 1), 0.0)
    return {
        "accuracy_95ci": {
            "lower": float(np.percentile(accs, 2.5)),
            "upper": float(np.percentile(accs, 97.5)),
            "std": float(np.std(accs)),
        },
        "f1_95ci": {
            "lower": float(np.percentile(f1s, 2.5)),
            "upper": float(np.percentile(f1s, 97.5)),
            "std": float(np.std(f1s)),
        },
    }


def compute_slice_error_analysis(
    y_true: np.ndarray,
    scores: np.ndarray,
    families: np.ndarray,
    threshold: float = 0.50,
) -> dict[str, dict[str, Any]]:
    """Evaluate slice-based detection performance across each attack family."""
    y_pred = (scores >= threshold).astype(int)
    slice_report: dict[str, dict[str, Any]] = {}
    for fam in sorted(set(families)):
        mask = families == fam
        n_fam = int(np.sum(mask))
        if n_fam == 0:
            continue
        yt_sub = y_true[mask]
        yp_sub = y_pred[mask]
        correct = int(np.sum(yt_sub == yp_sub))
        slice_report[str(fam)] = {
            "support": n_fam,
            "correct": correct,
            "errors": int(n_fam - correct),
            "slice_accuracy_or_recall": float(correct / n_fam),
            "mean_predicted_score": float(np.mean(scores[mask])),
        }
    return slice_report


def compute_binary_metrics(
    y_true: np.ndarray,
    scores: np.ndarray,
    threshold: float = 0.50,
    with_bootstrap: bool = False,
    seed: int = 42,
) -> dict[str, Any]:
    """Compute complete binary detection metrics."""
    y_pred = (scores >= threshold).astype(int)
    cm = confusion_matrix(y_true, y_pred, labels=[0, 1])
    tn, fp, fn, tp = cm.ravel()

    pos = int(tp + fn)
    neg = int(tn + fp)
    acc = float((tp + tn) / max(1, len(y_true)))
    prec = float(tp / max(1, tp + fp)) if (tp + fp) > 0 else 0.0
    rec = float(tp / max(1, tp + fn)) if (tp + fn) > 0 else 0.0
    f1 = float(2 * prec * rec / max(1e-9, prec + rec)) if (prec + rec) > 0 else 0.0
    spec = float(tn / max(1, tn + fp))
    fpr = float(fp / max(1, fp + tn))
    fnr = float(fn / max(1, fn + tp))
    bal_acc = float(0.5 * (rec + spec))

    try:
        roc_auc = float(roc_auc_score(y_true, scores))
    except Exception:
        roc_auc = 0.5

    try:
        pr_auc = float(average_precision_score(y_true, scores))
    except Exception:
        pr_auc = float(pos / max(1, len(y_true)))

    res: dict[str, Any] = {
        "accuracy": acc,
        "precision": prec,
        "recall": rec,
        "f1": f1,
        "specificity": spec,
        "balanced_accuracy": bal_acc,
        "fpr": fpr,
        "fnr": fnr,
        "roc_auc": roc_auc,
        "pr_auc": pr_auc,
        "confusion_matrix": {
            "tn": int(tn),
            "fp": int(fp),
            "fn": int(fn),
            "tp": int(tp),
        },
        "support": {
            "benign": neg,
            "attack": pos,
            "total": len(y_true),
        },
    }
    if with_bootstrap:
        res["bootstrap_ci"] = compute_bootstrap_ci(y_true, y_pred, n_bootstraps=1000, seed=seed)
    return res


def compute_multiclass_metrics(
    y_true: np.ndarray,
    y_pred: np.ndarray,
    classes: Sequence[str],
) -> dict[str, Any]:
    """Compute complete multiclass attack attribution metrics."""
    acc = float(np.mean(y_true == y_pred))
    macro_f1 = float(f1_score(y_true, y_pred, labels=classes, average="macro", zero_division=0))
    weighted_f1 = float(f1_score(y_true, y_pred, labels=classes, average="weighted", zero_division=0))

    cm = confusion_matrix(y_true, y_pred, labels=classes)
    per_class: dict[str, dict[str, Any]] = {}
    rare_recalls: list[float] = []

    supports = [int(np.sum(y_true == c)) for c in classes]
    median_supp = np.median(supports)

    for c in classes:
        c_support = int(np.sum(y_true == c))
        c_true = (y_true == c).astype(int)
        c_pred = (y_pred == c).astype(int)
        c_prec = float(precision_score(c_true, c_pred, zero_division=0))
        c_rec = float(recall_score(c_true, c_pred, zero_division=0))
        c_f1 = float(f1_score(c_true, c_pred, zero_division=0))

        per_class[str(c)] = {
            "precision": c_prec,
            "recall": c_rec,
            "f1": c_f1,
            "support": c_support,
        }
        if c != "BENIGN" and c != "NORMAL" and c_support <= median_supp:
            rare_recalls.append(c_rec)

    mean_rare_recall = float(np.mean(rare_recalls)) if rare_recalls else 0.0

    return {
        "accuracy": acc,
        "macro_f1": macro_f1,
        "weighted_f1": weighted_f1,
        "rare_class_recall": mean_rare_recall,
        "per_class": per_class,
        "classes": list(classes),
        "confusion_matrix": cm.tolist(),
    }


def compute_xgb_treeshap_importance(
    xgb_detector: XGBoostDetector,
    X_sample: pd.DataFrame,
    feature_names: Sequence[str],
    max_samples: int = 1000,
) -> list[dict[str, Any]]:
    """Compute exact C++ TreeSHAP global mean(|phi_i|) attributions via XGBoost pred_contribs."""
    sub = X_sample.iloc[: min(len(X_sample), max_samples)]
    dmat = xgb.DMatrix(sub.to_numpy(dtype=np.float32), feature_names=list(feature_names))
    booster = xgb_detector.model.get_booster()
    contribs = booster.predict(dmat, pred_contribs=True)  # shape: (N, n_features + 1)
    shap_vals = np.abs(contribs[:, :-1])
    mean_abs_shap = np.mean(shap_vals, axis=0)
    total_shap = float(np.sum(mean_abs_shap)) or 1.0
    ranked_idx = np.argsort(mean_abs_shap)[::-1]
    out: list[dict[str, Any]] = []
    for rank, idx in enumerate(ranked_idx[:15], start=1):
        fname = feature_names[int(idx)]
        val = float(mean_abs_shap[int(idx)])
        out.append({
            "rank": rank,
            "feature": fname,
            "mean_abs_shap": val,
            "relative_share_pct": float(100.0 * val / total_shap),
        })
    return out


def run_sweep(
    datasets: list[str],
    rungs: list[str],
    output_base: Path,
    sample_limit: int | None = None,
    seed: int = 42,
) -> dict[str, Any]:
    """Execute the full enterprise 79-column multi-rung benchmark sweep on CIC-IDS2017 and CSE-CIC-IDS2018."""
    effective_sample_limit = sample_limit if (sample_limit is not None and sample_limit > 0) else None
    n_workers = min(10, os.cpu_count() or 1)
    registry = load_feature_registry()
    contract = load_label_contract()
    master_summary: dict[str, Any] = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "training_regime": "FULL_POPULATION" if effective_sample_limit is None else f"SUBSAMPLED_{effective_sample_limit}",
        "sample_limit": effective_sample_limit,
        "enterprise_schema_columns": 79,
        "predictive_features_max": 78,
        "target_column": "Label",
        "excluded_datasets": {
            "unsw_nb15": "Excluded by enterprise architectural policy: lacks CICFlowMeter 79-column L4/subflow/bulk telemetry."
        },
        "feature_catalog": [
            {
                "index": s.index,
                "name": s.name,
                "rung": s.rung,
                "category": s.category,
                "cic2017_col": s.cic2017_col,
                "cse2018_col": s.cse2018_col,
                "unit": s.unit,
                "formula": s.formula,
                "live_wire_feasible": s.live_wire_feasible,
            }
            for s in ENTERPRISE_78_FEATURE_CATALOG
        ],
        "datasets": {},
    }

    summary_path = output_base / "feature_sweep_master_summary.json"

    for d_key in datasets:
        if d_key not in DATASET_CONFIGS:
            raise ValueError(f"Unsupported dataset '{d_key}'. Only 'cicids2017' and 'cse_cic_ids2018' are permitted.")
        d_cfg = DATASET_CONFIGS[d_key]
        master_summary["datasets"][d_key] = {"rungs": {}}
        print(f"\n{'='*78}\n  ENTERPRISE 79-COLUMN BENCHMARK DATASET: {d_key.upper()}\n{'='*78}", flush=True)

        feasible_rungs = [r for r in rungs if r in d_cfg["feasible_rungs"]]
        if not feasible_rungs:
            continue

        # Load full 78-feature population once so all rungs evaluate on the EXACT same row splits
        max_base_features = list(R78_FEATURES)

        print(
            f"[+] Loading 78-feature (+ Label = 79 columns) population for {d_key} "
            f"(sample_limit={effective_sample_limit})...",
            flush=True,
        )
        pop_cfg = PopulationConfig(
            dataset=d_key,
            files=d_cfg["files"],
            duplicate_policy="deduplicate_features",
            duplicate_conflict_policy="reject_conflicts",
            sample_limit=effective_sample_limit,
            seed=seed,
        )
        population = load_dataset_population(pop_cfg, max_base_features, contract=contract, registry=registry)
        total_pop_rows = int(len(population.features))
        pop_accounting_dict = population.accounting.to_dict()
        pop_conflict_dict = population.conflict_report.to_dict()
        print(
            f"    Loaded {total_pop_rows:,} deduplicated, conflict-free valid flows across 78 features + Label.",
            flush=True,
        )

        # Build reproducible stratified splits (60% Train / 20% Validation / 20% Held-Out Test)
        split_cfg = SplitConfig(
            train=0.60,
            validation=0.20,
            test=0.20,
            seed=seed,
            stratify=True,
            duplicate_policy="deduplicate_features",
        )
        split_res = build_splits(
            population.features,
            population.labels,
            max_base_features,
            split_cfg,
            dataset=d_key,
            provenance=population.provenance,
            run_leakage_audit=True,
        )
        # Release combined population frame immediately to free memory before multi-rung training
        del population
        gc.collect()

        train_feats_base = split_res.splits["train"]
        val_feats_base = split_res.splits["validation"]
        test_feats_base = split_res.splits["test"]

        y_train_bin = split_res.label_splits["train"].to_numpy(dtype=int)
        y_val_bin = split_res.label_splits["validation"].to_numpy(dtype=int)
        y_test_bin = split_res.label_splits["test"].to_numpy(dtype=int)

        train_fam = split_res.provenance_splits["train"]["label_family"].to_numpy(dtype=str)
        val_fam = split_res.provenance_splits["validation"]["label_family"].to_numpy(dtype=str)
        test_fam = split_res.provenance_splits["test"]["label_family"].to_numpy(dtype=str)
        del split_res
        gc.collect()

        unique_families = sorted(list(set(train_fam) | set(val_fam) | set(test_fam)))
        train_classes = sorted(list(set(train_fam)))

        master_summary["datasets"][d_key]["population_accounting"] = pop_accounting_dict
        master_summary["datasets"][d_key]["conflict_report"] = pop_conflict_dict
        master_summary["datasets"][d_key]["split_counts"] = {
            "train": int(len(train_feats_base)),
            "validation": int(len(val_feats_base)),
            "test": int(len(test_feats_base)),
            "total": total_pop_rows,
            "attack_families": unique_families,
        }
        print(
            f"    Splits: Train={len(train_feats_base):,} | Val={len(val_feats_base):,} | Test={len(test_feats_base):,}",
            flush=True,
        )
        print(f"    Attack Families ({len(unique_families)}): {unique_families}", flush=True)

        le = LabelEncoder()
        le.fit(train_classes)
        y_train_mc_enc = le.transform(train_fam)

        # Iterate through progressive feature rungs: R4 -> R10 -> R15 -> R20 -> R30 -> R45 -> R60 -> R78
        for r_name in feasible_rungs:
            r_features = list(RUNGS[r_name])
            n_cols_with_label = len(r_features) + 1
            print(
                f"\n--- [{d_key.upper()}] Rung {r_name}: {len(r_features)} Features (+ 1 Label = {n_cols_with_label} Columns) ---",
                flush=True,
            )
            rung_dir = output_base / d_key / r_name.lower()
            rung_dir.mkdir(parents=True, exist_ok=True)

            train_df = train_feats_base[r_features]
            val_df = val_feats_base[r_features]
            test_df = test_feats_base[r_features]

            # Strict Featurization Ordering: Fit Preprocessor on TRAIN split ONLY
            preprocessor = Preprocessor(features=r_features, dataset=d_key).fit(train_df)
            X_train = preprocessor.transform(train_df).astype(np.float32)
            X_val = preprocessor.transform(val_df).astype(np.float32)
            X_test = preprocessor.transform(test_df).astype(np.float32)
            preprocessor.save(rung_dir)
            del train_df, val_df, test_df
            gc.collect()

            # ---------------------------------------------------------
            # Baseline 0: Naive Majority-Class Baseline (DummyClassifier)
            # ---------------------------------------------------------
            dummy_clf = DummyClassifier(strategy="prior", random_state=seed)
            dummy_clf.fit(X_train, y_train_bin)
            dummy_scores = dummy_clf.predict_proba(X_test)[:, 1]
            dummy_metrics = compute_binary_metrics(y_test_bin, dummy_scores)

            # ---------------------------------------------------------
            # Baseline 1: Simple ML Baseline (L2 Logistic Regression)
            # ---------------------------------------------------------
            t0 = time.time()
            lr_clf = LogisticRegression(C=1.0, max_iter=300, class_weight="balanced", random_state=seed)
            lr_clf.fit(X_train, y_train_bin)
            lr_time = time.time() - t0
            lr_train_scores = lr_clf.predict_proba(X_train)[:, 1]
            lr_val_scores = lr_clf.predict_proba(X_val)[:, 1]
            lr_test_scores = lr_clf.predict_proba(X_test)[:, 1]
            lr_train_metrics = compute_binary_metrics(y_train_bin, lr_train_scores)
            lr_val_metrics = compute_binary_metrics(y_val_bin, lr_val_scores)
            lr_test_metrics = compute_binary_metrics(y_test_bin, lr_test_scores, with_bootstrap=True, seed=seed)

            # ---------------------------------------------------------
            # Model 2: Binary Random Forest Detector (Bagging Baseline)
            # ---------------------------------------------------------
            print(f"[{d_key}-{r_name}] [1/4] Training Binary Random Forest ({len(r_features)} features)...", flush=True)
            t0 = time.time()
            rf_bin = RandomForestDetector(
                params={
                    "n_estimators": 100,
                    "max_depth": 16,
                    "min_samples_leaf": 2,
                    "class_weight": "balanced_subsample",
                    "random_state": seed,
                    "n_jobs": n_workers,
                },
                feature_names=r_features,
            )
            rf_bin.fit(X_train, pd.Series(y_train_bin))
            rf_bin_time = time.time() - t0

            rf_train_scores = rf_bin.predict_proba(X_train)
            rf_val_scores = rf_bin.predict_proba(X_val)
            rf_test_scores = rf_bin.predict_proba(X_test)

            rf_train_metrics = compute_binary_metrics(y_train_bin, rf_train_scores)
            rf_val_metrics = compute_binary_metrics(y_val_bin, rf_val_scores)
            rf_bin_metrics = compute_binary_metrics(y_test_bin, rf_test_scores, with_bootstrap=True, seed=seed)
            rf_bin_slices = compute_slice_error_analysis(y_test_bin, rf_test_scores, test_fam)
            rf_bin_latency = benchmark_single_flow_latency(rf_bin, X_test, n_iters=100)

            rf_bin_dir = rung_dir / "binary_rf"
            rf_bin_dir.mkdir(parents=True, exist_ok=True)
            rf_bin_model_path = rf_bin_dir / "random_forest_binary.joblib"
            joblib.dump(rf_bin, rf_bin_model_path, compress=3)
            rf_bin_size_mb = os.path.getsize(rf_bin_model_path) / (1024 * 1024)
            if r_name == "R78":
                models_rf_dir = REPO_ROOT / "models" / "rf"
                models_rf_dir.mkdir(parents=True, exist_ok=True)
                shutil.copy2(rf_bin_model_path, models_rf_dir / f"random_forest_{d_key}_r78.joblib")

            rf_bin_record = {
                "dataset": d_key,
                "rung": r_name,
                "model_type": "RandomForest_Binary",
                "features": r_features,
                "n_features": len(r_features),
                "total_columns_with_label": n_cols_with_label,
                "train_metrics": {
                    "accuracy": rf_train_metrics["accuracy"],
                    "f1": rf_train_metrics["f1"],
                },
                "val_metrics": {
                    "accuracy": rf_val_metrics["accuracy"],
                    "f1": rf_val_metrics["f1"],
                },
                "metrics": rf_bin_metrics,
                "slice_analysis": rf_bin_slices,
                "latency": rf_bin_latency,
                "training_time_s": rf_bin_time,
                "model_size_mb": rf_bin_size_mb,
            }
            with open(rf_bin_dir / "metrics.json", "w", encoding="utf-8") as f:
                json.dump(rf_bin_record, f, indent=2)
            del rf_bin, rf_train_scores, rf_val_scores, rf_test_scores
            gc.collect()

            # ---------------------------------------------------------
            # Model 3: Binary XGBoost Detector (Enterprise Champion)
            # ---------------------------------------------------------
            print(f"[{d_key}-{r_name}] [2/4] Training Binary XGBoost ({len(r_features)} features)...", flush=True)
            t0 = time.time()
            xgb_bin = XGBoostDetector(
                params={
                    "n_estimators": 100,
                    "max_depth": 6,
                    "learning_rate": 0.10,
                    "subsample": 0.8,
                    "colsample_bytree": 0.8,
                    "random_state": seed,
                    "eval_metric": "logloss",
                    "tree_method": "hist",
                    "n_jobs": n_workers,
                },
                feature_names=r_features,
            )
            xgb_bin.fit(
                X_train,
                y_train_bin,
                eval_set=[(X_val, y_val_bin)],
                early_stopping_rounds=10,
            )
            xgb_bin_time = time.time() - t0

            xgb_train_scores = xgb_bin.predict_proba(X_train)
            xgb_val_scores = xgb_bin.predict_proba(X_val)
            xgb_test_scores = xgb_bin.predict_proba(X_test)

            xgb_train_metrics = compute_binary_metrics(y_train_bin, xgb_train_scores)
            xgb_val_metrics = compute_binary_metrics(y_val_bin, xgb_val_scores)
            xgb_bin_metrics = compute_binary_metrics(y_test_bin, xgb_test_scores, with_bootstrap=True, seed=seed)
            xgb_bin_slices = compute_slice_error_analysis(y_test_bin, xgb_test_scores, test_fam)
            xgb_bin_latency = benchmark_single_flow_latency(xgb_bin, X_test, n_iters=100)
            xgb_shap_top = compute_xgb_treeshap_importance(xgb_bin, X_test, r_features, max_samples=1000)

            xgb_bin_dir = rung_dir / "binary_xgb"
            xgb_bin_dir.mkdir(parents=True, exist_ok=True)
            xgb_bin_model_path = xgb_bin_dir / "xgboost_binary.json"
            xgb_bin.save(xgb_bin_model_path)
            xgb_bin_size_mb = os.path.getsize(xgb_bin_model_path) / (1024 * 1024)
            if r_name == "R78":
                models_xgb_dir = REPO_ROOT / "models" / "xgboost"
                models_xgb_dir.mkdir(parents=True, exist_ok=True)
                xgb_bin.save(models_xgb_dir / f"xgboost_{d_key}_r78.json")

            xgb_bin_record = {
                "dataset": d_key,
                "rung": r_name,
                "model_type": "XGBoost_Binary",
                "features": r_features,
                "n_features": len(r_features),
                "total_columns_with_label": n_cols_with_label,
                "train_metrics": {
                    "accuracy": xgb_train_metrics["accuracy"],
                    "f1": xgb_train_metrics["f1"],
                },
                "val_metrics": {
                    "accuracy": xgb_val_metrics["accuracy"],
                    "f1": xgb_val_metrics["f1"],
                },
                "metrics": xgb_bin_metrics,
                "slice_analysis": xgb_bin_slices,
                "treeshap_top_features": xgb_shap_top,
                "latency": xgb_bin_latency,
                "training_time_s": xgb_bin_time,
                "model_size_mb": xgb_bin_size_mb,
            }
            with open(xgb_bin_dir / "metrics.json", "w", encoding="utf-8") as f:
                json.dump(xgb_bin_record, f, indent=2)
            del xgb_bin, xgb_train_scores, xgb_val_scores, xgb_test_scores
            gc.collect()

            # ---------------------------------------------------------
            # Task A2: Multiclass Attack Classification - Random Forest
            # ---------------------------------------------------------
            print(f"[{d_key}-{r_name}] [3/4] Training Multiclass Random Forest...", flush=True)
            t0 = time.time()
            rf_mc_clf = RandomForestClassifier(
                n_estimators=100,
                max_depth=16,
                class_weight="balanced",
                random_state=seed,
                n_jobs=n_workers,
            )
            rf_mc_clf.fit(X_train.to_numpy(dtype=np.float32, copy=False), train_fam)
            rf_mc_time = time.time() - t0

            X_test_np = X_test.to_numpy(dtype=np.float32, copy=False)
            rf_mc_preds = rf_mc_clf.predict(X_test_np)
            rf_mc_metrics = compute_multiclass_metrics(test_fam, rf_mc_preds, unique_families)
            rf_mc_latency = benchmark_single_flow_latency(rf_mc_clf, X_test_np, n_iters=100, is_multiclass=True)

            rf_mc_dir = rung_dir / "multiclass_rf"
            rf_mc_dir.mkdir(parents=True, exist_ok=True)
            rf_mc_model_path = rf_mc_dir / "multiclass_rf.joblib"
            rf_mc_wrapper = MulticlassAttackClassifier(
                model=rf_mc_clf,
                classes=unique_families,
                feature_names=r_features,
            )
            rf_mc_wrapper.save(rf_mc_model_path)
            rf_mc_size_mb = os.path.getsize(rf_mc_model_path) / (1024 * 1024)

            rf_mc_record = {
                "dataset": d_key,
                "rung": r_name,
                "model_type": "RandomForest_Multiclass",
                "features": r_features,
                "n_features": len(r_features),
                "total_columns_with_label": n_cols_with_label,
                "metrics": rf_mc_metrics,
                "latency": rf_mc_latency,
                "training_time_s": rf_mc_time,
                "model_size_mb": rf_mc_size_mb,
            }
            with open(rf_mc_dir / "metrics.json", "w", encoding="utf-8") as f:
                json.dump(rf_mc_record, f, indent=2)
            del rf_mc_clf, rf_mc_wrapper, rf_mc_preds
            gc.collect()

            # ---------------------------------------------------------
            # Task A2: Multiclass Attack Classification - XGBoost
            # ---------------------------------------------------------
            print(f"[{d_key}-{r_name}] [4/4] Training Multiclass XGBoost...", flush=True)
            t0 = time.time()
            xgb_mc_clf = xgb.XGBClassifier(
                n_estimators=100,
                max_depth=6,
                learning_rate=0.10,
                subsample=0.8,
                colsample_bytree=0.8,
                eval_metric="mlogloss",
                tree_method="hist",
                random_state=seed,
                n_jobs=n_workers,
            )
            xgb_mc_clf.fit(X_train.to_numpy(dtype=np.float32, copy=False), y_train_mc_enc)
            xgb_mc_time = time.time() - t0

            xgb_mc_enc_preds = xgb_mc_clf.predict(X_test_np)
            xgb_mc_preds = le.inverse_transform(xgb_mc_enc_preds)
            xgb_mc_metrics = compute_multiclass_metrics(test_fam, xgb_mc_preds, unique_families)
            xgb_mc_latency = benchmark_single_flow_latency(xgb_mc_clf, X_test_np, n_iters=100, is_multiclass=True)

            xgb_mc_dir = rung_dir / "multiclass_xgb"
            xgb_mc_dir.mkdir(parents=True, exist_ok=True)
            xgb_mc_model_path = xgb_mc_dir / "multiclass_xgboost.joblib"
            xgb_mc_wrapper = MulticlassAttackClassifier(
                model=xgb_mc_clf,
                classes=unique_families,
                feature_names=r_features,
            )
            xgb_mc_wrapper.save(xgb_mc_model_path)
            xgb_mc_size_mb = os.path.getsize(xgb_mc_model_path) / (1024 * 1024)

            xgb_mc_record = {
                "dataset": d_key,
                "rung": r_name,
                "model_type": "XGBoost_Multiclass",
                "features": r_features,
                "n_features": len(r_features),
                "total_columns_with_label": n_cols_with_label,
                "metrics": xgb_mc_metrics,
                "latency": xgb_mc_latency,
                "training_time_s": xgb_mc_time,
                "model_size_mb": xgb_mc_size_mb,
            }
            with open(xgb_mc_dir / "metrics.json", "w", encoding="utf-8") as f:
                json.dump(xgb_mc_record, f, indent=2)
            del xgb_mc_clf, xgb_mc_wrapper, xgb_mc_enc_preds, xgb_mc_preds, X_train, X_val, X_test, X_test_np
            gc.collect()

            # Store rung summary
            rung_summary = {
                "dataset": d_key,
                "rung": r_name,
                "feasible": True,
                "n_features": len(r_features),
                "total_columns_with_label": n_cols_with_label,
                "naive_baseline": {
                    "accuracy": dummy_metrics["accuracy"],
                    "f1": dummy_metrics["f1"],
                    "roc_auc": dummy_metrics["roc_auc"],
                },
                "logistic_regression": {
                    "train_accuracy": lr_train_metrics["accuracy"],
                    "val_accuracy": lr_val_metrics["accuracy"],
                    "accuracy": lr_test_metrics["accuracy"],
                    "precision": lr_test_metrics["precision"],
                    "recall": lr_test_metrics["recall"],
                    "f1": lr_test_metrics["f1"],
                    "fpr": lr_test_metrics["fpr"],
                    "roc_auc": lr_test_metrics["roc_auc"],
                    "pr_auc": lr_test_metrics["pr_auc"],
                    "bootstrap_ci": lr_test_metrics["bootstrap_ci"],
                    "training_time_s": lr_time,
                },
                "binary_rf": {
                    "train_accuracy": rf_train_metrics["accuracy"],
                    "train_f1": rf_train_metrics["f1"],
                    "val_accuracy": rf_val_metrics["accuracy"],
                    "val_f1": rf_val_metrics["f1"],
                    "accuracy": rf_bin_metrics["accuracy"],
                    "balanced_accuracy": rf_bin_metrics["balanced_accuracy"],
                    "precision": rf_bin_metrics["precision"],
                    "recall": rf_bin_metrics["recall"],
                    "f1": rf_bin_metrics["f1"],
                    "fpr": rf_bin_metrics["fpr"],
                    "fnr": rf_bin_metrics["fnr"],
                    "roc_auc": rf_bin_metrics["roc_auc"],
                    "pr_auc": rf_bin_metrics["pr_auc"],
                    "confusion_matrix": rf_bin_metrics["confusion_matrix"],
                    "bootstrap_ci": rf_bin_metrics["bootstrap_ci"],
                    "slice_analysis": rf_bin_slices,
                    "latency_median_ms": rf_bin_latency["median_ms"],
                    "throughput_flows_per_s": rf_bin_latency["throughput_flows_per_s"],
                    "training_time_s": rf_bin_time,
                    "size_mb": rf_bin_size_mb,
                },
                "binary_xgb": {
                    "train_accuracy": xgb_train_metrics["accuracy"],
                    "train_f1": xgb_train_metrics["f1"],
                    "val_accuracy": xgb_val_metrics["accuracy"],
                    "val_f1": xgb_val_metrics["f1"],
                    "accuracy": xgb_bin_metrics["accuracy"],
                    "balanced_accuracy": xgb_bin_metrics["balanced_accuracy"],
                    "precision": xgb_bin_metrics["precision"],
                    "recall": xgb_bin_metrics["recall"],
                    "f1": xgb_bin_metrics["f1"],
                    "fpr": xgb_bin_metrics["fpr"],
                    "fnr": xgb_bin_metrics["fnr"],
                    "roc_auc": xgb_bin_metrics["roc_auc"],
                    "pr_auc": xgb_bin_metrics["pr_auc"],
                    "confusion_matrix": xgb_bin_metrics["confusion_matrix"],
                    "bootstrap_ci": xgb_bin_metrics["bootstrap_ci"],
                    "slice_analysis": xgb_bin_slices,
                    "treeshap_top_features": xgb_shap_top[:10],
                    "latency_median_ms": xgb_bin_latency["median_ms"],
                    "throughput_flows_per_s": xgb_bin_latency["throughput_flows_per_s"],
                    "training_time_s": xgb_bin_time,
                    "size_mb": xgb_bin_size_mb,
                },
                "multiclass_rf": {
                    "accuracy": rf_mc_metrics["accuracy"],
                    "macro_f1": rf_mc_metrics["macro_f1"],
                    "weighted_f1": rf_mc_metrics["weighted_f1"],
                    "rare_class_recall": rf_mc_metrics["rare_class_recall"],
                    "latency_median_ms": rf_mc_latency["median_ms"],
                    "training_time_s": rf_mc_time,
                    "size_mb": rf_mc_size_mb,
                },
                "multiclass_xgb": {
                    "accuracy": xgb_mc_metrics["accuracy"],
                    "macro_f1": xgb_mc_metrics["macro_f1"],
                    "weighted_f1": xgb_mc_metrics["weighted_f1"],
                    "rare_class_recall": xgb_mc_metrics["rare_class_recall"],
                    "latency_median_ms": xgb_mc_latency["median_ms"],
                    "training_time_s": xgb_mc_time,
                    "size_mb": xgb_mc_size_mb,
                },
            }
            master_summary["datasets"][d_key]["rungs"][r_name] = rung_summary
            with open(summary_path, "w", encoding="utf-8") as f:
                json.dump(master_summary, f, indent=2)
            print(
                f"[+] Completed {d_key}-{r_name} ({len(r_features)} feats / {n_cols_with_label} cols): "
                f"LR Acc={lr_test_metrics['accuracy']:.4f} | "
                f"RF Acc={rf_bin_metrics['accuracy']:.4f} (F1={rf_bin_metrics['f1']:.4f}, {rf_bin_time:.1f}s) | "
                f"XGB Acc={xgb_bin_metrics['accuracy']:.4f} (F1={xgb_bin_metrics['f1']:.4f}, {xgb_bin_time:.1f}s) | "
                f"XGB MC Acc={xgb_mc_metrics['accuracy']:.4f} (MacroF1={xgb_mc_metrics['macro_f1']:.4f}, {xgb_mc_time:.1f}s)",
                flush=True,
            )

        del train_feats_base, val_feats_base, test_feats_base, y_train_bin, y_val_bin, y_test_bin, train_fam, val_fam, test_fam
        gc.collect()

    with open(summary_path, "w", encoding="utf-8") as f:
        json.dump(master_summary, f, indent=2)
    print(f"\n[✓] Master 79-Column Enterprise Feature Sweep Summary saved to: {summary_path}", flush=True)

    return master_summary


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Run XRL-IDARS Enterprise 79-Column Feature-Rung Sweep (CIC-IDS2017 & CSE-CIC-IDS2018 Only)"
    )
    parser.add_argument(
        "--datasets",
        nargs="+",
        default=["cicids2017", "cse_cic_ids2018"],
        help="Datasets to evaluate (cicids2017, cse_cic_ids2018 only)",
    )
    parser.add_argument(
        "--rungs",
        nargs="+",
        default=["R4", "R10", "R15", "R20", "R30", "R45", "R60", "R78"],
        help="Progressive feature rungs up to all 78 features + Label (79 columns)",
    )
    parser.add_argument(
        "--sample-limit",
        type=int,
        default=0,
        help="Max flow rows sampled per dataset (0 or None = full dataset population without subsampling)",
    )
    parser.add_argument(
        "--output-dir",
        type=str,
        default="results/feature_sweep",
        help="Target output directory",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=42,
        help="Random seed for reproducibility",
    )
    args = parser.parse_args()

    out_base = REPO_ROOT / args.output_dir
    out_base.mkdir(parents=True, exist_ok=True)
    effective_limit = args.sample_limit if (args.sample_limit and args.sample_limit > 0) else None

    print("==============================================================================")
    print("  XRL-IDARS Enterprise 79-Column Progressive Feature Sweep & Model Benchmark  ")
    print("==============================================================================")
    print(f"Datasets: {args.datasets} (UNSW-NB15 strictly excluded)")
    print(f"Rungs:    {args.rungs} (4 -> 10 -> 15 -> 20 -> 30 -> 45 -> 60 -> 78 features + Label = 79 cols)")
    print(f"Sample:   {effective_limit if effective_limit is not None else 'FULL_POPULATION (None)'}")
    print(f"Output:   {out_base}")
    print(f"Seed:     {args.seed}")

    run_sweep(
        datasets=args.datasets,
        rungs=args.rungs,
        output_base=out_base,
        sample_limit=effective_limit,
        seed=args.seed,
    )


if __name__ == "__main__":
    main()
