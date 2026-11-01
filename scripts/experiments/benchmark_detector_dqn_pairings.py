#!/usr/bin/env python3
"""Detector-to-DQN Integration and Compatibility Benchmark (78-Feature Enterprise Edition).

Evaluates canonical detector-to-DQN pairings on genuine held-out R78 test flows:
1. Pairing 1: Binary RF (78-feat) + Binary DQN (6D 4-Action)
2. Pairing 2: Binary XGBoost (78-feat Champion) + Binary DQN (6D 4-Action)
3. Pairing 3: Binary RF (78-feat) + Binary DQN (6D 3-Action)
4. Pairing 4: Binary XGBoost (78-feat Champion) + Binary DQN (6D 3-Action)
5. Pairing 5: Attack-Aware RF + Attack-Aware DQN (8D 4-Action)
6. Pairing 6: Attack-Aware XGBoost + Attack-Aware DQN (8D 4-Action)
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import sys
import time
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT / "src") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "src"))

import joblib
import numpy as np
import pandas as pd
import torch

from xrlids.datasets.loading import load_manifest
from xrlids.features.definitions import R10_FEATURES
from xrlids.features.enterprise_79col import R78_FEATURES, extract_enterprise_features
from xrlids.labels.contract import load_label_contract
from xrlids.models.multiclass_detector import MulticlassAttackClassifier
from xrlids.models.xgboost_detector import XGBoostDetector
from xrlids.preprocessing.cleaning import clean_dataset_frame
from xrlids.preprocessing.pipeline import Preprocessor
from xrlids.response.costs import AttackAwareCostEngine, CostRegime, ResearchCostEngine
from xrlids.response.dqn import DqnAgent, DqnPolicy
from xrlids.response.environment import FlowRecord, OfflineResponseSimulator
from xrlids.response.safety import DeterministicSafetyGate
from xrlids.response.state import AttackAwareStateBuilder, StateBuilder
from xrlids.response.types import Action, ActionSpaceMode, EpisodeSummary


def load_heldout_r78_dataframe(dataset_name: str, n_samples: int = 50_000) -> tuple[pd.DataFrame, pd.Series]:
    """Load held-out R78 feature DataFrame and binary labels from verified CSVs."""
    contract = load_label_contract()
    manifest = load_manifest()
    entry = next(d for d in manifest["datasets"] if d["key"] == dataset_name)
    v_files = [
        f
        for f in entry["files"]
        if f.get("status") == "verified" and "Thuesday-20-02" not in f["filename"]
    ]
    per_file = (n_samples // len(v_files)) + 3000

    feat_chunks: list[pd.DataFrame] = []
    y_chunks: list[pd.Series] = []
    for f in v_files:
        raw = pd.read_csv(REPO_ROOT / f["path"], nrows=per_file + 15_000, low_memory=False)
        slice_df = raw.tail(per_file).reset_index(drop=True)
        cleaned = clean_dataset_frame(slice_df, dataset_name, contract)
        if len(cleaned.frame) == 0:
            continue
        f_df = extract_enterprise_features(cleaned.frame, dataset_name, list(R78_FEATURES))
        fin = np.isfinite(f_df.to_numpy(dtype=np.float32)).all(axis=1)
        if not fin.any():
            continue
        feat_chunks.append(f_df.iloc[fin].reset_index(drop=True))
        y_chunks.append(cleaned.labels.binary.iloc[fin].astype(int).reset_index(drop=True))

    X = pd.concat(feat_chunks, ignore_index=True).iloc[:n_samples].reset_index(drop=True)
    y = pd.concat(y_chunks, ignore_index=True).iloc[:n_samples].reset_index(drop=True)
    return X, y


def load_dqn_policy_from_pt(
    checkpoint_path: Path,
    input_dim: int,
    action_mode: ActionSpaceMode,
    name: str,
) -> DqnPolicy:
    """Load a DqnPolicy from a saved PyTorch checkpoint."""
    agent = DqnAgent(input_dim=input_dim, action_mode=action_mode, hidden_dim=64)
    cp = torch.load(checkpoint_path, map_location="cpu", weights_only=False)
    state_dict = cp.get("online_net_state_dict", cp.get("model_state_dict", cp))
    agent.online_net.load_state_dict(state_dict)
    agent.online_net.eval()
    return DqnPolicy(agent=agent, deterministic=True, name=name)


def build_detector_flows(
    X_raw_78: pd.DataFrame,
    X_scaled_78: pd.DataFrame,
    X_scaled_10: pd.DataFrame,
    y_true: pd.Series,
    detector: Any,
    multiclass_clf: MulticlassAttackClassifier | None,
) -> list[FlowRecord]:
    """Score held-out flows with the specific detector to construct genuine FlowRecords."""
    scores = np.asarray(detector.predict_proba(X_scaled_78), dtype=np.float64)
    bps_col = "flow_bytes_per_s" if "flow_bytes_per_s" in X_raw_78.columns else X_raw_78.columns[0]
    bps_vals = np.nan_to_num(
        X_raw_78[bps_col].to_numpy(dtype=np.float64), nan=0.0, posinf=1e6, neginf=0.0
    )
    y_vals = y_true.to_numpy(dtype=int)

    if multiclass_clf is not None:
        raw_probs = multiclass_clf.model.predict_proba(X_scaled_10.to_numpy(dtype=np.float32))
        classes = np.array(getattr(multiclass_clf.model, "classes_", []))
        best_indices = np.argmax(raw_probs, axis=1)
        best_probs = np.max(raw_probs, axis=1)
        fams = classes[best_indices].astype(str)
        fams[best_probs < multiclass_clf.confidence_threshold] = "UNKNOWN"
        confs = best_probs.astype(float)
    else:
        fams = ["ATTACK" if float(s) >= 0.5 else "BENIGN" for s in scores]
        confs = [float(s) for s in scores]

    flows: list[FlowRecord] = []
    for i in range(len(scores)):
        flows.append(
            FlowRecord(
                flow_id=f"pair_flow_{i}",
                host_id=f"host_{i % 250}",
                true_label=int(y_vals[i]),
                attack_score=float(np.clip(scores[i], 0.0, 1.0)),
                flow_bytes_per_s=float(max(0.0, bps_vals[i])),
                attack_family=str(fams[i]),
                family_confidence=float(confs[i]),
            )
        )
    return flows


def evaluate_pairing(
    pairing_name: str,
    detector: Any,
    multiclass_clf: MulticlassAttackClassifier | None,
    dqn_policy: DqnPolicy,
    action_mode: ActionSpaceMode,
    state_builder_cls: type[StateBuilder],
    cost_engine_cls: type[ResearchCostEngine],
    X_raw_78: pd.DataFrame,
    X_scaled_78: pd.DataFrame,
    X_scaled_10: pd.DataFrame,
    y_true: pd.Series,
    seed: int = 42,
) -> dict[str, Any]:
    """Execute end-to-end evaluation for one detector-to-DQN pairing."""
    print(f"\n[+] Evaluating {pairing_name} across {len(X_scaled_78):,} held-out R78 flows...")
    t_start = time.time()
    flows = build_detector_flows(
        X_raw_78=X_raw_78,
        X_scaled_78=X_scaled_78,
        X_scaled_10=X_scaled_10,
        y_true=y_true,
        detector=detector,
        multiclass_clf=multiclass_clf,
    )

    cost_engine = cost_engine_cls(regime=CostRegime.STANDARD_ENTERPRISE)
    safety_gate = DeterministicSafetyGate(action_mode=action_mode)
    state_builder = state_builder_cls()

    latencies: list[float] = []
    latency_iters = min(100, len(flows))
    for i in range(latency_iters):
        row_78 = X_scaled_78.iloc[[i]]
        row_10 = X_scaled_10.iloc[i].to_dict()
        t0 = time.perf_counter()
        score = float(np.asarray(detector.predict_proba(row_78))[0])
        fam = "UNKNOWN"
        conf = score
        if multiclass_clf is not None:
            mc_pred = multiclass_clf.predict_family(row_10)
            fam = mc_pred.predicted_family
            conf = mc_pred.confidence

        c_state = state_builder.build_state(
            attack_score=score,
            flow_bytes_per_s=flows[i].flow_bytes_per_s,
            attack_family=fam,
            family_confidence=conf,
        )
        act = dqn_policy.predict_action(c_state, attack_score=score)
        safety_gate.enforce_safety(step=i, flow_id=f"lat_{i}", host_id=f"host_{i%250}", proposed_action=act)
        t1 = time.perf_counter()
        latencies.append((t1 - t0) * 1000.0)

    sim = OfflineResponseSimulator(
        flows=flows,
        cost_engine=cost_engine,
        safety_gate=DeterministicSafetyGate(action_mode=action_mode),
        state_builder=state_builder_cls(),
        action_mode=action_mode,
        random_seed=seed,
    )
    summary: EpisodeSummary = sim.run_policy(dqn_policy, episode_id=f"pairing_{pairing_name}")
    total_time = time.time() - t_start

    arr_lat = np.array(latencies)
    throughput_fps = float(len(flows) / max(0.001, total_time))

    contained = summary.contained_attacks
    uncontained = summary.uncontained_attacks
    containment_rate = float(contained / max(1, contained + uncontained) * 100.0)

    act_counts = summary.action_counts
    total_steps = max(1, summary.total_steps)
    alert_count = int(act_counts.get(Action.ALERT.name, 0))
    l1_auto_resolved_pct = float((total_steps - alert_count) / total_steps * 100.0)

    metrics = {
        "pairing_name": pairing_name,
        "detector_type": getattr(detector, "model_type", type(detector).__name__),
        "action_mode": action_mode.value,
        "is_attack_aware": multiclass_clf is not None,
        "dqn_input_dim": dqn_policy.agent.input_dim,
        "total_flows": summary.total_steps,
        "total_cost": round(summary.total_cost, 4),
        "mean_cost_per_flow": round(summary.mean_cost, 4),
        "l1_soc_auto_resolution_pct": round(l1_auto_resolved_pct, 2),
        "l1_soc_manual_alert_pct": round(float(alert_count / total_steps * 100.0), 2),
        "attack_containment_rate_pct": round(containment_rate, 2),
        "false_quarantine_rate_pct": round(summary.false_quarantine_rate * 100.0, 4),
        "business_availability_score_pct": round(summary.business_availability_score, 2),
        "action_chattering_index": round(summary.action_chattering_index, 4),
        "mitigation_delay_steps": round(summary.mitigation_delay, 2),
        "enforced_action_counts": act_counts,
        "safety_override_count": sum(summary.override_counts.values()),
        "safety_override_rate_pct": round(float(sum(summary.override_counts.values()) / total_steps * 100.0), 3),
        "throughput_flows_per_s": round(throughput_fps, 1),
        "latency_stats_ms": {
            "mean_ms": round(float(np.mean(arr_lat)), 3),
            "median_ms": round(float(np.median(arr_lat)), 3),
            "p95_ms": round(float(np.percentile(arr_lat, 95)), 3),
            "p99_ms": round(float(np.percentile(arr_lat, 99)), 3),
            "min_ms": round(float(np.min(arr_lat)), 3),
            "max_ms": round(float(np.max(arr_lat)), 3),
        },
    }

    print(
        f"    Mean Cost: {metrics['mean_cost_per_flow']:.4f} | "
        f"L1 Auto-Resolved: {metrics['l1_soc_auto_resolution_pct']:.2f}% | "
        f"Containment: {metrics['attack_containment_rate_pct']:.2f}% | "
        f"FQR: {metrics['false_quarantine_rate_pct']:.3f}% | "
        f"Latency Median: {metrics['latency_stats_ms']['median_ms']:.3f}ms"
    )
    return metrics


def main() -> None:
    parser = argparse.ArgumentParser(description="Detector-to-DQN Pairings Compatibility Benchmark")
    parser.add_argument("--test-sample", type=int, default=50000, help="Test flow sample count")
    parser.add_argument("--seed", type=int, default=42, help="Random seed")
    parser.add_argument("--out-dir", type=str, default="results/feature_sweep/pairings", help="Output directory")
    args = parser.parse_args()

    out_base = REPO_ROOT / args.out_dir
    out_base.mkdir(parents=True, exist_ok=True)

    X_raw_78, y_true = load_heldout_r78_dataframe("cicids2017", n_samples=args.test_sample)

    prep_78 = Preprocessor.load(REPO_ROOT / "results/feature_sweep/cicids2017/r78")
    X_scaled_78 = prep_78.transform(X_raw_78)

    prep_10 = Preprocessor.load(REPO_ROOT / "results/feature_sweep/cicids2017/r10")
    X_scaled_10 = prep_10.transform(X_raw_78[list(R10_FEATURES)].copy())

    rf_detector = joblib.load(REPO_ROOT / "models/rf/random_forest_cicids2017_r78.joblib")
    xgb_detector = XGBoostDetector.load(REPO_ROOT / "models/xgboost/xgboost_cicids2017_r78.json")
    mc_classifier = MulticlassAttackClassifier.load(REPO_ROOT / "models/multiclass/multiclass_rf_champion.joblib")

    dqn_4act_path = REPO_ROOT / "models/dqn/dqn_4action_best.pt"
    dqn_3act_path = REPO_ROOT / "models/dqn/dqn_3action_best.pt"
    dqn_b2_path = REPO_ROOT / "results/feature_sweep/dqn/track_b2_attack_aware/best_model.pt"

    policy_4act = load_dqn_policy_from_pt(
        dqn_4act_path, input_dim=6, action_mode=ActionSpaceMode.FOUR_ACTION, name="Track_B1_Binary_4Action_DQN"
    )
    policy_3act = load_dqn_policy_from_pt(
        dqn_3act_path, input_dim=6, action_mode=ActionSpaceMode.THREE_ACTION, name="Track_B1_Binary_3Action_DQN"
    )
    policy_b2 = load_dqn_policy_from_pt(
        dqn_b2_path, input_dim=8, action_mode=ActionSpaceMode.FOUR_ACTION, name="Track_B2_Attack_Aware_DQN"
    )

    print("=================================================================")
    print("  XRL-IDARS Detector-to-DQN Integration & Compatibility Benchmark")
    print("=================================================================")

    pairings = [
        ("Pairing_1_Binary_RF_4Action_DQN", rf_detector, None, policy_4act, ActionSpaceMode.FOUR_ACTION, StateBuilder, ResearchCostEngine),
        ("Pairing_2_Binary_XGBoost_4Action_DQN", xgb_detector, None, policy_4act, ActionSpaceMode.FOUR_ACTION, StateBuilder, ResearchCostEngine),
        ("Pairing_3_Binary_RF_3Action_DQN", rf_detector, None, policy_3act, ActionSpaceMode.THREE_ACTION, StateBuilder, ResearchCostEngine),
        ("Pairing_4_Binary_XGBoost_3Action_DQN", xgb_detector, None, policy_3act, ActionSpaceMode.THREE_ACTION, StateBuilder, ResearchCostEngine),
        ("Pairing_5_Attack_Aware_RF_8D_DQN", rf_detector, mc_classifier, policy_b2, ActionSpaceMode.FOUR_ACTION, AttackAwareStateBuilder, AttackAwareCostEngine),
        ("Pairing_6_Attack_Aware_XGBoost_8D_DQN", xgb_detector, mc_classifier, policy_b2, ActionSpaceMode.FOUR_ACTION, AttackAwareStateBuilder, AttackAwareCostEngine),
    ]

    pairings_results: dict[str, Any] = {}
    for p_name, det, mc, dqn_pol, act_mode, s_cls, c_cls in pairings:
        res = evaluate_pairing(
            pairing_name=p_name,
            detector=det,
            multiclass_clf=mc,
            dqn_policy=dqn_pol,
            action_mode=act_mode,
            state_builder_cls=s_cls,
            cost_engine_cls=c_cls,
            X_raw_78=X_raw_78,
            X_scaled_78=X_scaled_78,
            X_scaled_10=X_scaled_10,
            y_true=y_true,
            seed=args.seed,
        )
        pairings_results[p_name] = res

    out_json = out_base / "pairings_benchmark.json"
    with open(out_json, "w", encoding="utf-8") as f:
        json.dump(
            {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "n_flows_evaluated": len(X_scaled_78),
                "pairings": pairings_results,
            },
            f,
            indent=2,
        )

    out_md = out_base / "pairings_report.md"
    lines = [
        "# Detector-to-DQN Integration & Compatibility Benchmark (78-Feature Enterprise Edition)",
        "",
        f"- **Evaluated Flows**: `{len(X_scaled_78):,}` held-out `CIC-IDS2017` `R78` flows",
        "",
        "| Pairing | Detector | DQN Mode | Mean Cost | L1 SOC Auto-Resolved (%) | Attack Containment (%) | FQR (%) | Business Availability (%) | Median Latency (ms) |",
        "| :--- | :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |",
    ]
    for p_name, r in pairings_results.items():
        lines.append(
            f"| `{p_name}` | `{r['detector_type']}` | `{r['action_mode']}` ({r['dqn_input_dim']}D) | "
            f"`{r['mean_cost_per_flow']:.4f}` | **{r['l1_soc_auto_resolution_pct']:.2f}%** | "
            f"**{r['attack_containment_rate_pct']:.2f}%** | `{r['false_quarantine_rate_pct']:.3f}%` | "
            f"`{r['business_availability_score_pct']:.2f}%` | `{r['latency_stats_ms']['median_ms']:.3f}` |"
        )
    out_md.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"\n[✓] Saved pairings benchmark to {out_json} and {out_md}")


if __name__ == "__main__":
    main()
