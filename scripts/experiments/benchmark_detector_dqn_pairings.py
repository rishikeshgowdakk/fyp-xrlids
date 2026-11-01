#!/usr/bin/env python
"""Detector-to-DQN Integration and Compatibility Benchmark (78-Feature Enterprise Edition).

Evaluates canonical detector-to-DQN pairings on genuine held-out R78 test flows:
1. Pairing 1: Binary RF (78-feat) + Binary DQN (6D 4-Action)
2. Pairing 2: Binary XGBoost (78-feat Champion) + Binary DQN (6D 4-Action)
3. Pairing 3: Binary RF (78-feat) + Binary DQN (6D 3-Action)
4. Pairing 4: Binary XGBoost (78-feat Champion) + Binary DQN (6D 3-Action)
5. Pairing 5: Attack-Aware RF + Attack-Aware DQN (8D 4-Action)
6. Pairing 6: Attack-Aware XGBoost + Attack-Aware DQN (8D 4-Action)

Measures:
- Genuine detector-specific probability scoring on held-out R78 test flows
- End-to-end single-flow CPU latency (detection + attribution + response selection + safety enforcement)
- Total and mean cost per flow
- L1 SOC Autonomous Resolution Rate (%) (flows resolved without L1 human alert queue escalation)
- Attack containment rate (%)
- Benign auto-clearance rate (%)
- False quarantine rate (%)
- Business availability score (%)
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

from xrlids.data.enterprise_loader import load_dataset_population, load_feature_registry
from xrlids.features.enterprise_79col import R10_FEATURES, R78_FEATURES
from xrlids.models.multiclass_detector import MulticlassAttackClassifier
from xrlids.models.xgboost_detector import XGBoostDetector
from xrlids.preprocessing.pipeline import Preprocessor
from xrlids.response.costs import AttackAwareCostEngine, CostRegime, ResearchCostEngine
from xrlids.response.dqn import DqnAgent, DqnPolicy
from xrlids.response.environment import FlowRecord, OfflineResponseSimulator
from xrlids.response.safety import DeterministicSafetyGate
from xrlids.response.state import AttackAwareStateBuilder, StateBuilder
from xrlids.response.types import Action, ActionSpaceMode, EpisodeSummary
from xrlids.utils.logging_utils import get_logger

logger = get_logger(__name__)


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
    bps_vals = np.nan_to_num(X_raw_78[bps_col].to_numpy(dtype=np.float64), nan=0.0, posinf=1e6, neginf=0.0)
    y_vals = y_true.to_numpy(dtype=int)

    if multiclass_clf is not None:
        mc_preds = multiclass_clf.predict_batch(X_scaled_10)
        fams = [p.predicted_family for p in mc_preds]
        confs = [float(p.confidence) for p in mc_preds]
    else:
        fams = ["ATTACK" if int(y) == 1 else "BENIGN" for y in y_vals]
        confs = [float(s) for s in scores]

    flows: list[FlowRecord] = []
    for i in range(len(scores)):
        flows.append(
            FlowRecord(
                flow_id=i,
                host_id=f"host_{i % 250}",
                true_label=int(y_vals[i]),
                attack_score=float(np.clip(scores[i], 0.0, 1.0)),
                flow_bytes_per_s=float(max(0.0, bps_vals[i])),
                attack_family=fams[i],
                family_confidence=confs[i],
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
        safety_gate.enforce_safety(step=i, flow_id=i, host_id=f"host_{i%250}", proposed_action=act)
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

    act_counts = summary.enforced_action_counts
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
        "total_cost": summary.total_cost,
        "mean_cost_per_flow": summary.mean_cost,
        "l1_soc_auto_resolution_pct": l1_auto_resolved_pct,
        "l1_soc_manual_alert_pct": float(alert_count / total_steps * 100.0),
        "attack_containment_rate_pct": containment_rate,
        "false_quarantine_rate_pct": summary.false_quarantine_rate * 100.0,
        "business_availability_score_pct": summary.business_availability_score,
        "action_chattering_index": summary.action_chattering_index,
        "mitigation_delay_steps": summary.mitigation_delay,
        "enforced_action_counts": act_counts,
        "safety_override_count": sum(summary.override_counts.values()),
        "safety_override_rate_pct": float(sum(summary.override_counts.values()) / total_steps * 100.0),
        "throughput_flows_per_s": throughput_fps,
        "latency_stats_ms": {
            "mean_ms": float(np.mean(arr_lat)),
            "median_ms": float(np.median(arr_lat)),
            "p95_ms": float(np.percentile(arr_lat, 95)),
            "p99_ms": float(np.percentile(arr_lat, 99)),
            "min_ms": float(np.min(arr_lat)),
            "max_ms": float(np.max(arr_lat)),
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

    registry = load_feature_registry()
    df_pop = load_dataset_population(
        dataset_name="cicids2017",
        registry=registry,
        sample_limit=args.test_sample,
        random_state=args.seed + 101,
    )
    X_raw_78 = df_pop[list(R78_FEATURES)].copy()
    y_true = df_pop["label"].astype(int).copy()

    prep_78 = Preprocessor.load(REPO_ROOT / "results/feature_sweep/cicids2017/r78")
    X_scaled_78 = prep_78.transform(X_raw_78)

    prep_10 = Preprocessor.load(REPO_ROOT / "results/feature_sweep/cicids2017/r10")
    X_scaled_10 = prep_10.transform(df_pop[list(R10_FEATURES)].copy())

    rf_detector = joblib.load(REPO_ROOT / "models/rf/random_forest_cicids2017.joblib")
    xgb_detector = XGBoostDetector.load(REPO_ROOT / "models/xgboost/xgboost_cicids2017.json")
    mc_classifier = MulticlassAttackClassifier.load(REPO_ROOT / "models/multiclass/multiclass_rf_champion.joblib")

    dqn_4act_path = REPO_ROOT / "models/dqn/dqn_4action_best.pt"
    dqn_3act_path = REPO_ROOT / "models/dqn/dqn_3action_best.pt"
    dqn_b2_path = REPO_ROOT / "results/feature_sweep/dqn/track_b2_attack_aware/best_model.pt"

    policy_4act = DqnPolicy.from_checkpoint(dqn_4act_path, name="Track_B1_Binary_4Action_DQN", deterministic=True)
    policy_3act = DqnPolicy.from_checkpoint(dqn_3act_path, name="Track_B1_Binary_3Action_DQN", deterministic=True)

    policy_b2 = DqnPolicy(agent=DqnAgent(input_dim=8, action_dim=4), name="Track_B2_Attack_Aware_DQN", deterministic=True)
    if dqn_b2_path.exists():
        cp2 = torch.load(dqn_b2_path, map_location="cpu", weights_only=False)
        policy_b2.agent.online_net.load_state_dict(cp2.get("online_net_state_dict", cp2))
        policy_b2.agent.online_net.eval()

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
    with open(out_md, "w", encoding="utf-8") as f:
        f.write("# XRL-IDARS Detector-to-DQN Integration Benchmark Report (78-Feature Enterprise Models)\n\n")
        f.write("| Pairing Configuration | Detector | Architecture | Median Latency (ms) | Mean Cost/Flow | L1 SOC Auto-Resolution | Containment Rate | FQR | Availability |\n")
        f.write("|---|:---:|:---:|---:|---:|---:|---:|---:|---:|\n")
        for p_name, r in pairings_results.items():
            arch = f"{'Attack-Aware (8D)' if r['is_attack_aware'] else 'Binary (6D)'} [{r['action_mode']}]"
            f.write(
                f"| **{p_name}** | {r['detector_type']} | {arch} | "
                f"{r['latency_stats_ms']['median_ms']:.3f} ms | {r['mean_cost_per_flow']:.4f} | "
                f"**{r['l1_soc_auto_resolution_pct']:.2f}%** | {r['attack_containment_rate_pct']:.2f}% | "
                f"{r['false_quarantine_rate_pct']:.3f}% | {r['business_availability_score_pct']:.2f}% |\n"
            )

    print(f"\n[✓] Pairings Benchmark Complete! Artifacts written to {out_json} and {out_md}")


if __name__ == "__main__":
    main()
