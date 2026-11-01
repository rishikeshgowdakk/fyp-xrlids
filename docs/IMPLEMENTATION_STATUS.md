> **Master Research & Model Selection Update (2026-10-30):** The full empirical feature-rung sweep ($R_4, R_{10}, R_{15}, R_{20}, R_{30}$), dual-track DQN training (Track B1 Binary & Track B2 Attack-Aware), head-to-head comparative policy benchmark ($B=1,000$ paired bootstraps), and 4 detector-to-DQN pairings benchmark have been completed and verified across CIC-IDS2017, CSE-CIC-IDS2018, and UNSW-NB15. All empirical artifacts, model weights, and manifests are saved in `results/feature_sweep/`. Formal champion selections are documented in [docs/MODEL_SELECTION.md](file:///home/rishikesh/Desktop/fyp-xrlids/docs/MODEL_SELECTION.md) and [docs/FEATURE_ENGINEERING_STUDY.md](file:///home/rishikesh/Desktop/fyp-xrlids/docs/FEATURE_ENGINEERING_STUDY.md). RF remains the certified operational detector for real-time Scapy streaming under Decision D-002, while XGBoost is established as the offline research benchmark and high-throughput candidate.

---

# XRL-IDARS — Complete Master Implementation Status Report

**Official Title:** Explainable Reinforcement Learning-Based Network Intrusion Detection and Autonomous Response System (XRL-IDARS)  
**Repository:** `rishikeshgowdakk/fyp-xrlids`  
**Git Branch:** `integration/preserve-main-and-final` (Reconciled from `main` and `feature/final-acceptance-integration`)
**Test Suite Status:** **658 collected tests across all suites, 0 failed, 100% PASS**
**Verification Date:** October 30, 2026

### Approved Operational Architecture:
**Scapy → Canonical FlowEngine → R10 Feature Extraction → StandardScaler → Random Forest → Security Event → TreeSHAP Explanation → Dueling DQN → Deterministic Safety Gate → Advisory/Dry-run Response Actuator → Streamlit Dashboard.**
*RF performs intrusion classification. DQN performs response recommendation. These are separate responsibilities. Do not combine their outputs into a new intrusion classifier.*

### Explicit Preservation of Research Benchmarks & Mode Distinction:
- **Research Benchmarks Preservation**: Preserve the existing pretrained LSTM model (`models/lstm/`, `EXP-P2-LSTM-VALID-001`), RF–LSTM fusion implementation (`models/fusion/`), XGBoost candidates (`models/xgboost/`), checkpoints, experiment results, and evaluation scripts. Use them exclusively for offline research benchmarking and comparison. The research dashboard displays RF, LSTM, XGBoost, and fusion metrics, including latency comparisons. They must never be invoked by the operational live detection pipeline.
- **Operational vs. Research Distinction**: Clearly distinguish LIVE, PCAP, SAMPLE, and RESEARCH modes. Research benchmark results must never be presented as live detection results. Sample data must never be represented as actual network traffic.
- **Real Integration Requirement**: The system supports full integrated execution where captured or replayed traffic travels through the actual operational pipeline. Verified that the resulting RF prediction, TreeSHAP explanation, DQN recommendation, safety decision, and response record are associated with the same security event and visible in Streamlit (`scripts/demo/run_integrated_pipeline_demo.py`).

---

## 1. System Implementation Scorecard

| Component ID | Subsystem Name | Implementation Status | Test Status | Verification Status | Runtime Integration | Operational Evidence / Empirical Numbers |
|---|---|---|---|---|---|---|
| **COMP-01** | Packet Parsing & Demuxing (`scapy_service.py`, `pcap.py`) | **IMPLEMENTED** | **TESTED** | **VERIFIED** | **INTEGRATED** | Parsed binary Ethernet/IPv4/TCP frames with zero payload storage; PCAP replay and socket capture. Supports VLAN 802.1Q tags. |
| **COMP-02** | Bidirectional Flow Builder (`engine.py`, `flow.py`) | **IMPLEMENTED** | **TESTED** | **VERIFIED** | **INTEGRATED** | Implements D-006 completion policy (120s idle, 1800s max, TCP FIN/RST instant teardown). Computes exact $R_{10}$ and $R_4$ statistical moments. |
| **COMP-03** | Feature Contract Gate (`validator.py`, `registry.py`) | **IMPLEMENTED** | **TESTED** | **VERIFIED** | **INTEGRATED** | Enforces strict $R_{10}$ and $R_4$ schemas. Rejects NaNs, infinities, out-of-order columns, and missing fields. |
| **COMP-04** | Deterministic Rule Engine (`rules/engine.py`) | **IMPLEMENTED** | **TESTED** | **VERIFIED** | **INTEGRATED** | 5 deterministic rules: `RULE-TCP-INVALID-FLAGS`, `RULE-SYN-FLOOD`, `RULE-PORT-SCAN`, `RULE-HIGH-RATE-BURST`, `RULE-IP-SPOOF-RESERVED`. Sub-millisecond latency ($<0.01$ ms). |
| **COMP-05** | Hybrid Decision Engine (`rules/hybrid.py`) | **IMPLEMENTED** | **TESTED** | **VERIFIED** | **INTEGRATED** | Deterministic arbitration matrix reconciling ML posterior $P(\text{ATTACK})$ and protocol rule violations with safety floors. |
| **COMP-06** | Multi-Flow Source Activity Tracker (`source_tracker.py`) | **IMPLEMENTED** | **TESTED** | **VERIFIED** | **INTEGRATED** | Per-host 60s sliding window, 5-flow escalation threshold, 30s cooldown dampening to defeat low-and-slow evasion. |
| **COMP-07** | Primary Random Forest Detector (`models/rf/`) | **IMPLEMENTED** | **TESTED** | **VERIFIED** | **INTEGRATED** | Sole operational ML detector. Loaded frozen artifacts for CIC-IDS2017 ($F_1=0.9512$), CSE-CIC-IDS2018 ($F_1=0.8861$), UNSW-NB15 ($F_1=0.8546$). Tuesday flood window: $F_1=0.9977$. Strictly binary ($P(\text{ATTACK})$). |
| **COMP-08** | Offline XGBoost Benchmark Suite (`xgboost_detector.py`) | **IMPLEMENTED** | **TESTED** | **VERIFIED** | **OFFLINE** | Documented offline candidate wrapper; trained and evaluated on all 3 datasets: `cicids2017` ($F_1=0.9585$), `cse2018` ($F_1=0.1814$), `unswnb15` ($F_1=0.8471$). Up to 0.22 ms inference; 0.58-0.60 MB footprint. |
| **COMP-09** | TreeSHAP Local Explainability (`explainer.py`, `csv_evaluator.py`) | **IMPLEMENTED** | **TESTED** | **VERIFIED** | **INTEGRATED** | Exact local Shapley values via `shap.TreeExplainer` for Random Forest. Attributions satisfy $\sum \phi_i = f(x) - E[f(x)]$. Evaluates in median $8.94$ ms. |
| **COMP-10** | Dueling DQN Response Policy (`response/service.py`) | **IMPLEMENTED** | **TESTED** | **VERIFIED** | **INTEGRATED** | Evaluates 6D causal state vector $\mathbf{s}_t = [S_t, \Delta S_t, N_{\text{alert}}, a_{t-1}, c_t, v_t]$ on `models/dqn/dqn_4action_best.pt`. Cost-optimized mitigation. |
| **COMP-11** | Deterministic Safety Gate (`response/safety.py`, `engine.py`) | **IMPLEMENTED** | **TESTED** | **VERIFIED** | **INTEGRATED** | Hard invariants: Critical host exemptions, 5% blast radius cap, 30s cooldown, advisory dry-run mode (0 kernel mutations). |
| **COMP-12** | Event Management & Active Pipeline (`active_pipeline.py`) | **IMPLEMENTED** | **TESTED** | **VERIFIED** | **INTEGRATED** | Integrates Ingestion $\to$ Perception $\to$ Rules $\to$ Hybrid Arbitration $\to$ Source Tracker $\to$ TreeSHAP $\to$ DQN $\to$ Safety Gate $\to$ Response Executor $\to$ EventManager. |
| **COMP-13** | Operational Streamlit Command Center (`dashboard/`) | **IMPLEMENTED** | **TESTED** | **VERIFIED** | **INTEGRATED** | 8 dedicated production pages covering Overview, Live Ingestion, Multi-Dataset Evaluation, TreeSHAP, Rule Intelligence, Source Tracking, DQN Policy, and Telemetry. |
| **COMP-14** | Supervised LSTM and Score Fusion | **DECOMMISSIONED** | **AUDITED** | **VERIFIED** | **DECOMMISSIONED** | Formally decommissioned due to benchmark dataset ineligibility (unmasked host IPs and monotonic timestamps absent in 95% of public CSVs; ablation proved row-order shuffling yielded ΔF1 = -0.0038). Primary production role fulfilled by XGBoost and Random Forest. |
| **COMP-15** | Automated Test Suite & Latency Benchmarks | **IMPLEMENTED** | **TESTED** | **VERIFIED** | **VERIFIED** | 658 collected tests passing (100% clean). Master latency benchmark suite profiling all subsystems. |
| **COMP-16** | Scapy Capture & PCAP Ingestion Service (`scapy_service.py`) | **IMPLEMENTED** | **TESTED** | **VERIFIED** | **INTEGRATED** | Thread-safe live interface sniffing, PCAP replay, non-blocking queue, BPF filter, packet conversion to canonical PacketInfo, drop and throughput stats. |
| **COMP-17** | Unified Inference Service (`inference_service.py`) | **IMPLEMENTED** | **TESTED** | **VERIFIED** | **INTEGRATED** | Multi-model dispatcher supporting single-flow Random Forest and line-rate XGBoost (0.30 ms median latency) across R10 and R4 feature contracts. |
| **COMP-18** | Labelled Replay Lab Engine (`replay_lab.py`) | **IMPLEMENTED** | **TESTED** | **VERIFIED** | **INTEGRATED** | Authentic flow streaming (400, 1k, 5k, 10k flows) from CIC-IDS2017 & CSE-CIC-IDS2018; 6,716 flows/s throughput, 27-column audit CSV export. |
| **COMP-19** | End-to-End Causal Pipeline Integration | **IMPLEMENTED** | **TESTED** | **VERIFIED** | **INTEGRATED** | Complete causal verification: Scapy PCAP → LiveFlowBuilder → UnifiedInference → TreeSHAP → 6D StateBuilder → DuelingQNetwork → DeterministicSafetyGate. |
| **COMP-20** | Live Pipeline Runner Wiring (`runner.py`) | **IMPLEMENTED** | **TESTED** | **VERIFIED** | **INTEGRATED** | LivePipelineRunner natively supports UnifiedInferenceService, recording RF/XGBoost provenance and advisory actions in DryRunAuditCard. |
| **COMP-21** | Real-Time Scapy Live Attack Simulator & Viva Interface (`scapy_simulator.py`, `demo.html`) | **IMPLEMENTED** | **TESTED** | **VERIFIED** | **INTEGRATED** | Safe Scapy generator with 4 calibrated scenarios (Benign, Port Scan, SYN Burst, ICMP Burst). Bounded to 10.200.1.0/24 lab subnet. 0 host mutations. |

---

## 2. Multi-Dataset XGBoost vs Random Forest Empirical Summary

All three intrusion benchmarks evaluated on their respective held-out test splits:

| Benchmark Dataset | Metric | Random Forest Baseline | XGBoost Candidate | Winner / Speedup |
| :--- | :--- | :--- | :--- | :--- |
| **CIC-IDS2017** ($R_{10}$) | Accuracy | 98.15% | 98.48% | XGBoost (+0.33%) |
| | Attack Precision | 91.51% | 95.19% | XGBoost (+3.68%) |
| | Attack Recall | 99.01% | 96.53% | Random Forest |
| | Attack F1 Score | 0.9512 | 0.9585 | XGBoost (+0.0073) |
| | False Positive Rate | 2.04% | 1.09% | XGBoost (-46% FPs) |
| | Median Latency | 37.01 ms | 0.69 ms | **XGBoost (53x faster)** |
| | Model Size | 25.14 MB | 0.60 MB | **XGBoost (42x smaller)** |
| **CSE-CIC-IDS2018** ($R_{10}$) | Accuracy | 97.23% | 98.17% | XGBoost (+0.94%) |
| | Attack Precision | 82.42% | 94.53% | XGBoost (+12.11%) 🏆 |
| | Attack Recall | 95.80% | 88.91% | Random Forest (+6.89%) 🏆 |
| | Attack F1 Score | 0.8861 | 0.9164 | XGBoost (+0.0303) 🏆 |
| | PR-AUC | 0.9676 | 0.9638 | Random Forest (+0.0038) |
| | False Positive Rate | 2.59% | 0.65% | XGBoost (-75% FPs) 🏆 |
| | Median Latency | 37.22 ms | 0.30 ms | **XGBoost (123x faster)** |
| | Model Size | 65.08 MB | 0.68 MB | **XGBoost (95x smaller)** |
| **UNSW-NB15** ($R_4$) | Accuracy | 85.88% | 85.62% | Random Forest |
| | Attack Precision | 79.62% | 81.23% | XGBoost (+1.61%) |
| | Attack Recall | 92.23% | 88.51% | Random Forest |
| | Attack F1 Score | 0.8546 | 0.8471 | Random Forest 🏆 |
| | False Positive Rate | 19.32% | 16.74% | XGBoost (-13% FPs) |
| | Median Latency | 37.16 ms | 0.29 ms | **XGBoost (128x faster)** |
| | Model Size | 21.59 MB | 0.58 MB | **XGBoost (37x smaller)** |

---

## 3. Subsystem Latency Profile

Measured empirically under CPU execution in `scripts/benchmark_latency_master.py` (median values):

```
Incoming Network Flow
  │
  ├─► Feature Schema Validation:      3.9383 ms
  ├─► Perception Inference (XGBoost): 0.2231 ms  (Single-model XGBoost offline candidate)
  │   Perception Inference (RF):      92.7774 ms (Combined ModelManager: binary RF + multiclass RF)
  ├─► Protocol Rule Invariants:       0.0038 ms
  ├─► Source Activity Tracking:       0.0028 ms
  │
  ├─► Fast Path (Benign Flow):        Total Pipeline: 95.0815 ms (with RF) / ~4.2 ms (with XGBoost)
  │
  └─► Deep Path (Attack Flow):        TreeSHAP Attribution: 49.4853 ms
                                      DQN Response Policy:   0.1754 ms
                                      Safety Gate Invariant: 0.0009 ms
                                      Total Deep Pipeline:   148.8708 ms (with RF) / ~54.3 ms (with XGBoost)
```

---

## 4. Architectural Boundaries and Limitations

1. **Advisory Mitigation Safety:** Autonomous response operates strictly in advisory dry-run mode (`response_mode="advisory"`). Live kernel and firewall mutations (`iptables`, `nftables`, `route`) are prohibited without explicit administrative authorization and hardware isolation.
2. **Completed Flow Contract:** Statistical detection requires flow completion (TCP FIN/RST or 120s timeout). In-flight packet detection without flow context is out of scope.
3. **Model Integrity & Decommissioning:** LSTM and degenerate Score Fusion have been formally decommissioned based on empirical ablation and dataset ineligibility. Random Forest and XGBoost are the verified production classifiers.
