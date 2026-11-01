# XRL-IDARS

**Explainable Reinforcement Learning-Based Intrusion Detection and Autonomous Response System**

**Thematic Area:** Cybersecurity, Privacy & Digital Trust  
**Institution:** JSS Academy of Technical Education, Bengaluru — Dept. of Computer Science & Engineering  
**Project Guide:** Dr. P. B. Mallikarjuna, Professor, Dept. of CSE  
**Team Members:**
- Rishikesh Gowda K K (`1JS23CS136`)
- Sharanya M (`1JS23CS153`)
- Sudarshan (`1JS23CS173`)
- Suraj Rao G (`1JS23CS174`)

[![Tests](https://img.shields.io/badge/Tests-720%2B%20Passed-brightgreen)](tests/)
[![Python](https://img.shields.io/badge/Python-3.12%20%7C%203.14-blue)](https://www.python.org/)
[![License](https://img.shields.io/badge/License-Academic-lightgrey)](LICENSE)
[![Architecture](https://img.shields.io/badge/Architecture-XGBoost%20Champion%20%2B%20RF%20Challenger%20%2B%20TreeSHAP%20%2B%20DQN-orange)](docs/architecture/SYSTEM_ARCHITECTURE.md)

> **Operational Truth & Architecture Baseline:**
> - **Full 79-Column (`R78`) & Live (`R10`) Champion Detector:** Trained end-to-end across all 8 progressive feature rungs (`R4`, `R10`, `R15`, `R20`, `R30`, `R45`, `R60`, `R78` — up to all **79 columns**: 78 predictive CICFlowMeter features + 1 `Label` column) on **100% of the clean populations** of **CIC-IDS2017** (`1,775,411` flows) and **CSE-CIC-IDS2018** (`4,145,235` flows). **XGBoost (`models/xgboost/`)** is promoted as the **Primary Production Champion** (`99.89%` accuracy / `0.9970` F1 / `0.04%` FPR on CIC-IDS2017 `R78`; `98.97%` accuracy / `0.9678` F1 / `0.02%` FPR on CSE-CIC-IDS2018 `R78`; `98.30%` accuracy / `0.9553` F1 on live `R10`), with **Random Forest (`models/rf/`)** retained as the **Audit Challenger** (`99.85%` on CIC-IDS2017 `R78`, `98.64%` on CSE-CIC-IDS2018 `R78`).
> - **Decommissioned Legacy Sequence Fusion:** Legacy LSTM and convex score-fusion paths have been formally retired due to zero sequential order gain on tabular flow exports and cold-start window blindness.
> - **Mode Distinction:** LIVE, PCAP, SAMPLE, and RESEARCH modes are explicitly separated across the backend and dashboards. Research benchmark results are never presented as live detection results.

---

## 🎬 Open Day 2026 Exhibition Video & Demonstration

| Demonstration Artifact | Resource / Direct Link | Description |
| :--- | :---: | :--- |
| **Official Demo Video** | [▶️ Watch Demo MP4 (98s)](artifacts/open_day_2026/XRL_IDARS_Open_Day_Demo.mp4) | Full HD 1080p 30 FPS video with professional natural-pace voiceover |
| **Demonstration Script** | [📄 Video Storyboard & Script](artifacts/open_day_2026/VIDEO_SCRIPT.md) | Word-for-word 7-scene narration and millisecond synchronization index |
| **Recording & QA Report** | [📊 Recording QA Report](artifacts/open_day_2026/RECORDING_REPORT.md) | Full audit of live backend execution, Scapy ingestion, and model checkpoints |
| **Synchronized Subtitles** | [💬 Subtitles (SRT)](artifacts/open_day_2026/XRL_IDARS_Subtitles.srt) | Standard SubRip subtitle track with precise timestamps |
| **Poster QR Code** | [📱 QR Code Image](artifacts/open_day_2026/QR_CODE_DEMO_VIDEO.png) | High-resolution QR Code linking to repository video deliverables |
| **Video Thumbnail** | [🖼️ 1080p Thumbnail](artifacts/open_day_2026/THUMBNAIL.png) | High-resolution poster title card and institutional branding |

<p align="center">
  <a href="artifacts/open_day_2026/XRL_IDARS_Open_Day_Demo.mp4">
    <img src="artifacts/open_day_2026/THUMBNAIL.png" alt="XRL-IDARS Open Day 2026 Video Demonstration" width="750" style="border-radius: 8px; box-shadow: 0 4px 20px rgba(0,0,0,0.5);">
  </a>
  <br>
  <em>Official JSSATE Bengaluru Exhibition Demonstration (97.80s &bull; Full HD 1080p &bull; Voiceover &bull; Subtitles Available)</em>
</p>

---

## Start Here

| Document | What it covers |
|---|---|
| [Full 79-Column ML Lifecycle](docs/ENTERPRISE_79COL_ML_LIFECYCLE.md) | Full-population (`R4` $\to$ `R78`, 79 columns) progressive ML training & evaluation |
| [Practical Model Audit Report](docs/ENTERPRISE_79COL_AUDIT_REPORT.md) | 178-check independent forensic & code-level authenticity audit of all 32 trained models |
| [System Architecture](docs/architecture/SYSTEM_ARCHITECTURE.md) | Authoritative operational pipeline, data flows, and safety boundaries |
| [Implementation Status](docs/IMPLEMENTATION_STATUS.md) | 21-component master status scorecard and verification evidence |
| [Comprehensive Test Report](docs/TEST_REPORT.md) | Authoritative test suite progression and coverage |
| [Model Selection](docs/MODEL_SELECTION.md) | Formal champion selections across all ML and RL categories |
| [Feature Engineering Study](docs/FEATURE_ENGINEERING_STUDY.md) | Empirical evaluation across progressive feature rungs ($R_4 \to R_{78}$) |
| [XGBoost vs Random Forest](docs/WHY_XGBOOST.md) | Reconciled empirical cross-dataset comparison and latency analysis |
| [Autonomous Response Validation](docs/AUTONOMOUS_RESPONSE_VALIDATION.md) | DQN audit, 6D causal state vector, and closed-loop transition verification |
| [Final Engineering Acceptance](docs/FINAL_ENGINEERING_ACCEPTANCE.md) | Definitive technical acceptance audit, safety rules, and execution evidence |
| [Exhibition & Viva Guide](docs/academic/VIVA_PREPARATION.md) | 15 detailed questions and answers for academic project defense |

---

## 1. Project Overview & Motivation

Traditional Network Intrusion Detection Systems (NIDS) suffer from three critical bottlenecks:
1. **Opaque "Black-Box" Decisions**: Deep neural network detectors provide high detection rates but fail to explain why a packet flow was flagged, forcing security analysts to sift through thousands of uncontextualized alerts.
2. **The Temporal Sequence Dilemma**: Many recent academic proposals apply complex recurrent neural networks (LSTMs, GRUs) to network intrusion detection. However, empirical evaluation demonstrates that maintaining stateful per-host sequence buffers introduces severe **cold-start blindness** (flows 1 to 4 remain undetected) and exposes the NIDS to **state-exhaustion denial of service**, with negligible accuracy gains over tabular tree ensembles ($+0.19\%$ F1).
3. **Risks of Autonomous Mitigation**: Unconstrained reinforcement learning agents can isolate critical network infrastructure (gateways, DNS) or induce mass network blackouts during spoofed flood attacks.

**XRL-IDARS resolves these bottlenecks** by employing a high-throughput **XGBoost Primary Production Champion** (`< 1.6 ms` inference, `99.89%` detection, `< 0.04%` false-positive rate) paired with a **Random Forest Audit Challenger**, providing real-time **TreeSHAP** local explanations, and deploying a **Causal Dueling Deep Q-Network (DQN)** for closed-loop response governed by a deterministic safety gate.

---

## 2. Approved Operational Architecture

```mermaid
graph TD
    A[Raw Network Traffic / PCAP Replay] --> B[Scapy Ingestion Engine]
    B --> C[Canonical FlowEngine - Bidirectional 5-Tuple]
    C --> D[Feature Extraction - R78 Full / R10 Live]
    D --> E[StandardScaler Transform]
    D --> F[Deterministic Rule Engine - RFC 793/1122]
    E --> G[XGBoost Production Champion / RF Challenger]
    G --> H[Hybrid Decision Arbitration]
    F --> H
    H --> I[Source Activity Tracker - 60s Sliding Window]
    I --> J[TreeSHAP Local Explainability Engine]
    I --> K[6D Causal State Builder]
    K --> L[Dueling Deep Q-Network - 3 / 4 Actions]
    L --> M[Deterministic Safety Gate - Invariant Shield]
    M --> N[Advisory / Dry-Run Response Actuator]
    J --> O[SOC Operations Console]
    N --> O
```

### Separation of Concerns:
- **Detection Model (Perception):** Estimates binary threat posterior $P(\text{ATTACK}) \in [0, 1]$ using the XGBoost production champion (or Random Forest audit challenger).
- **TreeSHAP (Explainability):** Explains the tree-based detector's local feature attributions ($\sum \phi_i = f(x) - E[f(x)]$). It does not explain the DQN policy.
- **Dueling DQN (Response):** Recommends optimal response action from a 6D causal state vector $\mathbf{s}_t = [S_t, \Delta S_t, N_{\text{alert}}, a_{t-1}, c_t, v_t] \in \mathbb{R}^6$ conditioned on the detector's probability stream.
- **Safety Gate (Shielding):** Enforces critical host exemptions, 30s cooldown, 5% blast-radius circuit breaker, and advisory dry-run mode (0 uncommanded kernel mutations).

---

## 3. Feature Contracts & Dataset Scope

- **Dataset Scope (2 Datasets)**: Full-population models are trained and evaluated strictly on **CIC-IDS2017** (`1.77M` flows) and **CSE-CIC-IDS2018** (`4.14M` flows). **UNSW-NB15 is strictly excluded** from 79-column models because its exporter lacks the required 78 CICFlowMeter feature vectors.
- **$R_{78}$ (Full 79-Column / 78 Predictive Features Contract):** Complete feature contract spanning all statistical flow dynamics, inter-arrival times, packet length distributions, and bidirectional flag ratios (78 features + 1 `Label` column).
- **$R_{10}$ (Line-Rate Live 10-Feature Contract):** Used for real-time live network capture and line-rate micro-benchmarking:
  `flow_duration_ms`, `flow_packets_per_s`, `flow_bytes_per_s`, `packet_length_mean`, `packet_length_std`, `syn_count`, `ack_count`, `rst_count`, `fin_count`, `syn_ack_ratio`.
- **$R_4$ (Degraded 4-Feature Contract):** Used strictly for historical benchmark compatibility on UNSW-NB15:
  `flow_duration_ms`, `flow_packets_per_s`, `flow_bytes_per_s`, `packet_length_mean`.

The exact feature schemas and ordering are defined in `src/xrlids/features/definitions.py`. A model must always be paired with its matching train-fitted preprocessor.

---

## 4. Quick Start Guide

### 1. Installation & Environment Setup
```bash
git clone https://github.com/rishikeshgowdakk/fyp-xrlids.git
cd fyp-xrlids

python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt
pip install -e ".[dev]"
```

### 2. Verify System & Model Integrity (One-Command Exhibition Verification)
```bash
.venv/bin/python scripts/verify_fresh_clone_exhibition.py
```
*Expected Result:* **12/12 canonical model checkpoints verified (SHA-256 integrity), PCAP ingestion confirmed, API endpoints live, safety gates verified, OVERALL VERDICT: PASS**.

### 3. Run Complete Verification Test Suite
```bash
.venv/bin/pytest tests/ -v -ra --tb=short
```
*Expected Result:* **700+ passed, 0 failed, 100% pass rate**.

### 4. Optional: PostgreSQL Persistent Event Storage
By default, XRL-IDARS operates fully offline with an in-memory ring buffer and append-only JSONL audit logging (`XRLIDS_STORAGE_MODE=memory` or `auto`).
To enable persistent PostgreSQL event storage across application restarts:
```bash
# Launch PostgreSQL via Docker Compose:
docker compose up -d postgres

# Or configure environment variables for an existing PostgreSQL instance:
export POSTGRES_HOST=localhost
export POSTGRES_PORT=5432
export POSTGRES_DB=xrlids
export POSTGRES_USER=xrlids_user
export POSTGRES_PASSWORD=your_password
export XRLIDS_STORAGE_MODE=auto

# See detailed documentation in docs/database/POSTGRES_SETUP.md
```

### 5. Launch SOC Operations Console
```bash
# Launch the Interactive SOC Operations Console (Port 8000):
.venv/bin/python dashboard/server.py 8000

# Or using the convenience launcher:
.venv/bin/python scripts/demo/run_dashboard.py
```
Access the operational console at: **`http://localhost:8000`**

### 6. Run Calibrated Attack Demonstrations
In an additional terminal window:
```bash
# Benign HTTP/ICMP Traffic Simulation:
.venv/bin/python scripts/demo/run_scapy_simulation.py --scenario scenario_a_benign --explain

# Volumetric TCP SYN Burst Attack Simulation:
.venv/bin/python scripts/demo/run_scapy_simulation.py --scenario scenario_c_syn_burst --explain

# Complete Real End-to-End Operational Pipeline Demonstration:
.venv/bin/python scripts/demo/run_integrated_pipeline_demo.py
```

---

## 5. Verified Model Performance & Production Champion

Every metric reported below is derived from direct test execution on frozen held-out test splits:

| Model | Evaluation Dataset | Input Contract | Accuracy | Precision | Recall | F1-Score | False Alarms (FPR) | Single-Flow CPU Latency | Status |
| :--- | :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **XGBoost (Production Champion)** | CIC-IDS2017 Held-Out ($N=355,083$) | R78 (78 features) | **$99.89\%$** | **$99.83\%$** | $99.58\%$ | **$0.9970$** | **$0.04\%$ (115 FP)** | **$1.57\,\text{ms}$** | **PROMOTED CHAMPION** |
| **XGBoost (Production Champion)** | CSE-CIC-IDS2018 Held-Out ($N=829,047$) | R78 (78 features) | **$98.97\%$** | **$99.88\%$** | $93.86\%$ | **$0.9678$** | **$0.02\%$ (150 FP)** | **$1.08\,\text{ms}$** | **PROMOTED CHAMPION** |
| **XGBoost (Line-Rate)** | CIC-IDS2017 Held-Out ($N=355,083$) | R10 (10 features) | $98.30\%$ | $94.18\%$ | $96.91\%$ | $0.9553$ | $1.40\%$ | **$1.17\,\text{ms}$** | **OPERATIONAL** |
| **XGBoost (Line-Rate)** | CSE-CIC-IDS2018 Held-Out ($N=829,047$) | R10 (10 features) | $95.02\%$ | $95.73\%$ | $74.56\%$ | $0.8383$ | **$0.65\%$** | **$0.56\,\text{ms}$** | **OPERATIONAL** |
| **Random Forest (Baseline)** | CIC-IDS2017 Held-Out ($N=355,083$) | R78 (78 features) | $99.85\%$ | $99.59\%$ | $99.63\%$ | $0.9961$ | $0.10\%$ (274 FP) | $28.00\,\text{ms}$ | Baseline Comparator |
| **Random Forest (Baseline)** | CSE-CIC-IDS2018 Held-Out ($N=829,047$) | R78 (78 features) | $98.64\%$ | $97.10\%$ | $94.56\%$ | $0.9581$ | $0.54\%$ (3,752 FP) | $26.22\,\text{ms}$ | Baseline Comparator |

> [!NOTE]
> **Dataset Scope (2 Datasets)**:
> Full-population 79-column models and Dueling DQN response agents are trained and evaluated strictly on **CIC-IDS2017** (`1.77M` flows) and **CSE-CIC-IDS2018** (`4.14M` flows). **UNSW-NB15 is strictly excluded** from the 79-column models because its Argus/Zeek exporter lacks the required 78 CICFlowMeter feature vectors.

### Why XGBoost Was Promoted Over Random Forest:
- **Massive Reduction in False Alarms**: XGBoost reduces false alarms by **`58.0%` on CIC-IDS2017** (115 vs. 274 FP) and **`96.0%` on CSE-CIC-IDS2018** (150 vs. 3,752 FP), drastically cutting alert fatigue for Tier-1 analysts.
- **Line-Rate CPU Latency**: Evaluates in **`0.56 ms` to `1.57 ms`** per flow (18x to 24x faster than Random Forest's 26–28 ms), achieving **`3,683` to `3,748` flows/s**.
- **Multiclass Attack Attribution**: Attains **`98.98%`** multiclass attribution on CSE-CIC-IDS2018 (where Random Forest drops to 77.83%).
- **L1 SOC Autonomous Resolution**: Coupled with the Causal Dueling DQN, it achieves **`97.97%` to `99.93%` autonomous resolution** across 698,211 held-out test flows.

### Tier-1 (L1) SOC Autonomous Response Benchmark (Dueling DQN)

The Dueling DQN response agent was evaluated across **`698,211`** held-out flows conditioned on the XGBoost Champion probability stream, verifying end-to-end automation of the Tier-1 SOC triage workflow:

| Evaluation Partition | Flow Population | L1 SOC Auto-Resolution | Attack Containment | Benign Clearance | False Quarantine Rate (FQR) | Normalized Policy Cost |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **CIC-IDS2017 Held-Out Test** | $355,865$ | **$98.05\%$** | **$99.02\%$** | **$97.83\%$** | **$0.001\%$** | **$1.67$** (vs. $18.21$ baseline) |
| **CIC-IDS2017 Full Test (R78)** | $100,000$ | **$99.93\%$** | **$99.71\%$** | **$99.96\%$** | **$0.000\%$** | **$0.74$** (vs. $11.07$ baseline) |
| **CSE-CIC-IDS2018 Full Test (R78)** | $100,000$ | **$97.97\%$** | **$96.12\%$** | **$99.92\%$** | **$0.000\%$** | **$5.21$** (vs. $51.25$ baseline) |
| **Policy Validation Split ($D_{\text{pol\_val}}$)** | $142,346$ | **$98.22\%$** | **$96.50\%$** | **$98.75\%$** | **$0.024\%$** | **$2.43$** (vs. $24.80$ baseline) |
| **Total Evaluated Held-Out Flows** | **$698,211$** | **$98.54\%$ (Avg)** | **$97.84\%$ (Avg)** | **$99.12\%$ (Avg)** | **$< 0.007\%$** | **$> 10\times$ Cost Reduction** |

> [!TIP]
> **Real-World SOC Workload Impact**:
> By automatically clearing benign flows with `MONITOR` (99.12% precision) and containing malicious threats with calibrated `RATE_LIMIT` / `ISOLATE` actions (97.84% containment), the Dueling DQN eliminates **`98.54%` of routine triage overhead**, comfortably surpassing the 80%–90% target while safely holding the False Quarantine Rate below `0.01%`.

---

## 6. Research & Viva Documentation Hub

Comprehensive academic runbooks for final-year thesis evaluation and project defense:

- [🎓 **Viva Defense & Interview Preparation (15 Q&As)**](docs/academic/VIVA_PREPARATION.md)
- [📋 **Final-Year Project Report Guide**](docs/academic/PROJECT_REPORT_GUIDE.md)
- [⏱️ **5–10 Minute Live Demonstration Script**](docs/academic/DEMO_SCRIPT.md)
- [🏆 **Formal Project Contributions & Novelty**](docs/academic/PROJECT_CONTRIBUTIONS.md)
- [🔬 **Dataset Feasibility & Eligibility Audit**](docs/evaluation/DATASET_ELIGIBILITY.md)
- [⚖️ **Random Forest vs. LSTM Reconciliation**](docs/evaluation/RF_VS_LSTM.md)
- [⚡ **Empirical Latency Benchmark Report**](docs/evaluation/LATENCY_BENCHMARK.md)
- [🧪 **End-to-End System Validation Evidence**](docs/testing/END_TO_END_VALIDATION.md)

---

## 7. Research Integrity Rules

1. Keep train, validation, and test partitions strictly isolated.
2. Tune models and thresholds on validation data; use the test split once for final reporting.
3. Report each dataset separately because R10 and R4 are different contracts and populations.
4. Report precision, recall, F1, PR-AUC, ROC-AUC, false-positive rate, latency, and artifact size; do not rely on accuracy alone.
5. Record dataset version, source files, split manifest/hash, feature order, preprocessing artifact, model parameters, random seed, software versions, and artifact checksum.
6. Distinguish implemented, unit-tested, integration-tested, empirically reproduced, and operationally enabled features.
7. Never label an advisory recommendation as an executed mitigation without execution and post-action verification evidence.

---

## 8. Security, Ethics & Limitations

- **Advisory by Default:** All automated mitigations operate in dry-run mode to ensure zero uncommanded host network disruption.
- **Throughput Boundary:** Scapy Python-space packet capture is bounded at $\approx 2,000 \to 5,000\,\text{pps}$ on commodity CPUs. It is an algorithmic research platform, not a 10 Gbps hardware ASIC appliance.
- **Payload Privacy:** The system inspects only packet headers and statistical flow intervals, preserving user data privacy without decrypting application payloads.

---

## 9. References

1. **Lundberg, S. M., & Lee, S.-I.** (2017). *A Unified Approach to Interpreting Model Predictions*. Advances in Neural Information Processing Systems (NeurIPS 2017).
2. **Grinsztajn, L., Oyallon, E., & Varoquaux, G.** (2022). *Why tree-based models still outperform deep learning on tabular data*. Advances in Neural Information Processing Systems (NeurIPS 2022).
3. **Alshiekh, M., et al.** (2018). *Safe Reinforcement Learning via Shielding*. AAAI Conference on Artificial Intelligence (AAAI 2018).
4. **Sharafaldin, I., Lashkari, A. H., & Ghorbani, A. A.** (2018). *Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization*. ICISSP.
