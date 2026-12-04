# XRL-IDARS

**Explainable Reinforcement Learning-Based Intrusion Detection and Autonomous Response System**

**Author:** Rishikesh Gowda K K

[![Python](https://img.shields.io/badge/Python-3.11%20%7C%203.12%20%7C%203.14-blue)](https://www.python.org/)
[![Platform](https://img.shields.io/badge/Platform-Linux%20%7C%20Windows-lightgrey)](#quick-start-linux--windows)
[![Model](https://img.shields.io/badge/Champion-Unified%20XGBoost%20(98.14%25%20Acc)-brightgreen)](#verified-model-performance)
[![Architecture](https://img.shields.io/badge/Pipeline-XGBoost%20%2B%20Rules%20%2B%20TreeSHAP%20%2B%20Dueling%20DQN-orange)](#system-architecture)
[![License](https://img.shields.io/badge/License-MIT-informational)](LICENSE)

---

## Overview

**XRL-IDARS** is a cross-platform (Linux & Windows) network intrusion detection and bounded autonomous response platform built to augment Tier-1 SOC operations. It combines four decoupled components into a real-time, explainable, safety-gated pipeline:

1. **Hybrid Perception Engine:** Runs a **Unified Cross-Dataset XGBoost Champion** (paired with a **Random Forest Audit Challenger**) in parallel with a **Deterministic RFC & Multi-Flow Rule Engine** — catching both volumetric/protocol floods (SYN/UDP/ICMP floods, port scans) and single-flow behavioral anomalies (application-layer DoS, Slowloris, GoldenEye, Bot, Infiltration).
2. **Real-Time Explainability (`Native TreeSHAP`):** Computes exact local feature attributions ($\sum \phi_i = f(x) - E[f(x)]$) per flagged flow in milliseconds, eliminating black-box alert triage.
3. **Causal Reinforcement Learning (`6D Dueling DQN`):** Evaluates a 6-dimensional causal state vector $\mathbf{s}_t = [S_t, \Delta S_t, N_{\text{alert}}, a_{t-1}, c_t, v_t]$ to recommend proportional containment (`ALLOW`, `ALERT`, `RATE_LIMIT`, `ISOLATE`).
4. **Deterministic Safety Shield:** Enforces critical-host exemptions (gateway, DNS, localhost), oscillation cooldowns, a 5% subnet blast-radius circuit breaker, and advisory dry-run execution by default so autonomous actions cannot disrupt critical infrastructure.

---

## System Architecture

<p align="center">
  <img src="docs/assets/operational_architecture.png" alt="XRL-IDARS Operational Architecture" width="900">
</p>

```text
Wire / PCAP ──▶ Bidirectional Flow Engine ──▶ R10 Features ──┬──▶ Unified XGBoost (+ RF) ──┐
                                                             │                             ├──▶ Hybrid Verdict ──▶ Native TreeSHAP
                                                             └──▶ Deterministic Rules ─────┘                            │
                                                                                                                        ▼
                                                              SOC Operations Console ◀── Deterministic Safety Shield ◀── 6D Dueling DQN
```

### Live SOC Operations Console Features
- **Three Traffic Sources:**
  - **Live Network Capture (`Real Wire`):** Passive raw-socket sniffing across active Wi-Fi/Ethernet and loopback interfaces (`any` on Linux, Npcap/IPv4 raw sockets on Windows) with live passive LAN/Wi-Fi device discovery.
  - **Official Raw PCAP (`CSE-CIC-IDS2018 AWS`):** Verbatim, unmodified raw wire packets sliced directly from the public AWS Open Data `s3://cse-cic-ids2018` archive (`Benign`, `DoS-GoldenEye`, `DoS-Slowloris`).
  - **Combined PCAP Replay (`CIC-2017 + CSE-2018`):** Held-out multi-dataset flow replay spanning both CIC-IDS2017 and CSE-CIC-IDS2018.
- **On-the-Fly Detection Engine Switch:** Toggle live between **`Hybrid (XGBoost + Rules)`**, **`ML Only (XGBoost)`**, and **`Rules Only (Deterministic)`** without restarting capture.
- **Pinned Threat Queue:** Dedicated ML and Rule alert buffers with **`Attacks Only` / `All Flows`** filtering so background traffic never pushes detected threats off-screen.
- **Click-to-Inspect Decision Card:** Displays detector posteriors (XGBoost + RF), matched rules, Native TreeSHAP feature waterfall, 6D causal state vector, live Dueling DQN Q-values, and Safety Shield status.

---

## Verified Model Performance

### 1. Unified Cross-Dataset Live Model (`R10` — 10 Real-Time Flow Features)
Trained on **`6,054,970`** pooled clean training flows from **CIC-IDS2017 + CSE-CIC-IDS2018** with strict zero-leakage per-dataset `60/20/20` splits and evaluated on **`2,018,324`** held-out test flows (`models/xgboost/xgboost_unified.json`):

| Evaluation Split | Test Flows | Model | Accuracy | Precision | Recall | F1-Score | ROC-AUC | FPR | Median Latency |
| :--- | :---: | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Combined Held-Out Test** | `2,018,324` | **Unified XGBoost (Champion)** | **98.14%** | **94.84%** | **90.18%** | **0.9245** | **0.9919** | **0.82%** | **0.38 ms** |
| **Combined Held-Out Test** | `2,018,324` | Random Forest (Challenger) | 97.26% | 87.35% | 92.11% | 0.8967 | 0.9901 | 2.23% | 5.96 ms |
| **CIC-IDS2017 Held-Out** | `355,865` | **Unified XGBoost (Champion)** | **97.75%** | 91.50% | **96.64%** | **0.9400** | **0.9962** | 2.00% | **0.38 ms** |
| **CSE-CIC-IDS2018 Held-Out** | `1,662,459` | **Unified XGBoost (Champion)** | **98.23%** | **95.98%** | 88.10% | **0.9187** | **0.9899** | **0.58%** | **0.38 ms** |

### 2. Full 79-Column Offline Benchmark (`R78` — 78 Predictive CICFlowMeter Features)

| Model | Dataset Held-Out Split | Accuracy | Precision | Recall | F1-Score | FPR | CPU Latency |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **XGBoost (Champion)** | CIC-IDS2017 (`355,083` flows) | **99.89%** | **99.83%** | 99.58% | **0.9970** | **0.04%** | **1.57 ms** |
| **XGBoost (Champion)** | CSE-CIC-IDS2018 (`829,047` flows) | **98.97%** | **99.88%** | 93.86% | **0.9678** | **0.02%** | **1.08 ms** |
| Random Forest (Challenger) | CIC-IDS2017 (`355,083` flows) | 99.85% | 99.59% | 99.63% | 0.9961 | 0.10% | 28.00 ms |
| Random Forest (Challenger) | CSE-CIC-IDS2018 (`829,047` flows) | 98.64% | 97.10% | 94.56% | 0.9581 | 0.54% | 26.22 ms |

### 3. Autonomous Response Policy (`6D Causal Dueling DQN`)
Evaluated across **`698,211`** held-out test flows conditioned on the XGBoost probability stream:

| Evaluation Partition | Flows | Auto-Resolution | Attack Containment | Benign Clearance | False Quarantine Rate | Policy Cost |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **CIC-IDS2017 Held-Out** | `355,865` | **98.05%** | **99.02%** | **97.83%** | **0.001%** | `1.67` (vs `18.21` baseline) |
| **CIC-IDS2017 Full (R78)** | `100,000` | **99.93%** | **99.71%** | **99.96%** | **0.000%** | `0.74` (vs `11.07` baseline) |
| **CSE-CIC-IDS2018 Full (R78)** | `100,000` | **97.97%** | **96.12%** | **99.92%** | **0.000%** | `5.21` (vs `51.25` baseline) |
| **Policy Validation Split** | `142,346` | **98.22%** | **96.50%** | **98.75%** | **0.024%** | `2.43` (vs `24.80` baseline) |
| **Aggregate Held-Out** | **`698,211`** | **98.54% Avg** | **97.84% Avg** | **99.12% Avg** | **< 0.007%** | **> 10x Cost Reduction** |

---

## Feature Contracts

Defined canonically in [src/xrlids/features/definitions.py](src/xrlids/features/definitions.py):

- **`R10` (Live Line-Rate Contract — 10 features):**
  `flow_duration_ms`, `flow_packets_per_s`, `flow_bytes_per_s`, `packet_length_mean`, `packet_length_std`, `syn_count`, `ack_count`, `rst_count`, `fin_count`, `syn_ack_ratio`.
- **`R78` (Offline Full-Population Contract — 78 predictive features + `Label`):**
  Complete CICFlowMeter bidirectional statistical feature set for CIC-IDS2017 and CSE-CIC-IDS2018.

---

## Quick Start (Linux & Windows)

### Prerequisites
- Python `3.11+`
- For live wire capture: `sudo` / `CAP_NET_RAW` on Linux, or an Administrator terminal (+ [Npcap](https://npcap.com/) for L2 sniffing) on Windows. PCAP replay modes work without elevated privileges on both OSes.

### Linux
```bash
git clone https://github.com/rishikeshgowdakk/fyp-xrlids.git
cd fyp-xrlids

python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt
pip install -e ".[dev]"

# Launch SOC Operations Console (port 8000):
# - With live raw-socket wire capture:
sudo ./run.sh dashboard 8000
# - Or PCAP replay only (no sudo needed):
./run.sh dashboard 8000
```

### Windows (PowerShell or Command Prompt)
```powershell
git clone https://github.com/rishikeshgowdakk/fyp-xrlids.git
cd fyp-xrlids

py -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install --upgrade pip
pip install -r requirements.txt
pip install -e ".[dev]"

# Launch SOC Operations Console (run as Administrator for live capture):
.\run.ps1 dashboard 8000
# or:
run.bat dashboard 8000
```

Open **`http://127.0.0.1:8000`** in your browser.

---

## Validation & Testing

### 1. Run Unit & Integration Tests
```bash
.venv/bin/pytest tests/unit/test_dashboard_server.py tests/unit/test_streaming_flow_engine.py tests/unit/test_unified_and_windows_support.py -v
```

### 2. Localhost Live ML Validation (`127.0.0.1` Only)
Verify real-time `XGBOOST` detection + Native TreeSHAP + Dueling DQN over live OS loopback sockets without touching external hosts:
```bash
# With the dashboard running in Live Network Capture mode:
.venv/bin/python scripts/demo/local_http_ml_check.py --flows 10 --hold 6.2
```

### 3. Optional PostgreSQL Event Storage
By default, XRL-IDARS runs fully self-contained with an in-memory ring buffer and JSONL audit logs. To enable persistent PostgreSQL storage:
```bash
docker compose up -d postgres
export XRLIDS_STORAGE_MODE=auto
```
See [docs/database/POSTGRES_SETUP.md](docs/database/POSTGRES_SETUP.md) for configuration details.

---

## Project Structure

```text
fyp-xrlids/
├── dashboard/                  # Real-time SOC Operations Console (HTTP/SSE server + UI)
├── src/xrlids/
│   ├── capture/                # Cross-platform packet capture services
│   ├── demo/                   # Flow engine, PCAP reader, live monitor & response loop
│   ├── features/               # Canonical R10 & R78 feature definitions
│   ├── live/                   # Live wire capture, flow builder & passive device discovery
│   ├── models/                 # Unified inference service (XGBoost, RF, TreeSHAP)
│   ├── response/               # 6D causal state builder, Dueling DQN & Safety Shield
│   └── rules/                  # Deterministic RFC & multi-flow correlation rules
├── models/                     # Trained Unified XGBoost, RF, R78, and Dueling DQN artifacts
├── data/demo/                  # Official CSE-CIC-IDS2018 raw PCAP slice & combined replay PCAP
├── scripts/                    # Training pipelines, PCAP builders & localhost ML validation harness
├── docs/                       # Architecture specs, evaluation reports & setup guides
├── tests/                      # Unit and integration test suites
├── run.sh / run.bat / run.ps1  # Cross-platform Linux & Windows launchers
└── docker-compose.yml          # Optional PostgreSQL persistence stack
```

---

## Documentation

| Document | Scope |
| :--- | :--- |
| [System Architecture](docs/architecture/SYSTEM_ARCHITECTURE.md) | End-to-end operational pipeline, data flows, and safety boundaries |
| [Full 79-Column ML Lifecycle](docs/ENTERPRISE_ML_TRAINING_79COL_LIFECYCLE.md) | Progressive feature rung (`R4` → `R78`) training and held-out evaluation |
| [Model Selection](docs/MODEL_SELECTION.md) | Champion selection rationale across tabular ML and RL models |
| [XGBoost vs Random Forest](docs/WHY_XGBOOST.md) | Cross-dataset accuracy, FPR, and single-flow latency comparison |
| [Autonomous Response Validation](docs/AUTONOMOUS_RESPONSE_VALIDATION.md) | 6D causal Dueling DQN verification and safety-gate audit |
| [PostgreSQL Setup](docs/database/POSTGRES_SETUP.md) | Optional persistent audit log storage configuration |

---

## Security, Ethics & Operational Boundaries

- **SOC Co-Pilot Design:** XRL-IDARS is built to augment Tier-1 analysts (fast triage, explainable local attributions, bounded containment), not to remove human oversight in production networks.
- **Advisory by Default:** Automated mitigations default to dry-run advisory mode with zero uncommanded host firewall mutations.
- **Payload Privacy:** Only packet headers and statistical flow metadata are inspected; encrypted application payloads are never decrypted or stored.
- **Research Throughput Scope:** Python-space packet capture targets ~2,000–5,000 pps on commodity CPUs for algorithmic evaluation and interactive monitoring rather than 10 Gbps hardware ASIC line rates.

---

## License

Released under the [MIT License](LICENSE).
