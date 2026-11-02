# XRL-IDARS Operational Command Center

**Thematic Area:** Cybersecurity, Privacy & Digital Trust  
**Institution:** JSS Academy of Technical Education, Bengaluru — Dept. of Computer Science & Engineering  
**Project Guide:** Dr. P. B. Mallikarjuna, Professor, Dept. of CSE  
**Team Members:** Rishikesh Gowda K K (`1JS23CS136`), Sharanya M (`1JS23CS153`), Sudarshan (`1JS23CS173`), Suraj Rao G (`1JS23CS174`)

XRL-IDARS provides a single, high-performance operational server (`dashboard/server.py`) serving the unified real-time defense console on port 8000:

- **🛡️ SOC Operations Console (`/`)**: Real-time high-throughput intrusion detection and autonomous response interface. Directly connects to Scapy packet capture, canonical flow assembly, sub-millisecond XGBoost Production Champion & Random Forest Challenger perception, deterministic RFC 793/1122 protocol rules, exact local TreeSHAP attribution, 6D causal Dueling DQN policy evaluation, deterministic safety-gated firewall isolation, and headline benchmark baseline tracking.

---

## 🏛️ Workbench Architecture (2 Modes & 5 Core Research Sections)

The workbench is organized into two top-level operating modes with five core research sections:

### Mode 1: 🔬 Research & Model Validation (Default Mode)
Dedicated to held-out empirical benchmark evaluations, multi-model comparisons, runtime microbenchmarks, TreeSHAP attributions, autonomous response policies, and audited scientific limitations:

#### 1. 📊 Section 1: Dataset Explorer & Evaluation
- Evaluates held-out benchmark splits across benchmark configurations:
  - **CIC-IDS2017** (Flagship Champion — 355,833 aligned test flows, R78/R10 contract)
  - **CSE-CIC-IDS2018** (Cloud Testbed — 1,662,419 test flows, R78/R10 contract)
  - **CSE-CIC-IDS2018 Temporal Holdout** (1,631,630 test flows across chronological future days)
  - **UNSW-NB15** (Auxiliary Phase 1 Reference — 24,496 test flows, R4 contract; strictly excluded from full 79-column modeling)
- Population slice toggle: Aligned Sequence Slice ($355,833$) vs Tabular Split ($355,865$), with the exact 32-flow boundary derivation documented ($8 \text{ capture files} \times (T-1) \text{ boundary flows for } T=5$).
- High-level metric tiles: Accuracy, Precision, Recall, F1-Score, ROC-AUC, PR-AUC.
- Held-out Confusion Matrix visualizer (TN, FP, FN, TP).
- Per-class and per-attack-family breakdown tables with support counts.
- Calibration reliability curve summary.
- **📂 Custom CSV Dataset Evaluation & Ingestion**:
  - Live upload, paste, or demo sample loading of arbitrary network flow CSV records.
  - Strict contract enforcement: validates R10 (10 features) or R4 (4 features) schema.
  - Target leakage prevention: separates ground-truth labels from inference inputs.
  - Evaluates against frozen model artifacts (`preprocessor.joblib` + `random_forest.joblib`).
  - Distinguishes ad-hoc evaluation from official benchmark results without altering historical artifacts.
  - Downloadable CSV export with full evaluation metadata provenance headers.

#### 2. ⚖️ Section 2: Model Comparison
- Aligned comparative benchmark comparing Majority Baseline, Logistic Regression, Decision Tree, Random Forest, Supervised LSTM, and Fusion.
- 95% empirical bootstrap confidence intervals and multi-seed stability (seeds 42, 123, 456).
- **Fusion Weighting Configuration**: Exposes $\alpha$ and $(1-\alpha)$. Clearly flags degenerate configurations (e.g. $\alpha = 0.00$ on CSE-CIC-IDS2018 where fusion reduces to pure LSTM).
- **LSTM Shuffled-Window Ablation**: Exposes the empirical finding that sequence order gain is zero ($\Delta \text{F1} = -0.0038$), proving spatial pooling rather than temporal reasoning.
- **Temporal Generalization Gap**: Highlights the collapse of CSE-2018 RF from F1 0.8861 down to 0.0113 on future days.

#### 3. ⏱️ Section 3: Performance Benchmarks & Scope Reconciliation
- Evaluates decision policy latencies: analytic Cost-Optimal (1.95 µs) is **~51.4x faster** than neural Dueling DQN (100.23 µs).
- **Dual Latency Scope Reconciliation**:
  - *Scope 1 (Isolated Microbenchmark)*: Pure 100-tree RF traversal on a pre-extracted float32 feature vector is **3,525.08 µs (~3.53 ms)** single-thread (53.87 µs/flow in vectorized batches of 100).
  - *Scope 2 (Streaming Burst Pipeline Queue)*: Under a 1,000-packet line-rate burst (`EXP-P3-BURST-1000-001`), packet capture (0.50 µs), flow assembly (12.89 µs), feature extraction (763.72 µs), dual-model sequence queuing with thread contention (**35,416.18 µs / ~35.42 ms P50**), policy evaluation (916.16 µs), and safety checks (14.12 µs) yield a median end-to-end flow completion latency of **37,513.87 µs (~37.51 ms P50)**.
- **Dual Memory Scope Reconciliation**:
  - *Scope 1 (Quiescent Weights)*: Cold process RAM with loaded weights is **~123.2 MB** (RF 117.4 MB, LSTM 1.2 MB, DQN 0.4 MB, hash table 4.2 MB) with 0.2% idle CPU.
  - *Scope 2 (Peak Flood Stress RSS)*: Continuous socket stress and 10,000 soak flows (`EXP-P3K-STRESS-SECURITY-001`) cause peak transient RSS to reach **1,049.45 MiB (~1.05 GiB)** before safely returning to **175.74 MiB** post-soak (+12.05 MiB / 7.36% net growth over 10k flows; zero unbounded memory leaks).
- **Canonical Artifacts Registry**: 10 canonical JSON result files dynamically loaded, parsed, and validated directly from disk.

#### 4. 💡 Section 4: Explainability & Attack Analysis
- Explains the Random Forest detector via TreeSHAP (TreeExplainer) on evaluated test flows.
- Global feature importance rankings with mean absolute SHAP values.
- **Critical Attack Blind Spots**: Discloses severe detection failures on low-footprint application attacks (Infiltration recall 0.00%, SQL Injection recall 0.00%, XSS recall 2.78%) due to L3/L4 flow statistical invariance.
- **Scientific Notice**: TreeSHAP explains tree decision paths of the Random Forest ONLY; it does not explain the LSTM, the Fusion model, or the DQN.

#### 5. 🛡️ Section 5: Autonomous Response
- Controlled benchmark comparing trained Deep Q-Network against the zero-parameter `CostOptimalThresholdPolicy` on held-out 355k test flows.
- Multi-regime selector: Standard, High Availability, High Security Enclave across 3-action and 4-action modes.
- Paired statistical comparison with 95% bootstrap CI and p-values.
- Highlights that the analytic Cost-Optimal baseline beats DQN in 4 of 6 settings (up to 20.12% lower cost) and executes ~51x faster (1.95 µs vs 100.23 µs policy-only).
- Deterministic Safety Gate status: 100% authoritative override on invalid actions. Production autonomous enforcement remains strictly `NO-GO`.

#### Supporting Research Views:
- **📋 Platform Overview**: System architecture, current Git commit, clean working-tree verification, runtime environment, and component verification matrix.
- **🔍 Flow Explorer**: Paginated, filterable browsing of evaluated test flows directly from `predictions_test.csv` with strict ground truth visual isolation.
- **⚠️ Research Limitations**: Candid plain-language review of all 9 audited scientific limitations.

---

### Mode 2: ⚡ Live Exhibition Demo (Observational Traffic & Attack Simulation)
Dedicated to live packet inspection, pure-Python streaming replay, and in-memory attack simulation without production network mutations:
- Strictly separates the 5 traffic execution modes:
  - **Mode 1**: Offline Dataset Evaluation (Frozen test split)
  - **Mode 2**: Dataset Demonstration Stream (Curated benchmark feature vectors; display endpoints are synthetic)
  - **Mode 3**: PCAP Replay (Recorded packets parsed through flow builder)
  - **Mode 4**: Synthetic Attack Simulation (In-memory packet scripts)
  - **Mode 5**: Live Packet Capture (Raw AF_PACKET socket, root required, observational only).
- **🎯 Detected Attack Sources Panel**:
  - Aggregates detected alert events by Source IP.
  - Displays alert frequency, peak model confidence score, and suggested policy action.
- **📱 WiFi Devices (Passive Discovery Panel)**:
  - Discovers local network hosts passively via broadcast/multicast frames (ARP, DHCP, mDNS, SSDP) and neighbour cache.
  - Resolves MAC addresses to hardware vendors via local OUI cache.
  - Displays IP address, hostname/label, packet count, relative last-seen age, and dynamic router admin link.
  - Active network scanning, probing, or router credential storage is strictly prohibited.
- **⚡ Attack Simulator**:
  - 7 calibrated attack scenarios (Slowloris, SYN Flood, UDP Flood, Port Sweep, Slow HTTP DoS, Shrew, Normal Traffic).
- **⚠️ Operational Disclaimer Banner**:
  - Prominently warns that live operational traffic lacks ground-truth labels and that benchmark accuracy on closed datasets does not prove live operational accuracy.

---

### ⚡ Live Demonstration & Exhibition Page (`/demo.html`)
Designed for live exhibition visitors and demonstrations to present a clean, unfussy explanation of the system in 30 seconds without navigating complex statistical tables:
1. **Interactive Pipeline Strip**: Packets → Features → Hybrid Detector (XGBoost + RFC Rules) → TreeSHAP → 6D Dueling DQN & Safety Gate with interactive stage drawers.
2. **Four Clean Counters Only**: Live counters for `Packets Captured`, `Flows Analysed`, `Threats Detected`, and `Active Alerts`.
3. **Flow Stream & 4-Point SOC Decision Card**: Real-time interactive table showing incoming flows. Clicking any flow reveals its hybrid detection verdict, exact local TreeSHAP log-odds waterfall bars, 6D Dueling DQN action (`ALLOW`, `ALERT`, `RATE_LIMIT`, `ISOLATE`), and Deterministic Safety Shield status.
4. **Distinct Benchmark Strip**: Full held-out test set metrics (`99.89%` CIC-IDS2017 R78 XGBoost, `98.97%` CSE-CIC-IDS2018 R78 XGBoost, `98.30%` Live Wire R10, `98.54%` DQN L1 Auto-Resolution) clearly separated from live traffic.
5. **Calibrated Scapy Scenarios & Active Firewall Probe**: One-click Scapy attack simulation (Normal HTTP/Ping, Port Scan, TCP SYN Flood, ICMP Flood) with live ICMP reachability probe and 1-click firewall rollback.

---

## 🚀 Quick Start

### Launch Unified SOC Operations Console
```bash
# Activate virtual environment
source .venv/bin/activate

# Launch the Unified Server (port 8000)
python dashboard/server.py 8000
```
- **SOC Operations Console**: [http://127.0.0.1:8000/](http://127.0.0.1:8000/) (or `/demo.html`)

---

## 🛡️ Core Capabilities:
1. **Live Wire & PCAP Ingestion**: Scapy socket capture (`wlo1` / isolated lab `veth`) and active canonical 5-tuple flow assembler.
2. **Sub-Millisecond Hybrid Perception**: XGBoost Primary Production Champion (`R78` / `R10`) paired with Random Forest Audit Challenger.
3. **Deterministic Rule Shield**: RFC 793/1122 protocol rule catalog (`RULE-SYN-FLOOD`, `RULE-PORT-SCAN`, `RULE-ICMP-FLOOD`) and hybrid risk arbitration.
4. **Exact TreeSHAP Attribution**: Local log-odds waterfall feature attributions (`< 1.6 ms`) for every flagged flow.
5. **Causal Autonomous Response**: 6D state space (`[S_t, ΔS_t, N_alert, a_{t-1}, c_t, v_t]`) Dueling Double-DQN policy (`98.54%` L1 alert auto-resolution).
6. **Deterministic Safety Shield**: Critical gateway/DNS immunity, $\le 5\%$ subnet blast-radius cap, and 30s oscillation cooldown.
7. **Lab Firewall Actuation & Rollback**: Non-disruptive, auto-expiring isolated lab firewall enforcement with live ICMP ping reachability probe and instant operator rollback.
8. **Real-Time Telemetry & Passive WiFi Discovery**: Sub-2ms pipeline stage latency percentiles (`P50 = 1.24 ms`), chronological SOC audit timeline, and passive local WiFi device discovery.


