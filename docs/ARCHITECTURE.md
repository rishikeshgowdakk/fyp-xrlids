# XRL-IDARS — System Architecture & Design Specification

**Document Version:** 2.1.0  
**Project Title:** Explainable Reinforcement Learning-Based Network Intrusion Detection and Autonomous Response System (XRL-IDARS)  
**Thematic Area:** Cybersecurity, Privacy & Digital Trust  
**Institution:** JSS Academy of Technical Education, Bengaluru — Dept. of CSE  
**Project Guide:** Dr. P. B. Mallikarjuna, Professor, Dept. of CSE  
**Team Members:** Rishikesh Gowda K K (`1JS23CS136`), Sharanya M (`1JS23CS153`), Sudarshan (`1JS23CS173`), Suraj Rao G (`1JS23CS174`)  
**Repository:** `/home/rishikesh/Desktop/fyp-xrlids`  
**GitHub Repository:** `rishikeshgowdakk/fyp-xrlids`  
**Authoritative Reference:** Final-Year Engineering Project Specification & Acceptance Standard  

---

## 1. Problem Statement

Modern high-speed network environments face persistent, sophisticated cyber threats requiring autonomous intrusion detection and incident mitigation. Conventional Network Intrusion Detection Systems (NIDS) exhibit fundamental operational tensions:

1. **Rule-Based Rigidity vs. Generalization:** Deterministic rule engines (e.g., Snort/Suricata signatures) evaluate static traffic patterns and explicit protocol violations with microsecond latency and zero false positives for known signatures, but fail completely against novel attacks, zero-days, or subtly mutated traffic flows.
2. **Black-Box ML & Trust Deficits:** Machine-learning (ML) flow classifiers (Random Forests, neural networks) generalize across complex behavioral patterns, but their decision boundaries are opaque. In high-consequence network security operations, security analysts cannot safely authorize autonomous remediation without verifiable, per-prediction explanations.
3. **Response Policy Gap:** Classification alone ("ATTACK" vs. "BENIGN") does not dictate the optimal response. Naive binary blocking of entire IP subnets causes severe collateral denial-of-service to legitimate users (false positive disruption), whereas conservative inaction allows network compromise. A response system must dynamically weigh security risk against business operational disruption cost.
4. **Offline Benchmarks vs. Live Network Semantics:** Academic intrusion detection benchmarks (e.g., CIC-IDS2017, CSE-CIC-IDS2018, UNSW-NB15) are pre-extracted completed-flow CSV tables. Translating models trained on static datasets to live network packet streams introduces severe timing gaps, feature contract drift, and flow directionality issues that can silently invalidate live detection.

XRL-IDARS addresses these challenges by unifying deterministic rule detection, explainable tabular flow classification (TreeSHAP), and cost-sensitive reinforcement learning response policies (Deep Q-Network) within an auditable, safety-gated architecture.

---

## 2. Primary and Supporting Objectives

### Primary Objective
Deliver a verified, measurable, and reproducible research prototype that combines deterministic RFC 793/1122 rule checking, explainable **XGBoost Primary Production Champion** (and **Random Forest Audit Challenger**) flow classification, **TreeSHAP** local explainability, and **6D Causal Dueling Double-DQN** response recommendations over live packet streams and held-out benchmark datasets—with zero ungrounded claims, zero fabricated feature attributions, and guaranteed non-mutation of host network firewall state.

### Supporting Objectives
1. **Reliable Bidirectional Flow Assembly:** Construct bidirectional network flows from raw packet streams according to a strict completion policy (TCP FIN/RST termination or 120.0s idle timeout) and extract canonical 78-feature `R78`, 10-feature `R10`, and 4-feature `R4` contracts.
2. **Deterministic Security Policy Enforcement:** Execute fast, deterministic rule checks for RFC protocol violations (SYN+FIN, Xmas, NULL), volumetric flood bursts, port scan probes, and spoofed reserved IP addresses independently of ML model weights.
3. **Verified XGBoost Champion & RF Challenger Detection:** Establish **XGBoost (`models/xgboost/`)** as the primary production champion detector (`99.89%` accuracy on CIC-IDS2017 `R78`, `98.97%` on CSE-CIC-IDS2018 `R78`, `98.30%` on live `R10`) paired with **Random Forest (`models/rf/`)** as the audit challenger, verifying model-preprocessor compatibility.
4. **Genuine Local Explainability:** Provide exact **TreeSHAP** feature attributions (`< 1.6 ms`) on tree-ensemble predictions using genuine model trees and actual input vectors, explicitly rejecting fabricated attributions or canned ranking substitutions.
5. **Empirically Evaluated Response Policy:** Formulate autonomous incident response as a Markov Decision Process (MDP) over a 6D causal state vector and evaluate **Dueling Double-DQN** recommendations (`98.54%` L1 alert auto-resolution) against established baseline policies on identical held-out benchmark test sets.
6. **Decommissioned Legacy Sequence Fusion:** Legacy LSTM and convex score-fusion paths are retired from the active operational pipeline due to zero sequential order gain on tabular flow exports and cold-start window blindness (`K=5`), while preserving historical checkpoints for offline comparative benchmarking.
7. **Explicit Preservation of Offline Research Benchmarks:** Preserve historical LSTM and RF–LSTM fusion experiment results and evaluation scripts strictly for offline research comparison. They are never invoked by the operational live detection pipeline.
8. **Transparent Dashboard & Honest Mode Distinctions:** Clearly distinguish LIVE, PCAP, SAMPLE and RESEARCH modes. Research benchmark results must never be presented as live detection results. Sample data must never be represented as actual network traffic. The **SOC Operations Console** (`dashboard/demo.html` / `dashboard/server.py`) serves as the primary operational command center on port 8000.

---

## 3. Scope and Non-Goals

### In-Scope
- Pure-Python userland PCAP parsing and raw packet ingestion via AF_PACKET sockets or Scapy capture service.
- Bidirectional flow aggregation and feature extraction adhering to the R10 and R4 semantic contracts.
- Deterministic rule engine executing 5 explicit security rules.
- Independent dual-detector inference architecture decoupling Random Forest single-flow inference (fast path) from host-level LSTM sequence evaluation (background path), with zero score-fusion dependencies.
- TreeSHAP local explanations computing exact base values and signed feature attributions.
- PyTorch Dueling DQN response policy evaluated under 3-action and 4-action action spaces.
- Isolated network namespace (`netns`) container execution for safe dry-run response validation.
- REST API and interactive web console (`/index.html` and `/demo.html`).
- Comprehensive regression testing suite verifying contracts, clean tree state, and latency.

### Non-Goals (Explicit Exclusions)
- **Zero Host Network Mutations:** The system will **never** alter host system `iptables`, `nftables`, routing tables, or hardware firewall state during standard live monitoring or demonstration mode. All policy enforcement is advisory/dry-run by default.
- **No In-Flight Early Flow Intrusion Detection:** Flow-level ML models classify completed flows upon termination or timeout. XRL-IDARS does not claim mid-packet intrusion prevention before flow completion without dedicated packet-level models.
- **No Ungrounded Temporal Parity Claims:** While `UnifiedInferenceService` buffers sequential flows and executes LSTM sequence evaluation when $T=5$ flows accumulate for a session key, real network traffic often contains isolated 1-2 flow bursts that never reach $T=5$. XRL-IDARS does not claim universal temporal sequence parity across fragmented or out-of-order live packet streams.
- **No Fabricated Performance Claims:** Sample simulation scenarios and microbenchmarks are never presented as real network attacks or general real-world detection accuracy.

---

## 4. Approved Target Architecture Diagram (XGBoost Champion, TreeSHAP & 6D Dueling DQN)

```mermaid
flowchart TD
    subgraph INGESTION["1. Network Ingestion Layer"]
        A1["Traffic Source: Live Interface (wlo1) / PCAP Replay / Netns Lab"] --> A2["PacketCaptureService\n(Bounded Queue: 10,000 pkts)"]
        A2 --> A3["LiveFlowBuilder\n(Canonical 5-Tuple, D-006 Policy: FIN/RST or 120s Idle / 1800s Max)"]
    end

    A3 -->|"Completed Flow (R78 Full / R10 Live Vector)"| DETECT["2. Hybrid Detection Event Layer"]

    subgraph FAST["Primary Production Champion: XGBoost & RF Audit Challenger (< 1.6 ms)"]
        direction TB
        F1["Canonical Feature Normalization\n(StandardScaler loaded from preprocessor.joblib)"] --> F2["XGBoost Production Champion / RF Challenger\n(Flow Attack Probability in < 1.6 ms)"]
        F2 --> F3["Actionable Flow Alert\n(Hybrid Detection Arbitration)"]
    end

    subgraph RULES["Deterministic Protocol Rule Engine (Microsecond Latency)"]
        direction TB
        R_RULE["RFC 793/1122 Invariant Checks\n(RULE-TCP-INVALID-FLAGS, RULE-SYN-FLOOD, RULE-PORT-SCAN, RULE-ICMP-FLOOD)"] --> R_EV["Rule Match Event"]
    end

    DETECT --> FAST
    DETECT --> RULES

    subgraph ADVISORY["3. Autonomous Advisory Response & Explainability Layer"]
        direction TB
        F3 --> R1["TreeSHAP Engine\n(Exact Local Log-Odds Attributions in < 1.6 ms)"]
        F3 & R_EV --> R2["Host Risk State Aggregator\n(6D Causal State Vector s_t: S_t, Delta S_t, N_alert, a_t-1, c_t, v_t)"]
        R2 --> R3["6D Causal Dueling Double-DQN Policy\n(Action Q-Value Estimation: ALLOW / ALERT / RATE_LIMIT / ISOLATE)"]
        R3 --> R4["Deterministic Safety Gate\n(Rate Limit, Cooldown, <=5% Blast Radius, Critical Host Allowlist)"]
        R4 --> R5["Advisory / Isolated Lab Firewall Action\n(ZERO Host Network Mutations, 1-Click Rollback)"]
    end

    subgraph UI["4. Presentation & Telemetry Layer"]
        F3 & R_EV & R1 & R5 --> D1["SOC Operations Console (Port 8000)\n(`dashboard/demo.html` · `dashboard/server.py`)"]
        D1 --> D2["Browser UI (Live Ingestion / Audit / SHAP / Response / WiFi Devices)"]
    end

    style FAST fill:#f8fafc,stroke:#2563eb,stroke-width:2px
    style RULES fill:#fefce8,stroke:#ca8a04,stroke-width:2px
    style ADVISORY fill:#f0fdf4,stroke:#16a34a,stroke-width:2px
```

> [!IMPORTANT]
> **Production Champion & Decoupled Response Invariant**: **XGBoost (`models/xgboost/`)** is the Primary Production Champion (`99.89%` accuracy on CIC-IDS2017 `R78`, `98.97%` on CSE-CIC-IDS2018 `R78`, `98.30%` on live `R10`), with **Random Forest (`models/rf/`)** retained as the Audit Challenger. Temporal LSTM and score fusion are retired from live operations and preserved strictly as offline historical benchmarks.

---

## 5. Component Responsibilities

The approved operational architecture is:

**Scapy → Canonical FlowEngine → R78/R10 Feature Extraction → StandardScaler → XGBoost Champion / RF Challenger + RFC Rule Engine → Security Event → TreeSHAP Explanation → 6D Dueling DQN → Deterministic Safety Gate → Advisory / Lab Firewall Actuator → SOC Operations Console.**

XGBoost/RF performs intrusion classification. DQN performs response recommendation. These are separate responsibilities. Do not combine their outputs into a new intrusion classifier.

| Component | Module Path | Primary Responsibility | Architectural Invariant |
|---|---|---|---|
| **Packet Parser** | `src/xrlids/demo/pcap.py` | Extracts timestamps, endpoints, protocols, and raw TCP flags from wire or PCAP frames. | Pure Python, zero native C-dependencies, handles VLAN 802.1Q tags. |
| **Flow Builder** | `src/xrlids/demo/flow.py` | Canonicalizes bidirectional 5-tuples and tracks packet lengths, byte volumes, and TCP control flags. | Closes flow on FIN/RST, 120.0s idle expiry, or 1800.0s max lifetime; canonical lexicographical 5-tuple key ($A < B$); population standard deviation ($\text{ddof}=0$) (D-006 policy). |
| **Rule Engine** | `src/xrlids/rules/engine.py` | Evaluates deterministic security rules against completed flows or feature dictionaries. | 100% deterministic; zero ML weights; never mutates ML probabilities. |
| **XGBoost & RF Detectors** | `models/xgboost/` · `src/xrlids/models/random_forest.py` | Primary XGBoost production champion (`< 1.6 ms`) and Random Forest audit challenger computing flow attack probabilities. | Model features and preprocessor must match verified training provenance. |
| **Explainability Engine** | `src/xrlids/explainability/` | Computes exact local TreeSHAP feature attributions on tree-ensemble predictions. | Explains actual input vector using loaded tree structure; no canned values. |
| **Dueling DQN Agent** | `src/xrlids/response/dqn.py` | Maps 6D causal incident state vectors to cost-optimal defensive action recommendations (`98.54%` L1 auto-resolution). | Trained with experience replay and target networks; outputs Q-values. |
| **Deterministic Safety Gate** | `src/xrlids/enforcement/gate.py` | Enforces cooldown periods, $\le 5\%$ blast-radius restrictions, and critical gateway/DNS exemptions. | Fails closed; enforces advisory dry-run on host and 1-click rollback in isolated lab. |
| **Live Lab Monitor** | `src/xrlids/demo/live_lab.py` | Glues capture, flow construction, rule checking, ML inference, and alert queuing. | Pure userland observational stream on host; isolated `10.200.1.0/24` lab actuation. |
| **SOC Operations Console** | `dashboard/demo.html` · `dashboard/server.py` | Primary real-time SOC operational command center on port 8000. | Full live sniffing (`wlo1`), Scapy attack lab, PCAP replay, 4-Point SOC Decision Card, TreeSHAP, DQN & Safety Shield, firewall ping probe/rollback, and WiFi device discovery. |

---

## 6. Live and Offline Execution Paths

### 6.1 The Live Operational Path
1. **Ingestion:** Raw packets arrive from either an observational Linux raw socket (`AF_PACKET`, requires CAP_NET_RAW), a paced PCAP file replay, or an in-memory packet synthesizer (`attack_sim.py`).
2. **Canonical Flow Assembly:** Packets are grouped by canonical 5-tuple `(min(ep1, ep2), max(ep1, ep2), proto)`. When a TCP FIN or RST flag is observed, or when inter-packet arrival exceeds 120.0 seconds, the flow is finalized.
3. **Contract Extraction:** The 10 R10 features are computed from flow duration, packet arrival deltas, byte sizes, and flag counts.
4. **Dual Detection Evaluation:**
   - The deterministic `RuleEngine` inspects flow characteristics for known violation patterns.
   - The frozen `RandomForest` evaluates the normalized feature vector and outputs attack confidence $p \in [0.0, 1.0]$.
5. **Alert Attribution:**
   - If only the rule triggers: `detection_source="RULE"`, attack score remains raw RF probability.
   - If only RF triggers ($p \ge 0.50$): `detection_source="RF"`, rule list is empty.
   - If both trigger: `detection_source="HYBRID"`.
6. **Explanation (On Demand):** If requested by the user or analyst, TreeSHAP evaluates the exact feature vector against the Random Forest decision paths.
7. **Advisory Response Recommendation:** The DQN policy receives a state vector representing attack confidence, flow volume, and current network state, outputting an advisory action (e.g., `ALLOW`, `ALERT`, `RATE_LIMIT`, `BLOCK`).
8. **Safety & Audit:** The decision is logged to the in-memory observation queue with its timestamp, endpoints, score, and detection source, and broadcast to the dashboard.

### 6.2 The Offline Research & Evaluation Path
1. **Dataset Loading:** Held-out benchmark test partitions (e.g., 355,865 test flows for CIC-IDS2017) are loaded from disk with verified SHA-256 checksums.
2. **Schema & Label Isolation:** Metadata columns (IPs, ports, timestamps) and ground-truth labels (`Label`) are isolated before preprocessing to prevent data leakage.
3. **Preprocessing:** The training-fitted preprocessor (`preprocessor.joblib`) transforms numerical columns without refitting.
4. **Multi-Model Inference:**
   - Random Forest computes tabular class probabilities.
   - Supervised LSTM evaluates causal sequences ($T=5$ past flows).
   - Fusion engine computes linear weighted blend: $S_{fusion} = \alpha S_{RF} + (1-\alpha) S_{LSTM}$.
5. **Statistical Verification:** Computes accuracy, precision, recall, F1, PR-AUC, confusion matrices, and 95% bootstrap confidence intervals across random seeds (42, 123, 456).
6. **Artifact Generation:** Output metrics, ROC/PR curves, and TreeSHAP global importance plots are saved to `results/phase1/` and `results/phase2/`.

---

## 7. Data Flow and Model Contracts

### 7.1 R10 Contract (10 Canonical Features)
Used by **CIC-IDS2017** and **CSE-CIC-IDS2018**:

| Index | Feature Name | Description | Units / Type | Range / Semantics |
|---|---|---|---|---|
| 0 | `flow_duration_ms` | Elapsed time from first to last packet in flow | Milliseconds (float) | $\ge 0.0$ |
| 1 | `flow_packets_per_s` | Total flow packets divided by flow duration in seconds | Packets/second (float) | $\ge 0.0$ |
| 2 | `flow_bytes_per_s` | Total flow bytes divided by flow duration in seconds | Bytes/second (float) | $\ge 0.0$ |
| 3 | `packet_length_mean` | Arithmetic mean of all packet byte sizes in flow | Bytes (float) | $[0.0, 65535.0]$ |
| 4 | `packet_length_std` | Population standard deviation of packet byte sizes | Bytes (float) | $\ge 0.0$ |
| 5 | `syn_count` | Total packets with TCP SYN flag set | Count (float) | $\ge 0.0$, integer value |
| 6 | `ack_count` | Total packets with TCP ACK flag set | Count (float) | $\ge 0.0$, integer value |
| 7 | `rst_count` | Total packets with TCP RST flag set | Count (float) | $\ge 0.0$, integer value |
| 8 | `fin_count` | Total packets with TCP FIN flag set | Count (float) | $\ge 0.0$, integer value |
| 9 | `syn_ack_ratio` | Ratio of SYN count to ACK count: $\frac{\text{syn}}{\max(\text{ack}, 1.0)}$ | Dimensionless (float) | $\ge 0.0$ |

### 7.2 R4 Contract (4 Canonical Features)
Used by **UNSW-NB15** (sensor-degraded baseline):

| Index | Feature Name | Description | Units / Type |
|---|---|---|---|
| 0 | `flow_duration_ms` | Elapsed flow duration | Milliseconds |
| 1 | `flow_packets_per_s` | Packet rate per second | Packets/second |
| 2 | `flow_bytes_per_s` | Byte rate per second | Bytes/second |
| 3 | `packet_length_mean` | Mean packet length | Bytes |

### 7.3 R10-FlowSeq Contract (Approved Temporal Sequence Contract)
Approved in Phase 1C for host-aware chronological flow sequences ($K=5$ flows per source host):
Each sequence step $k$ contains the 10 canonical R10 features plus the inter-flow arrival delta ($\Delta t_{\text{inter-flow}}$):

| Index | Feature Name | Description | Units / Type | Physical Invariant |
|---|---|---|---|---|
| 0 | `flow_duration_ms` | Elapsed duration of completed flow | Milliseconds | $\ge 0.0$ |
| 1 | `flow_packets_per_s` | Total flow packets divided by flow duration | Packets/second | $\ge 0.0$ |
| 2 | `flow_bytes_per_s` | Total flow bytes divided by flow duration | Bytes/second | $\ge 0.0$ |
| 3 | `packet_length_mean` | Mean of packet lengths across flow | Bytes | $[0.0, 65535.0]$ |
| 4 | `packet_length_std` | Sample standard deviation of packet sizes | Bytes | $\ge 0.0$ |
| 5 | `syn_count` | TCP SYN flag count in flow | Count | Integer $\ge 0$ |
| 6 | `ack_count` | TCP ACK flag count in flow | Count | Integer $\ge 0$ |
| 7 | `rst_count` | TCP RST flag count in flow | Count | Integer $\ge 0$ |
| 8 | `fin_count` | TCP FIN flag count in flow | Count | Integer $\ge 0$ |
| 9 | `syn_ack_ratio` | Ratio of SYN count to ACK count: $\frac{\text{syn}}{\max(\text{ack}, 1.0)}$ | Ratio | Dimensionless $\ge 0.0$ |
| 10 | `inter_flow_delta_s` | Elapsed time since previous flow from this host: $t_{\text{start}}(f_i) - t_{\text{start}}(f_{i-1})$ | Seconds | Clamped to $[0.0, 300.0]$ |

*Historical Note on T10-Host*: The earlier proposed fixed-window contract (`T10-Host`) was audited in Phase 1B and formally rejected (NO-GO) because calculating sub-second packet rates from completed flow CSVs required fabricating ungrounded packet arrival distributions. Option A (`R10-FlowSeq`) was selected and approved as scientifically authentic.

### 7.4 Schema & Contract Enforcement Rules
1. **Zero Silent Fallbacks:** If an input dictionary or CSV row is missing any feature in the active contract, inference raises a `ContractViolationError` or validation error; missing features are **never** replaced with invented defaults.
2. **Non-Finite Value Handling:** Rows containing `NaN`, `+Inf`, `-Inf`, or non-numeric values are rejected at the schema gate and logged in row accounting records.
3. **Single Preprocessing Pass:** Preprocessing is applied exactly once via the fitted `StandardScaler` / pipeline loaded from `preprocessor.joblib`. Models are never fed raw unscaled features when a preprocessor is registered.

---

## 8. Rule, RF, TreeSHAP, and DQN Responsibilities

> [!IMPORTANT]
> **Real End-to-End Integration Requirement:**
> Run at least one complete integrated demonstration where captured or replayed traffic travels through the actual operational pipeline. Verify that the resulting XGBoost/RF prediction, TreeSHAP explanation, DQN recommendation, safety decision and response record are associated with the same security event and visible in the SOC Operations Console (`http://127.0.0.1:8000`). Unit tests alone do not satisfy this criterion.

```mermaid
stateDiagram-v2
    [*] --> Ingestion
    Ingestion --> FlowAggregation
    FlowAggregation --> FeatureContract
    
    state FeatureContract {
        [*] --> DeterministicRules
        [*] --> Random精密Forest
        DeterministicRules --> RuleOutcome: Rule Matches
        Random精密Forest --> MLOutcome: Attack Prob (0-1)
    }
    
    state AlertDecoupling {
        RuleOutcome --> AlertRecord
        MLOutcome --> AlertRecord
    }
    
    AlertRecord --> TreeSHAP: RF Prediction Attribution
    AlertRecord --> DQNPolicy: State Vector Mapping
    DQNPolicy --> SafetyGate: Candidate Action
    SafetyGate --> AdvisoryDispatch: Safe Recommendation
    AdvisoryDispatch --> [*]
```

### 8.1 Deterministic Rule Engine
- **Purpose:** Sub-millisecond policy violation and attack signature detection.
- **Rules:**
  1. `RULE-TCP-INVALID-FLAGS`: Detects SYN+FIN, SYN+RST, Xmas scan (FIN+PSH+URG), and NULL scan (flags=0).
  2. `RULE-SYN-FLOOD`: Detects $\ge 20$ SYNs with 0 ACKs, or $\ge 10$ SYNs with SYN/ACK ratio $\ge 10.0$.
  3. `RULE-PORT-SCAN`: Detects probe flows with $\ge 5$ SYNs and $\le 250$ total bytes.
  4. `RULE-HIGH-RATE-BURST`: Detects volumetric bursts $\ge 50,000$ pkts/s or $\ge 50$ MB/s.
  5. `RULE-IP-SPOOF-RESERVED`: Detects source IP `0.0.0.0` or cross-interface loopback spoofing.
- **Integrity Rule:** Rule triggers are recorded in `rule_matches` and `rule_triggered`. They never mutate the Random Forest confidence score.

### 8.2 Random Forest (Primary ML Detector)
- **Purpose:** Non-linear statistical classification over continuous tabular flow features.
- **Model Architecture:** 100 estimators, balanced class weights, Gini impurity criterion.
- **Contract Compatibility:** Verified against `preprocessor.joblib` and feature names matching `R10_FEATURES` or `R4_FEATURES`.
- **Operational Threshold:** Research threshold $\tau = 0.50$; operational candidate threshold $\tau = 0.85$.

### 8.3 TreeSHAP Explainability
- **Purpose:** Mathematically rigorous local feature attribution for Random Forest predictions.
- **Guarantee:** Computes exact Shapley values via TreeSHAP algorithm ($\sum \phi_i = f(x) - E[f(x)]$).
- **Boundary:** Explains **only** the Random Forest prediction on tabular features. TreeSHAP does **not** explain the DQN policy, the rule engine, or the LSTM sequence model.

### 8.4 Deep Q-Network (DQN) Response Policy
- **Purpose:** Cost-sensitive autonomous incident response recommendation under operational cost penalties.
- **Action Spaces:**
  - **3-Action Regime:** `ALLOW` (0), `RATE_LIMIT` (1), `BLOCK` (2).
  - **4-Action Regime:** `ALLOW` (0), `RATE_LIMIT` (1), `ISOLATE` (2), `BLOCK` (3).
- **State Vector:** Normalized 6-dimensional causal observation vector in $\mathbb{R}^6$:
  $\mathbf{s}_t = [S_t, \Delta S_t, N_{\text{alert}}, a_{t-1}, c_t, v_t]$, where $S_t \in [0, 1]$ is the continuous attack confidence score, $\Delta S_t$ is the score trajectory (difference from rolling window mean), $N_{\text{alert}}$ is the local alert density fraction, $a_{t-1}$ is the previous executed action (normalized), $c_t$ is the cooldown timer fraction, and $v_t$ is the normalized flow volumetric rate. Zero attack-family labels or multiclass outputs exist in the DQN state.
- **Cost Formulation:** Evaluated under five operational cost regimes (Standard Enterprise, Mission Critical, Public DMZ, Adversarial Asymmetric, High Availability) penalizing false positive blocks against service disruptions.

---

## 9. Optional LSTM and Fusion Evaluation Role

### 9.1 Experimental Baseline Nature
The supervised Long Short-Term Memory (LSTM) sequence model ($T=5$ causal time steps) and linear score fusion engine ($\alpha S_{RF} + (1-\alpha)S_{LSTM}$) are **strictly offline experimental baselines**.

### 9.2 Evidence and Rationale for Exclusion from Live Path
1. **Empirical Performance Comparison across Benchmarks:**
   - **CIC-IDS2017 Held-Out Test Set** (`EXP-P1-CIC2017-R10-001`, $N = 355,865$):
     - **Random Forest (Operational):** Accuracy $98.15\%$, Precision $91.51\%$, Recall $99.01\%$, F1-Score **$0.9512$**, PR-AUC $0.9824$, ROC-AUC $0.9968$.
   - **CSE-CIC-IDS2018 Full Multi-Class Test Set** (`EXP-P1-CSE2018-R10-MULTI-001`, $N = 1,662,459$):
     - **Random Forest (Operational):** Accuracy $97.23\%$, Precision $82.42\%$, Recall $95.80\%$, F1-Score **$0.8861$**, PR-AUC $0.9676$, ROC-AUC $0.9902$.
   - **UNSW-NB15 Sensor-Degraded Test Set** (`EXP-P1-UNSWNB15-R10-MULTI-001`, $N = 24,504$, R4 contract):
     - **Random Forest (Operational):** Accuracy $85.88\%$, Precision $79.62\%$, Recall $92.23\%$, F1-Score **$0.8546$**, PR-AUC $0.9321$, ROC-AUC $0.9485$.
   - **Targeted Tuesday 2018 Flood Window** (`EXP-P2-LSTM-VALID-001`, $N = 8,726$, LOIC-HTTP active window $t \in [1519121000, 1519125500]$):
     - **Random Forest Baseline:** F1-Score **$0.9977$**.
     - **PyTorch LSTM (FlowSeq):** F1-Score **$0.9996$** ($\Delta F_1 = +0.0019$, $+0.19\%$ relative gain representing only 16 additional correctly classified flows out of 8,726).
2. **Marginal Value vs. Operational Complexity:** The tiny $+0.19\%$ F1 gain of the LSTM requires buffering $K=5$ flows per source host, creating **cold-start blindness** on flows 1 to 4 and exposing the NIDS to **state-exhaustion denial of service** during IP-spoofed volumetric floods.
3. **Explainability Feasibility:** TreeSHAP provides microsecond, exact explanations for tree ensembles. Explaining recurrent sequence models requires gradient-based or perturbation SHAP (KernelSHAP) which is computationally prohibitive for real-time traffic.
4. **Preservation Commitment:** All LSTM checkpoints (`models/registry/EXP-P1-*-LSTM-*`, `results/experiments/EXP-P2-LSTM-VALID-001/lstm_flowseq_best.pt`) and fusion code remain in the repository and are fully tested and reproducible in the offline benchmark evaluation suite.

---

## 10. Safety Boundaries

### 10.1 Advisory / Dry-Run Invariant
The live monitor and dashboard operate in **observational dry-run mode**. Recommended actions from the DQN or rule engine are surfaced in event records and UI badges, but **never** executed against the host operating system's network stack.

### 10.2 Host Protection Guarantees
- **No Host Sudo Subprocesses:** Standard execution spawns no subprocesses invoking `iptables`, `nftables`, `ip route`, or `tc`.
- **Interface Scoping:** Raw socket capture requires CAP_NET_RAW or root permissions, but the socket is opened in read-only mode (`SOCK_RAW`, `ETH_P_ALL`), incapable of injecting or dropping frames.
- **Isolated Lab Netns Sandbox:** Active actuation testing (Phase 3H) is restricted to disposable Linux network namespaces (`xrlids-test-ns`) over virtual ethernet (`veth`) pairs in subnet `10.200.1.0/24`. A baseline audit confirms host firewall state before and after execution; any residual rule aborts the test.
- **Automatic Rollback:** If lab actuation is tested, transactions use atomic state commits with timeout-based automatic rollback (default 30-second watchdog).

---

## 11. Evaluation Methodology

### 11.1 Benchmark Datasets & Splits
1. **CIC-IDS2017 (Flagship Benchmark):**
   - Source: University of New Brunswick / Canadian Institute for Cybersecurity.
   - Total clean records: 2,099,021 flows across 8 CSV files.
   - Partitioning: GroupKFold split by calendar date and attack campaign (temporal hold-out) to prevent data leakage.
   - Held-out test set: 355,865 flows (seed 42).
2. **CSE-CIC-IDS2018 (Enterprise Cloud Benchmark):**
   - Source: AWS infrastructure simulation.
   - Held-out test set: 1,661,216 flows.
3. **UNSW-NB15 (Sensor-Degraded Baseline):**
   - Source: Australian Defence Force Academy.
   - Evaluated under 4-feature contract (R4).
   - Held-out test set: 24,527 flows.

### 11.2 Evaluation Metrics
- **Detection Performance:** Confusion matrices, Precision, Recall, F1-Score, False Positive Rate (FPR), and Area Under the Precision-Recall Curve (PR-AUC).
- **Statistical Significance:** 1,000-sample bootstrap confidence intervals ($95\%$ CI) and 3-seed variance evaluation (seeds 42, 123, 456).
- **Latency Benchmarking:**
  - Flow-feature extraction latency.
  - Random Forest inference latency (with and without scaling).
  - TreeSHAP explanation latency (single vector and batch).
  - End-to-end packet-to-dashboard pipeline latency.
  - Reported via 100-iteration warm-up and percentiles (P50, P90, P95, P99).

---

## 12. Known Limitations

1. **Completed-Flow Timing Constraint:** Because the feature contract requires bidirectional statistical moments (duration, mean packet length, SYN/ACK ratio), classification occurs when a flow completes (via TCP FIN/RST) or when the 120-second idle timeout elapses. The system does not detect attacks mid-flight on the first packet.
2. **Tabular RF Evasion Under Fast Flood Bursts:** As documented in `xrlids.demo.attack_sim`, high-volume fast SYN flood bursts and horizontal port sweeps produce feature shapes (e.g. sub-millisecond durations with high packet rates) that the frozen RF model—trained on benchmark distributions—evaluates as low attack probability ($\le 0.20$). This behavior is preserved honestly and directly motivates the deterministic Rule Engine, which catches these attacks via `RULE-SYN-FLOOD` and `RULE-PORT-SCAN`.
3. **Explainability Boundary:** TreeSHAP feature attributions explain the Random Forest classifier only. They do not explain the DQN Q-value landscape or the rule engine triggers.
4. **Offline Evaluation vs. Live Traffic Shift:** Performance metrics reported on held-out benchmark splits reflect identical distribution conditions. Real-world enterprise traffic subject to protocol variations, MTU differences, or zero-day exploits will exhibit different error profiles.
5. **Sample Simulation Scope:** Packets synthesized in memory by `attack_sim.py` test pipeline plumbing and score calibration; they are synthetic demonstrations and not substitutes for empirical held-out benchmark verification.

---

## 13. Real-Time Scapy Live Demonstration & Isolated Lab Architecture

### 13.1 Isolated Lab Topology & Target Safety
The live demonstration operates within a strictly isolated, bounded sandbox to guarantee zero interference with production networks, public subnets, or host loopback sockets:
- **Designated Subnet:** `10.200.1.0/24` (virtual ethernet pairs or virtual packet injection queue).
- **Target IP:** `10.200.1.3` (`VICTIM_IP`).
- **Attacker IP:** `10.200.1.2` (`ATTACKER_IP`).
- **Target Safety Enforcer:** `validate_target_safety(ip)` strictly asserts that destination IPs fall within `10.200.1.0/24` or loopback `127.0.0.1`. Any external, public, or unauthorized IP is rejected with `TargetIsolationError`.

### 13.2 Calibrated Scapy Traffic Scenarios
The traffic simulator (`src/xrlids/demo/scapy_simulator.py`) generates real wire-format Scapy packets across four distinct, reproducible operational scenarios:
1. **Scenario A — Benign Baseline Traffic (12 packets):**
   - Clean 3-way TCP handshake (SYN $\to$ SYN/ACK $\to$ ACK) on port 80.
   - HTTP GET request and 200 OK payload exchange.
   - Graceful 4-way connection teardown (FIN/ACK $\to$ ACK $\to$ FIN/ACK $\to$ ACK).
   - Standard ICMP Echo Request and Echo Reply ping exchange.
   - Result: 0 rule alerts, RF evaluates low attack score ($< 0.05$), $100\%$ benign baseline.
2. **Scenario B — Port Scan Simulation (15 packets):**
   - Sequential probes targeting ports 21 (FTP), 22 (SSH), 80 (HTTP), 443 (HTTPS), and 8080 (HTTP-Alt).
   - Simulates 4 closed ports responding with TCP RST/ACK and 1 open port (80) responding with SYN/ACK.
   - Result: Deterministic rule `RULE-PORT-SCAN` detects multiple closed/probe ports; triggers alert.
3. **Scenario C — TCP SYN Burst (60 packets):**
   - Rapid burst of 60 raw TCP SYN packets (no completed handshakes) across 2 ephemeral source ports (30 SYNs each).
   - Simulates asymmetric connection table starvation.
   - Result: Deterministic rule `RULE-SYN-FLOOD` triggers alert; Dueling DQN receives elevated attack score ($S_t$) and proposes rate limiting or host blocking, validated through `DeterministicSafetyGate`.
4. **Scenario D — ICMP Burst (40 packets):**
   - High-frequency burst of 40 ICMP Echo Request packets (type 8, code 0) within a 0.20-second window.
   - Result: Deterministic rule `RULE-ICMP-FLOOD` triggers alert on volumetric ping flood.

### 13.3 Real Operational Pipeline
Traffic flows through the exact operational intrusion detection and response pipeline without synthetic mocking:
1. **Scapy Packet Ingestion:** Packets are converted to canonical `PacketInfo` dataclasses and delivered into a non-blocking queue.
2. **Bidirectional Flow Reconstruction:** `FlowBuilder` matches packets into bidirectional flows, updating forward/backward packet counts, byte volumes, and TCP control flag histograms.
3. **Feature Extraction:** Completed flows emit normalized 10-feature R10 vectors (`flow_duration_ms`, `flow_packets_per_s`, `flow_bytes_per_s`, `packet_length_mean`, `packet_length_std`, `syn_count`, `ack_count`, `rst_count`, `fin_count`, `syn_ack_ratio`).
4. **Operational ML Inference:** `RandomForest` evaluates the normalized feature vector and computes $P(\text{ATTACK})$ as the sole operational detector ($< 0.8\,\text{ms}$).
5. **Deterministic Security Rules:** `RuleEngine` evaluates RFC violations and volumetric heuristics independently of ML inference.
6. **Local Explainability:** `explain_flow_prediction` computes TreeSHAP additive feature attributions ($\phi_i$) for the exact input vector against the loaded Random Forest model trees.
7. **Advisory DQN Response:** 6D state vector $\mathbf{s}_t = [S_t, \Delta S_t, N_{\text{alert}}, a_{t-1}, c_t, v_t]$ is fed to `DuelingQNetwork`, estimating Q-values across the action space (`ALLOW`, `ALERT`, `RATE_LIMIT`, `BLOCK`).
8. **Deterministic Safety Gate:** `DeterministicSafetyGate` enforces cooldown windows (30 steps), blast radius caps ($5\%$), and critical host allowlists. All actions remain strictly **advisory** (dry-run).
9. **Event Timeline & REST Delivery:** Consolidated snapshots and chronological events are served via `GET /api/demo/status`, `POST /api/demo/simulate`, and `GET /api/demo/explain`.

### 13.4 Viva Demonstration Interface (`demo.html`)
The Viva frontend provides an uncluttered, high-contrast cybersecurity operations console:
- **Header:** System title, monitoring status (`STOPPED`/`RUNNING`), mode (`ISOLATED LAB`), model status (`LOADED`), and persistent navigation to the Research Dashboard.
- **Main Controls:** Start/Stop Monitoring, Scenario Selector (A, B, C, D), Launch/Stop Simulation, Reset Session, and Export Report (JSON/CSV).
- **Four Metric Cards:** Packets Captured, Flows Processed, Threats Detected, Active Alerts.
- **Six Specialized Panels:**
  1. *Live Traffic Panel:* Real-time flow table with timestamps, endpoints, protocols, packet counts, and durations.
  2. *Threat Detection Panel:* Flow results, detection provenance (`RF`, `RULE`, `HYBRID`), confidence scores, and rule match badges.
  3. *TreeSHAP Explainability Panel:* Interactive waterfall chart showing top positive and negative contributing features for any selected flow.
  4. *Autonomous Response Advisory Panel:* DQN proposed action, safety gate enforced action, override badges, and strict dry-run notice.
  5. *Performance & Latency Panel:* P50, P95, P99 latency percentiles across Feature Extraction, RF Inference, Rule Engine, and DQN Response Selection.
  6. *Chronological Event Timeline:* Detailed audit stream of capture starts, packet bursts, threat detections, and safety gate decisions.
