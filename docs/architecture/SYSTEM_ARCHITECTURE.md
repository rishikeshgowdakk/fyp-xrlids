# XRL-IDARS — System Architecture Specification

**Document ID:** `DOC-ARCH-SYSTEM-001`  
**Version:** 2.0.0  
**Status:** COMPLETE & AUTHORITATIVE  
**Date:** November 2, 2026  
**Thematic Area:** Cybersecurity, Privacy & Digital Trust  
**Institution:** JSS Academy of Technical Education, Bengaluru — Dept. of CSE  
**Project Guide:** Dr. P. B. Mallikarjuna, Professor, Dept. of CSE  
**Team Members:** Rishikesh Gowda K K (`1JS23CS136`), Sharanya M (`1JS23CS153`), Sudarshan (`1JS23CS173`), Suraj Rao G (`1JS23CS174`)  

---

## 1. Executive Overview

The **Explainable Reinforcement Learning-Based Intrusion Detection and Autonomous Response System (XRL-IDARS)** is an end-to-end, closed-loop, real-time network defense prototype. It ingests raw network packets (`wlo1` live wire, isolated lab `veth`, or offline `.pcap`), assembles bidirectional transport-layer flows, extracts deterministic statistical features (`R78` full 79-column contract and `R10` line-rate live contract), detects malicious behavior using the **XGBoost Primary Production Champion** (`99.89%` accuracy on CIC-IDS2017 `R78`, `98.97%` on CSE-CIC-IDS2018 `R78`, `98.30%` on live `R10`) paired with a **Random Forest Audit Challenger** and a **Deterministic RFC 793/1122 Rule Engine**, generates exact local **TreeSHAP** feature attributions (`< 1.6 ms`), proposes cost-optimal mitigation actions via a **6D Causal Dueling Double-DQN** (`98.54%` L1 alert auto-resolution), enforces safety invariants through a **Deterministic Safety Shield** (with 1-click active lab firewall rollback), and streams real-time telemetry to the **SOC Operations Console** (`dashboard/demo.html` / `dashboard/server.py` on port `8000`).

---

## 2. High-Level System Architecture Diagram

```mermaid
flowchart TD
    subgraph INGESTION["1. Network Ingestion Layer"]
        NIC["Live Network Interface (AF_PACKET / Scapy wlo1)"] --> INGEST["Packet Ingestion Service"]
        PCAP["Offline PCAP Replay File"] --> INGEST
        SYNTH["Controlled Scapy Lab Traffic Generator (10.200.1.0/24)"] --> INGEST
    end

    subgraph FLOW_ENGINE["2. Flow Demarcation & Aggregation"]
        INGEST --> DISSECT["Packet Dissection & Validation"]
        DISSECT --> CANONICAL["Canonical 5-Tuple Key (A < B Ordering)"]
        CANONICAL --> FLOW_TABLE["Bidirectional Flow Accumulator"]
        FLOW_TABLE --> TIMEOUT{"Expiry Check (Idle / Max / FIN/RST)"}
    end

    subgraph FEATURE_LAYER["3. Feature Extraction & Scaling"]
        TIMEOUT -->|Completed Flow| EXTRACT["R78 Full / R10 Live Feature Vectorizer"]
        EXTRACT --> SCALER["StandardScaler Transform (Train-Fitted)"]
    end

    subgraph DETECTION_LAYER["4. Hybrid Intrusion Detection Layer (Operational)"]
        SCALER --> XGB["XGBoost Production Champion (Primary) / RF Challenger"]
        EXTRACT --> RULES["Deterministic RFC 793/1122 Rule Engine"]
        XGB --> ARB{"Hybrid Decision Arbitration (XGBOOST / RULE / HYBRID)"}
        RULES --> ARB
        ARB -->|Benign| LOG_BENIGN["Log Benign Flow Event"]
        ARB -->|Attack Alert| ALERT_GEN["Generate Security Alert Event"]
    end

    subgraph EXPLAINABILITY["5. Glass-Box Explainability Layer"]
        ALERT_GEN --> TREESHAP["Exact Local TreeSHAP Explainer (< 1.6 ms)"]
        TREESHAP --> SHAP_VALS["Per-Flow Log-Odds Feature Shapley Values"]
        SHAP_VALS --> WATERFALL["4-Point SOC Card Waterfall Attribution"]
    end

    subgraph RESPONSE_LAYER["6. Autonomous Response & Safety Shield Layer"]
        ALERT_GEN --> STATE_BUILDER["6D Causal State Builder (s_t = [S_t, ΔS_t, N_alert, a_t-1, c_t, v_t])"]
        STATE_BUILDER --> DQN["6D Causal Dueling Double-DQN (ALLOW / ALERT / RATE_LIMIT / ISOLATE)"]
        DQN --> SAFETY_GATE["Deterministic Safety Shield (Gateway Immunity, <=5% Blast Cap, 30s Cooldown)"]
        SAFETY_GATE -->|Verified Action| ENFORCED["Enforced Advisory / Isolated Lab Firewall Action (1-Click Rollback)"]
    end

    subgraph PRESENTATION["7. SOC Operations Console (Port 8000)"]
        LOG_BENIGN --> TELEMETRY["HTTP / JSON Telemetry & Audit Stream"]
        WATERFALL --> TELEMETRY
        ENFORCED --> TELEMETRY
        TELEMETRY --> DASHBOARD["SOC Operations Console (dashboard/demo.html · dashboard/server.py)"]
    end

    classDef primary fill:#2563eb,stroke:#1d4ed8,stroke-width:2px,color:#fff;
    classDef alert fill:#dc2626,stroke:#b91c1c,stroke-width:2px,color:#fff;
    classDef safety fill:#16a34a,stroke:#15803d,stroke-width:2px,color:#fff;

    class XGB,EXTRACT,INGEST primary;
    class ALERT_GEN,ARB alert;
    class SAFETY_GATE,ENFORCED safety;
```

---

## 3. Fourteen Core Execution Layers

1. **Network Packet Capture**: Multi-backend packet listener supporting live WiFi Scapy sniffers (`wlo1`), isolated lab `veth` interfaces (`10.200.1.0/24`), and offline `.pcap` streams with bounded queues.
2. **Packet Parsing**: Strict protocol decoders extracting IPv4/IPv6 headers, TCP sequence/acknowledgment numbers, window sizes, flags, UDP lengths, and microsecond packet timestamps.
3. **Flow Identification & Lifecycle**: Bidirectional 5-tuple canonicalization ensuring $(A \to B)$ and $(B \to A)$ map to the same `FlowKey`. Expiry handled by idle timeout, maximum active duration, and TCP teardown flags (`FIN`, `RST`).
4. **Flow Feature Computation**: Mathematical feature vectorizer computing `R78` (78 predictive features + 1 `Label` column = 79 columns) for full-population evaluation and `R10` (10 canonical line-rate features) for live wire streams.
5. **Feature Validation & Preprocessing**: Schema validator enforcing the `R78`/`R10`/`R4` contracts, rejecting `NaN`/`Inf`, and applying frozen `StandardScaler` transformations.
6. **XGBoost Champion & RF Challenger Inference**: Gradient-boosted decision trees (`models/xgboost/`, `< 1.6 ms` CPU latency, `99.89%` accuracy on CIC-IDS2017 `R78`, `98.97%` on CSE-CIC-IDS2018 `R78`, `98.30%` on live `R10`) paired with Random Forest (`models/rf/`) as the audit challenger.
7. **Deterministic Rule Engine & Hybrid Arbitration**: Evaluates RFC 793/1122 protocol violations (`RULE-TCP-INVALID-FLAGS`, `RULE-SYN-FLOOD`, `RULE-PORT-SCAN`, `RULE-ICMP-FLOOD`) independently of ML weights and arbitrates `XGBOOST`, `RULE`, or `HYBRID` verdicts.
8. **Explainability Generation (TreeSHAP)**: Exact local TreeSHAP game-theoretic feature attribution (`< 1.6 ms`) identifying top positive and negative log-odds drivers of every flagged flow.
9. **Alert Event Creation**: Serializable `SecurityEvent` packaging flow 5-tuple, timestamp, prediction score, detection provenance, and top SHAP drivers.
10. **6D Causal State Aggregation**: Rolling 60s source activity tracker constructing the 6D causal state vector $\mathbf{s}_t = [S_t, \Delta S_t, N_{\text{alert}}, a_{t-1}, c_t, v_t] \in \mathbb{R}^6$.
11. **Dueling Double-DQN Response Policy**: Neural value-and-advantage policy network recommending graduated containment (`ALLOW`, `ALERT`, `RATE_LIMIT`, `ISOLATE`) with `98.54%` L1 alert auto-resolution.
12. **Deterministic Safety Shield**: Non-bypassable invariant gate enforcing critical gateway/DNS immunity, $\le 5\%$ subnet blast-radius circuit breaker, and 30s oscillation cooldown.
13. **Response Execution & Active Lab Rollback**: Advisory dry-run logging on host interfaces, plus real isolated-lab (`10.200.1.0/24`) firewall containment verified via 4-packet ICMP reachability probes and 1-click operator rollback.
14. **SOC Operations Console (`Port 8000`)**: High-contrast operational web interface (`dashboard/demo.html` served by `dashboard/server.py`) providing interactive pipeline stage inspection, 4-Point SOC Incident Decision Cards, TreeSHAP waterfalls, latency percentiles (`P50 = 1.24 ms`), audit timeline, and passive WiFi device discovery.
