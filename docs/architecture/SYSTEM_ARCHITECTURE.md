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

<p align="center">
  <img src="../assets/operational_architecture.png" alt="XRL-IDARS High-Level System Architecture Flowchart" width="900" style="border-radius: 10px; box-shadow: 0 4px 24px rgba(0,0,0,0.45);">
</p>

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
