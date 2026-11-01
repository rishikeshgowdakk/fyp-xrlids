# XRL-IDARS 79-Column Progressive Feature Engineering Study (`R4` $\to$ `R78`) — Full-Population Benchmark (`CIC-IDS2017` & `CSE-CIC-IDS2018` Only)

**Document ID:** `XRL-DOC-FEAT-STUDY-001`  
**Status:** Verified Full-Population Empirical Benchmark (`sample_limit=None`, 178/178 Practical Audit Checks Passed)  
**Benchmark Scope:** **CIC-IDS2017** (`1,775,411` flows) and **CSE-CIC-IDS2018** (`4,145,235` flows) ONLY (**UNSW-NB15** is strictly excluded by architectural policy)  
**Schema Scope:** Progressive expansion from **4 minimal features (`R4`)** up to **all 78 predictive CICFlowMeter features + 1 `Label` target column = 79 columns (`R78`)**

---

## 1. Progressive 8-Rung Feature Architecture (`R4` $\to$ `R78` = 79 Columns)

Defined in [`src/xrlids/features/enterprise_79col.py`](file:///home/rishikesh/Desktop/fyp-xrlids/src/xrlids/features/enterprise_79col.py):

| Rung | Predictive Features | Total Columns (`+ Label`) | Feature Engineering Tier Added | Live eBPF/AF_XDP Wire Feasible |
| :--- | :---: | :---: | :--- | :---: |
| **`R4`** | `4` | `5` | Minimal volumetric & rate baseline (`flow_duration_ms`, `flow_packets_per_s`, `flow_bytes_per_s`, `packet_length_mean`) | `4 / 4` (`100%`) |
| **`R10`** | `10` | `11` | **Canonical Live Production Contract (D-002)**: Packet length std + TCP flag counts (`SYN`, `ACK`, `RST`, `FIN`) + `syn_ack_ratio` | `10 / 10` (`100%`) |
| **`R15`** | `15` | `16` | Directional asymmetry ratios (`fwd_bwd_packet_ratio`, `fwd_bwd_byte_ratio`) + flow/forward IAT mean & std | `15 / 15` (`100%`) |
| **`R20`** | `20` | `21` | Backward IAT mean, activity/idle burst windows (`active_mean_ms`, `idle_mean_ms`), subflow packet counts | `20 / 20` (`100%`) |
| **`R30`** | `30` | `31` | Extended L4 directional packet rates, `destination_port`, `down_up_ratio`, header lengths, `PSH`/`URG`/`ECE` flags | `30 / 30` (`100%`) |
| **`R45`** | `45` | `46` | Directional packet/byte totals, forward/backward packet length min/max/mean/std, overall packet length bounds & variance | `45 / 45` (`100%`) |
| **`R60`** | `60` | `61` | Flow/Forward/Backward IAT totals & min/max/std bounds, segment sizes, initial TCP window bytes (`init_win_bytes_*`), `act_data_pkt_fwd` | `60 / 60` (`100%`) |
| **`R78`** | **`78`** | **`79`** | **Complete 79-Column Schema**: `min_seg_size_forward`, subflow byte volumes, active/idle std/max/min, directional `PSH`/`URG`/`CWE` flags, bulk transfer rates | `60 / 78` (`76.9%`) |

---

## 2. Full-Population Accuracy & F1 Progression Across All 8 Rungs

### 2.1 CIC-IDS2017 Full Population (`1,775,411` Clean Flows: `1,065,246` Train / `355,082` Val / `355,083` Test)

| Rung | Columns (`Feats + Label`) | Naive Acc | Logistic Reg Acc (F1) | Binary RF Acc (F1) | Binary RF FPR | **Binary XGBoost Acc (F1)** | **Binary XGBoost FPR** | Multiclass RF Acc (Macro-F1) | **Multiclass XGB Acc (Macro-F1)** |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **`R4`** | `4 + 1 = 5` | `81.06%` | `86.67%` (`0.6727`) | `97.91%` (`0.9468`) | `2.19%` | **`97.93%`** (`0.9456`) | **`1.32%`** | `91.59%` (`0.5863`) | **`98.05%` (`0.6946`)** |
| **`R10`** | `10 + 1 = 11` | `81.06%` | `89.15%` (`0.7621`) | `97.93%` (`0.9475`) | `2.21%` | **`98.30%` (`0.9553`)** | **`1.10%`** | `91.31%` (`0.6228`) | **`98.41%` (`0.7136`)** |
| **`R15`** | `15 + 1 = 16` | `81.06%` | `92.15%` (`0.8170`) | **`99.55%` (`0.9882`)** | `0.26%` | `99.46%` (`0.9857`) | **`0.23%`** | `94.53%` (`0.6818`) | **`99.56%` (`0.7743`)** |
| **`R20`** | `20 + 1 = 21` | `81.06%` | `92.45%` (`0.8245`) | **`99.60%` (`0.9895`)** | `0.21%` | `99.55%` (`0.9882`) | **`0.12%`** | `94.59%` (`0.6716`) | **`99.62%` (`0.8094`)** |
| **`R30`** | `30 + 1 = 31` | `81.06%` | `92.10%` (`0.8184`) | **`99.67%` (`0.9913`)** | `0.18%` | `99.61%` (`0.9896`) | **`0.10%`** | `95.73%` (`0.6844`) | **`99.69%` (`0.8133`)** |
| **`R45`** | `45 + 1 = 46` | `81.06%` | `92.86%` (`0.8333`) | **`99.73%` (`0.9929`)** | `0.21%` | `99.69%` (`0.9917`) | **`0.10%`** | `95.75%` (`0.6836`) | **`99.73%` (`0.8447`)** |
| **`R60`** | `60 + 1 = 61` | `81.06%` | `94.36%` (`0.8669`) | `99.85%` (`0.9960`) | `0.10%` | **`99.89%` (`0.9970`)** | **`0.04%`** | `98.76%` (`0.7307`) | **`99.88%` (`0.8822`)** |
| **`R78`** | **`78 + 1 = 79`** | `81.06%` | `94.55%` (`0.8710`) | `99.85%` (`0.9961`) | `0.10%` | **`99.89%` (`0.9970`)** | **`0.04%`** | `98.01%` (`0.7128`) | **`99.88%` (`0.8571`)** |

### 2.2 CSE-CIC-IDS2018 Full Population (`4,145,235` Clean Flows: `2,487,141` Train / `829,047` Val / `829,047` Test)

| Rung | Columns (`Feats + Label`) | Naive Acc | Logistic Reg Acc (F1) | Binary RF Acc (F1) | Binary RF FPR | **Binary XGBoost Acc (F1)** | **Binary XGBoost FPR** | Multiclass RF Acc (Macro-F1) | **Multiclass XGB Acc (Macro-F1)** |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **`R4`** | `4 + 1 = 5` | `83.54%` | `61.09%` (`0.3620`) | `93.02%` (`0.8075`) | `6.19%` | **`94.36%` (`0.8159`)** | **`2.00%`** | `60.89%` (`0.4589`) | **`93.89%` (`0.6278`)** |
| **`R10`** | `10 + 1 = 11` | `83.54%` | `73.37%` (`0.4683`) | `93.45%` (`0.8182`) | `5.79%` | **`95.02%` (`0.8383`)** | **`1.70%`** | `66.67%` (`0.4972`) | **`94.49%` (`0.6591`)** |
| **`R15`** | `15 + 1 = 16` | `83.54%` | `80.66%` (`0.5846`) | `98.23%` (`0.9458`) | `0.96%` | **`98.32%` (`0.9478`)** | **`0.52%`** | `78.03%` (`0.5523`) | **`97.64%` (`0.7050`)** |
| **`R20`** | `20 + 1 = 21` | `83.54%` | `82.42%` (`0.6239`) | `98.25%` (`0.9467`) | `0.94%` | **`98.36%` (`0.9491`)** | **`0.51%`** | `77.47%` (`0.5534`) | **`97.67%` (`0.6990`)** |
| **`R30`** | `30 + 1 = 31` | `83.54%` | `87.55%` (`0.7043`) | `98.36%` (`0.9498`) | `0.83%` | **`98.57%` (`0.9553`)** | **`0.33%`** | `78.58%` (`0.6151`) | **`98.61%` (`0.7623`)** |
| **`R45`** | `45 + 1 = 46` | `83.54%` | `93.14%` (`0.8180`) | `98.33%` (`0.9488`) | `0.90%` | **`98.56%` (`0.9550`)** | **`0.33%`** | `79.28%` (`0.6059`) | **`98.62%` (`0.7871`)** |
| **`R60`** | `60 + 1 = 61` | `83.54%` | `96.58%` (`0.9012`) | `98.70%` (`0.9598`) | `0.44%` | **`98.96%` (`0.9675`)** | **`0.02%`** | `78.12%` (`0.6260`) | **`98.97%` (`0.8295`)** |
| **`R78`** | **`78 + 1 = 79`** | `83.54%` | `96.63%` (`0.9023`) | `98.64%` (`0.9581`) | `0.54%` | **`98.97%` (`0.9678`)** | **`0.02%`** | `77.83%` (`0.6264`) | **`98.98%` (`0.8266`)** |

---

## 3. Key Feature Engineering Findings & Champion Model Decision

1. **Two Major Accuracy Inflection Points Across the 79 Columns**:
   - **Jump 1 (`R10` $\to$ `R15`)**: Adding directional asymmetry (`fwd_bwd_packet_ratio`, `fwd_bwd_byte_ratio`) and inter-arrival timing (`iat_mean_ms`, `iat_std_ms`, `fwd_iat_mean_ms`) boosts XGBoost accuracy on CIC-IDS2017 from `98.30%` $\to$ `99.46%` (and RF from `97.93%` $\to$ `99.55%`), and on CSE-CIC-IDS2018 from `95.02%` $\to$ `98.32%` (`+3.30%` accuracy, `+0.1095` F1).
   - **Jump 2 (`R45` $\to$ `R60` $\to$ `R78`)**: Adding initial TCP window negotiation bytes (`init_win_bytes_forward`, `init_win_bytes_backward`), backward IAT dispersion (`bwd_iat_std_ms`), and minimum forward segment size (`min_seg_size_forward`) drives XGBoost to its peak accuracy of **`99.89%`** (`F1 = 0.9970`, `FPR = 0.04%`) on CIC-IDS2017 and **`98.97%`** (`F1 = 0.9678`, `FPR = 0.02%`) on CSE-CIC-IDS2018.
2. **Enterprise Champion Selection (`XGBoostDetector` over `RandomForestDetector`)**:
   - Across both full-population datasets at `R78` (79 columns), **XGBoost** achieves higher accuracy (`99.89%` vs. `99.85%` on CIC-IDS2017; `98.97%` vs. `98.64%` on CSE-CIC-IDS2018), higher F1 (`0.9970` vs. `0.9961`; `0.9678` vs. `0.9581`), **2.38x to 25.0x fewer false positives** (`115` vs. `274` on CIC-IDS2017; `150` vs. `3,752` on CSE-CIC-IDS2018), **17.8x–24.3x lower single-flow inference latency**, and native exact C++ TreeSHAP (`pred_contribs`) explainability.

See [`docs/ENTERPRISE_ML_TRAINING_79COL_LIFECYCLE.md`](file:///home/rishikesh/Desktop/fyp-xrlids/docs/ENTERPRISE_ML_TRAINING_79COL_LIFECYCLE.md) for the full 6-stage lifecycle documentation and the 178/178 practical code-level authenticity audit.
