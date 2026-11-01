# XRL-IDARS — Live 1.5-Minute Operational Demo Video & QR Code Verification Report

**Generated:** November 2, 2026  
**Institution:** JSS Academy of Technical Education, Bengaluru — Dept. of CSE  
**Thematic Area / Domain:** Cybersecurity, Privacy & Digital Trust  
**Team Members:** Rishikesh Gowda K K (`1JS23CS136`), Sharanya M (`1JS23CS153`), Sudarshan (`1JS23CS173`), Suraj Rao G (`1JS23CS174`)  
**Project Guide:** Dr. P. B. Mallikarjuna (Professor, Dept. of CSE)

---

## 1. Deliverables Summary

| Deliverable | File Path | Specification / Verification |
| :--- | :--- | :--- |
| **1.5-Minute Full-HD Demo Video** | [`artifacts/open_day_2026/XRL_IDARS_Open_Day_Demo.mp4`](file:///home/rishikesh/Desktop/fyp-xrlids/artifacts/open_day_2026/XRL_IDARS_Open_Day_Demo.mp4) | `1920x1080` @ `30 FPS`, H.264 / AAC (`192 kbps`), **97.8s (~1.5 min)**, **Zero Burned-In Subtitles** |
| **Mirror Demo Video (Docs)** | [`docs/videos/xrl_idars_live_operational_demo.mp4`](file:///home/rishikesh/Desktop/fyp-xrlids/docs/videos/xrl_idars_live_operational_demo.mp4) | Identical Full-HD MP4 copy for documentation embedding |
| **Normal-Speed Male Voiceover** | [`artifacts/open_day_2026/narration_full.wav`](file:///home/rishikesh/Desktop/fyp-xrlids/artifacts/open_day_2026/narration_full.wav) | `en-US-AndrewNeural` Male Voice at **Normal Pace (`rate="+0%"`, no `atempo` speedup)** |
| **1.5-Minute Demo Script** | [`artifacts/open_day_2026/VIDEO_SCRIPT.md`](file:///home/rishikesh/Desktop/fyp-xrlids/artifacts/open_day_2026/VIDEO_SCRIPT.md) | Scene-by-scene narration, human operator choreography, and real-world impact |
| **High-Res Video QR Code** | [`artifacts/open_day_2026/QR_CODE_DEMO_VIDEO.png`](file:///home/rishikesh/Desktop/fyp-xrlids/artifacts/open_day_2026/QR_CODE_DEMO_VIDEO.png) | Error-Correction Level H QR code linking directly to the demo video |
| **Exhibition QR Poster Card** | [`artifacts/open_day_2026/QR_CODE_CARD.png`](file:///home/rishikesh/Desktop/fyp-xrlids/artifacts/open_day_2026/QR_CODE_CARD.png) | Styled `900x1120` dark-theme display card with embedded QR code |

---

## 2. Live Scenarios & Modes Executed in the Demo Video

1. **Interactive 4-Stage Pipeline Walkthrough (`Scene 2`):**
   - Verifies benchmark metrics (`99.89%` CIC-IDS2017 R78 XGBoost accuracy, `98.97%` CSE-CIC-IDS2018 R78 accuracy, `98.30%` Live Wire R10 accuracy, `98.54%` Dueling DQN L1 alert auto-resolution) and clicks each of the 4 pipeline stages on the live SOC Operations Console (`http://127.0.0.1:8000`).
2. **Isolated Lab Mode — Auto-Generated Benign Traffic & Reachability Probe (`Scene 3`):**
   - Launches **Scenario A (`scenario_a_benign`)** via `ScapyAttackSimulator` (`10.200.1.2 -> 10.200.1.3`), verifies `BENIGN` classification and `ALLOW` enforcement, and executes a 4-packet ICMP Reachability Probe (`🟢 PING SUCCESS: 4/4 echo replies received`).
3. **Isolated Lab Mode — Auto-Generated Cyberattacks, TreeSHAP XAI, DQN Isolation & Firewall Rollback (`Scene 4`):**
   - Launches **Scenario C (`scenario_c_syn_burst` — TCP SYN Flood)**, **Scenario B (`scenario_b_port_scan` — Multi-Port Scan)**, and **Scenario D (`scenario_d_icmp_burst` — ICMP Ping Flood)**.
   - Clicks a flagged attack flow to inspect the **4-Point SOC Incident Decision Card**:
     - **Point 1:** `ATTACK` verdict via `HYBRID` (`XGBOOST` + `RULE-SYN-FLOOD`).
     - **Point 2:** Exact local **TreeSHAP** log-odds feature attribution waterfall (`syn_flag_ratio`, `flow_packets_per_s`, `flow_duration_ms`).
     - **Point 3:** **6D Causal Dueling Double-DQN** recommending `ISOLATE`.
     - **Point 4:** **Deterministic Safety Shield** & **Active Lab Firewall Enforcement** blocking `10.200.1.2` (`🚨 ISOLATED / BLOCKED`).
   - Runs **Test Reachability (`#btn-ping-test`)** to prove `🚨 PING BLOCKED: 4/4 packets dropped by firewall rule. Attacker is ISOLATED.`
   - Clicks **Rollback / Unblock (`#btn-fw-unblock`)** and re-runs **Test Reachability** to verify `🟢 PING SUCCESS: 4/4 echo replies received. Connectivity is ACTIVE.`
4. **PCAP File Replay & Live Sniffing (`wlo1`) with Passive WiFi Device Discovery (`Scene 5`):**
   - Switches to **PCAP File Replay** mode to stream `data/demo/sample_traffic.pcap` (42 wire packets $\rightarrow$ 6 flows) through the canonical `FlowBuilder`.
   - Switches to **Live Sniffing (`wlo1`)** mode and scrolls through **Pipeline Stage Latency Percentiles** (`P50 = 1.24 ms`), the **Real-Time SOC Audit Timeline**, and the **Live WiFi Network & Passive Device Discovery** table (`wlo1`, local subnet `192.168.0.109/24`, Gateway Router, Host Laptop).
5. **Real-World Cybersecurity Impact & Prototype Positioning (`Scene 6 & Scene 7`):**
   - Explains how the XRL-IDARS research prototype solves opaque black-box AI, Tier-1 SOC alert fatigue, and autonomous self-sabotage across Enterprise/Cloud SOCs, Banking/FinTech Gateways, Healthcare/Medical IoT, and Campus/Telecom Networks.
