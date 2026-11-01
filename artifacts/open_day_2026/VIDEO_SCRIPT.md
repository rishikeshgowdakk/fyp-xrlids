# XRL-IDARS — 1.5-Minute Live Operational Demo Video Script

- **Project Title:** Explainable RL-Based Intrusion Detection and Autonomous Response System (XRL-IDARS) — Research Prototype
- **Thematic Area / Domain:** Cybersecurity, Privacy & Digital Trust
- **Institution:** JSS Academy of Technical Education, Bengaluru — Department of Computer Science & Engineering
- **Team Members:** Rishikesh Gowda K K (`1JS23CS136`), Sharanya M (`1JS23CS153`), Sudarshan (`1JS23CS173`), Suraj Rao G (`1JS23CS174`)
- **Project Guide:** Dr. P. B. Mallikarjuna (Professor, Dept. of CSE)
- **Target Duration:** ~1.5 Minutes (~98 seconds at natural human pace)
- **Voiceover Profile:** Natural Male Voice (`en-US-AndrewNeural`), Normal Conversational Speed (`rate="+0%"`, zero `atempo` speedup, unhurried human delivery)
- **Video Format:** `1920x1080` Full HD @ `30 FPS`, H.264 / AAC (`192 kbps`), **Zero Burned-In Subtitles** (clean, unobstructed dark-mode SOC Operations Console)
- **Video File:** [`artifacts/open_day_2026/XRL_IDARS_Open_Day_Demo.mp4`](file:///home/rishikesh/Desktop/fyp-xrlids/artifacts/open_day_2026/XRL_IDARS_Open_Day_Demo.mp4)
- **QR Code File:** [`artifacts/open_day_2026/QR_CODE_DEMO_VIDEO.png`](file:///home/rishikesh/Desktop/fyp-xrlids/artifacts/open_day_2026/QR_CODE_DEMO_VIDEO.png)

---

## Scene-by-Scene Script & Human Operator Walkthrough

### Scene 1 — Research Prototype Introduction & 4-Stage Architecture (`00:00 – 00:12`)
- **On-Screen Visuals:** Full-HD presentation title card (`scene1_intro.html`) introducing the **XRL-IDARS Research Prototype** and its 4-stage closed-loop architecture:
  1. **Stage 01 — Hybrid Detection:** XGBoost Primary Champion (`99.89%` accuracy on CIC-IDS2017 R78, `98.97%` on CSE-CIC-IDS2018 R78, `98.30%` on Live Wire R10) + Deterministic RFC 793/1122 Rule Engine (`RULE-SYN-FLOOD`, `RULE-PORT-SCAN`, `RULE-ICMP-FLOOD`).
  2. **Stage 02 — Glass-Box XAI:** Exact local **TreeSHAP** log-odds feature attribution (`< 1.6 ms` per flow).
  3. **Stage 03 — Autonomous Policy:** **6D Causal Dueling Double-DQN** selecting graduated actions (`ALLOW`, `ALERT`, `RATE_LIMIT`, `ISOLATE`) with `98.54%` L1 alert auto-resolution.
  4. **Stage 04 — Verified Containment:** **Deterministic Safety Shield** enforcing gateway/DNS immunity, $\le 5\%$ subnet blast-radius cap, 30s TTL auto-expiry, and instant rollback.
- **Voiceover Narration (Male Voice, Normal Pace):**
  > *"Welcome to XRL-IDARS, our cybersecurity research prototype unifying XGBoost detection, TreeSHAP explainability, and safety-shielded autonomous response."*

---

### Scene 2 — Live SOC Operations Console & Interactive Pipeline Walkthrough (`00:12 – 00:27`)
- **On-Screen Human Operator Actions:**
  - Opens the live dark-mode **SOC Operations Console** (`http://127.0.0.1:8000` serving `dashboard/demo.html`).
  - Smoothly moves the pointer across the **Verified Benchmark Ground-Truth Strip** (`CIC-IDS2017 R78: 99.89% Acc`, `CSE-CIC-IDS2018 R78: 98.97% Acc`, `Live Wire R10: 98.30% Acc`, `Dueling DQN: 98.54% L1 Auto-Resolution`).
  - Clicks through each of the 4 interactive pipeline stages (`1. Packet Capture & Flow Builder` $\rightarrow$ `2. Hybrid Threat Detection` $\rightarrow$ `3. TreeSHAP Attribution` $\rightarrow$ `4. Dueling DQN & Safety Gate`) to inspect the technical specification drawer.
- **Voiceover Narration (Male Voice, Normal Pace):**
  > *"In our live SOC console, XGBoost achieves ninety-nine point eight-nine percent accuracy on CIC-IDS-2017. Clicking each pipeline stage shows how raw packets become explainable, safety-verified actions."*

---

### Scene 3 — Auto-Generating Benign Traffic & Live Reachability Verification (`00:27 – 00:40`)
- **On-Screen Human Operator Actions:**
  - Selects **`Isolated Lab Simulation`** mode (`#capture-mode`) and clicks **`▶ Start Live Monitoring`** (`#btn-start`).
  - Selects **`Scenario A: Normal Traffic (HTTP & Ping)`** (`scenario_a_benign`) and clicks **`⚡ Launch Scenario`** (`#btn-simulate`).
  - Real Scapy TCP 3-way handshake + HTTP GET + ICMP echo packets stream into the canonical `FlowBuilder`.
  - Clicks a completed flow row in the Detection table to show **`BENIGN`** classification and **`ALLOW`** policy in the 4-Point SOC Decision Card.
  - Clicks **`📡 Test Reachability`** (`#btn-ping-test`) to run a 4-packet ICMP probe from `10.200.1.2` to `10.200.1.3`, displaying:
    `🟢 PING SUCCESS: 4/4 echo replies received. Connectivity is ACTIVE.`
- **Voiceover Narration (Male Voice, Normal Pace):**
  > *"Let's start live monitoring in our isolated lab and auto-generate normal web and ping traffic. Flows are scored benign and allowed, and our ping probe confirms four of four echo replies."*

---

### Scene 4 — Auto-Generating Live Scapy Cyberattacks, TreeSHAP XAI, DQN Isolation & Firewall Rollback (`00:40 – 01:06`)
- **On-Screen Human Operator Actions:**
  - Selects **`Scenario C: TCP SYN Flood Burst`** (`scenario_c_syn_burst`) and clicks **`⚡ Launch Scenario`**.
  - Clicks the flagged `ATTACK` row in the Detection table to inspect all 4 points of the **SOC Incident Decision Card**:
    - **Point 1 (Detection Verdict):** `ATTACK` flagged via `HYBRID` (`XGBOOST` + deterministic RFC rule `RULE-SYN-FLOOD`).
    - **Point 2 (TreeSHAP Attribution):** Horizontal log-odds waterfall bars showing exact per-flow feature contributions (`syn_flag_ratio`, `flow_packets_per_s`, `flow_duration_ms`, `iat_mean`).
    - **Point 3 (Dueling DQN Policy):** Recommends **`ISOLATE`** based on the 6D causal state vector $[S_t, \Delta S_t, N_{\text{alert}}, a_{t-1}, c_t, v_t]$.
    - **Point 4 (Deterministic Safety Shield & Lab Firewall):** Verifies `10.200.1.2` is not a protected gateway/DNS asset and enforces active lab firewall isolation (`🚨 ISOLATED / BLOCKED`).
  - Also launches **`Scenario B: Multi-Port Scan Recon`** (`scenario_b_port_scan`) and **`Scenario D: ICMP Ping Flood Burst`** (`scenario_d_icmp_burst`).
  - Clicks **`📡 Test Reachability`** (`#btn-ping-test`) while isolated — the banner turns red:
    `🚨 PING BLOCKED: 4/4 packets dropped by firewall rule. Attacker is ISOLATED.` (`Drops: 4 pkts`).
  - Clicks **`↺ Rollback / Unblock`** (`#btn-fw-unblock`) to roll back the rule and clicks **`📡 Test Reachability`** again, confirming `🟢 PING SUCCESS: 4/4 echo replies received. Connectivity is ACTIVE.`
- **Voiceover Narration (Male Voice, Normal Pace):**
  > *"Now we auto-generate Scapy cyberattacks: a TCP SYN flood, port scan, and ICMP flood. Clicking a flagged flow opens our four-point SOC decision card: XGBoost and RFC rules flag the threat, TreeSHAP attributes the exact packet features, and our Dueling DQN isolates the attacker. Our ping probe proves four of four packets are dropped, and clicking Rollback restores connectivity."*

---

### Scene 5 — PCAP File Replay, Live WiFi Sniffing (`wlo1`) & Passive Device Discovery (`01:06 – 01:21`)
- **On-Screen Human Operator Actions:**
  - Stops the lab simulation, selects **`PCAP File Replay`** mode (`mode="pcap"`), and clicks **`▶ Start Live Monitoring`** to stream `data/demo/sample_traffic.pcap` (42 authentic wire packets $\rightarrow$ 6 canonical flows) through the exact same `FlowBuilder` and `XGBoost` + `TreeSHAP` + `DQN` pipeline.
  - Switches mode to **`Live Sniffing (wlo1)`** (`mode="live"`) and clicks **`▶ Start Live Monitoring`**.
  - Smoothly scrolls down to inspect **Pipeline Latency Percentiles** (`P50 = 1.24 ms`, well under the `50 ms` real-time budget), the **Real-Time SOC Event Audit Timeline**, and the **Live WiFi Network & Passive Device Discovery** table (`#table-demo-devices`) showing interface `wlo1` (`192.168.0.109/24`), gateway router, MAC vendor OUI lookup, and live packet counters.
- **Voiceover Narration (Male Voice, Normal Pace):**
  > *"Next, we switch to PCAP Replay to stream recorded captures through the flow engine, then switch to Live Sniffing on wlo1 to inspect sub-two-millisecond latency, the audit timeline, and live WiFi devices."*

---

### Scene 6 — Impact in Today's World, Cybersecurity Significance & Prototype Applications (`01:21 – 01:33`)
- **On-Screen Visuals:** High-contrast impact analysis slide (`scene6_impact.html`) detailing how this research prototype solves three critical bottlenecks in modern cybersecurity and where it applies in the real world:
  1. **Eliminating "Black-Box" AI Distrust:** Replaces opaque neural network alerts with exact local **TreeSHAP** log-odds feature attributions in `< 1.6 ms`, giving human SOC analysts immediate packet-level proof.
  2. **Overcoming Tier-1 SOC Alert Fatigue:** Automates `98.54%` of routine L1 containment decisions in `1.24 ms` via **6D Causal Dueling Double-DQN**, stopping volumetric floods and scans in milliseconds rather than 15–45 minutes of manual triage.
  3. **Preventing Autonomous Self-Sabotage:** Hard-codes a non-bypassable **Deterministic Safety Shield** (Gateway/DNS immunity, $\le 5\%$ blast-radius cap, 30s TTL auto-expiry, and 1-click rollback) so spoofed packets can never trick the AI into severing critical infrastructure.
  4. **Real-World Deployment Domains:** Enterprise & Cloud SOCs, Banking & FinTech Gateways, Healthcare & Critical Medical IoT Subnets, and Campus/Telecom WiFi Networks.
- **Voiceover Narration (Male Voice, Normal Pace):**
  > *"In today's cybersecurity world, this prototype replaces black-box AI with TreeSHAP proof, cuts Tier-1 alert fatigue by ninety-eight percent, and prevents self-sabotage across enterprise, banking, healthcare, and cloud networks."*

---

### Scene 7 — Closing Summary & Team Credits (`01:33 – 01:39`)
- **On-Screen Visuals:** Closing summary card (`scene7_closing.html`) highlighting the 4 verified pillars (`99.89%` XGBoost Accuracy, `< 1.6 ms` TreeSHAP XAI, `98.54%` L1 Alert Auto-Resolution, `100%` Critical Asset Immunity) and full team & guide credits.
- **Voiceover Narration (Male Voice, Normal Pace):**
  > *"XRL-IDARS delivers transparent, safety-verified autonomous cyber defense. Thank you for watching."*
