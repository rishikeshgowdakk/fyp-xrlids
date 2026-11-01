# Detector-to-DQN Integration & Compatibility Benchmark (78-Feature Enterprise Edition)

- **Evaluated Flows**: `50,000` held-out `CIC-IDS2017` `R78` flows

| Pairing | Detector | DQN Mode | Mean Cost | L1 SOC Auto-Resolved (%) | Attack Containment (%) | FQR (%) | Business Availability (%) | Median Latency (ms) |
| :--- | :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| `Pairing_1_Binary_RF_4Action_DQN` | `RandomForestDetector` | `4-action` (6D) | `0.5669` | **99.93%** | **99.67%** | `0.000%` | `99.78%` | `38.435` |
| `Pairing_2_Binary_XGBoost_4Action_DQN` | `XGBoostDetector` | `4-action` (6D) | `0.5432` | **99.99%** | **99.69%** | `0.000%` | `99.95%` | `1.867` |
| `Pairing_3_Binary_RF_3Action_DQN` | `RandomForestDetector` | `3-action` (6D) | `0.5660` | **99.92%** | **99.67%** | `0.000%` | `99.77%` | `39.824` |
| `Pairing_4_Binary_XGBoost_3Action_DQN` | `XGBoostDetector` | `3-action` (6D) | `0.5422` | **99.99%** | **99.69%** | `0.000%` | `99.95%` | `0.758` |
| `Pairing_5_Attack_Aware_RF_8D_DQN` | `RandomForestDetector` | `4-action` (8D) | `0.5679` | **99.93%** | **99.67%** | `0.000%` | `99.77%` | `83.063` |
| `Pairing_6_Attack_Aware_XGBoost_8D_DQN` | `XGBoostDetector` | `4-action` (8D) | `0.5430` | **99.99%** | **99.69%** | `0.000%` | `99.95%` | `73.019` |
