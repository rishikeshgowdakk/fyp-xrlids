# Repository Audit — 2026-11-01

**Scope:** every claim-bearing surface of `fyp-xrlids`: README, `docs/`, `PROJECT_STATUS.md`, `reports/generated/`, model registry/manifest, result artifacts, dashboard, tests, dependency pins, and CI.
**Method:** read-only inspection + direct execution. Metrics were read from artifact JSON, not from prose. Tests were executed. Hashes were recomputed.
**Working tree at audit time:** dirty (`HEAD` = `9581e12`), with an in-progress **RF → XGBoost** narrative/UI migration. This audit does **not** discard that work.

---

## 0. What is actually true (verified)

| Claim | Status | Evidence |
|---|---|---|
| 8 canonical model artifacts exist and load | **TRUE** | `models/registry/model_manifest.json`; all 8 SHA-256 and byte sizes match; RF `.joblib`, XGB `.json`, DQN `.pt` all load |
| Artifact integrity verification script passes | **TRUE (narrow)** | `python scripts/verify_fresh_clone_exhibition.py` → 8/8; it checks only the 8 models + `demo.html`/`demo.js` |
| Raw dataset totals | **TRUE** | CIC 2,830,743; CSE 16,233,002; UNSW 257,673 rows |
| RF test metrics | **TRUE** | `test_metrics.json` `native.random_forest`: CIC 0.981479/0.951160; CSE 0.972268/0.886080; UNSW 0.858799/0.854634 (acc/F1) |
| XGB test metrics | **TRUE (registry values)** | `champion_registry.json`: CIC 0.984784/0.958523; CSE 0.981728/0.916362; UNSW 0.856228/0.847125 |
| XGB latency is sub-millisecond | **TRUE** | registry `xgb_latency.median_ms` = 0.729 / 0.302 / 0.311 ms; RF median ≈ 37.2–37.6 ms |
| Test suite passes | **TRUE, different count** | `pytest tests/ -q`: **700 collected, 695 passed, 5 skipped, 0 failed** (≈55.7 s) |
| PostgreSQL integration tests are skipped | **TRUE, for a config reason** | default test port `5433`; `docker-compose.yml` exposes host `5432` → instructions cannot satisfy the tests |

> The repo is not "fake": the artifacts, hashes, metrics, and tests are real. The problems below are **documentation drift, contradictory numbers, deleted deliverables still being advertised, and one unresolved architecture decision**.

---

## 1. Blocking issue: RF vs XGBoost is unresolved and mutually contradictory

This is the root cause of most other inconsistencies. Three layers disagree:

| Layer | Says the operational detector is | Evidence |
|---|---|---|
| `README.md` | **Random Forest**, "sole operational ML detector"; XGBoost "never invoked in the live packet path" | README lines 11–13, 61 |
| `src/xrlids/models/inference_service.py` | **Random Forest** default (`primary_detector="random_forest"`), but *always* runs XGBoost too; XGB score used only if `primary_detector="xgboost"` | lines 162, 198–204 |
| `dashboard/server.py` | **Random Forest** operational path; emits `model_used: "RandomForest_CICIDS2017"` | line 883 |
| `models/registry/champion_registry.json` | `"champion": "Random Forest"` for **all three** benchmarks | all 3 benchmark blocks |
| `results/feature_sweep/master_champion_selection.json` | RF = `best_live_deployable_system`, RF = `best_complete_system`; XGB only `OFFLINE_CHAMPION_LIVE_CANDIDATE` | selections block |
| **Uncommitted** `docs/ARCHITECTURE.md`, `docs/WHY_XGBOOST.md` | **XGBoost champion / superior** | untracked + modified |
| Uncommitted dashboard UI (`demo.html`, `demo.js`) | **XGBoost** labels | working-tree diff |

**Consequences**
1. README's claim "XGBoost never invoked in the live path" is **false** — `infer()` loads and scores XGBoost on every call; it is merely not *selected* under the default.
2. The registry and the new manifesto cannot both be right. `champion_registry.json` still records RF as champion while `WHY_XGBOOST.md` argues XGBoost is "overwhelmingly superior".
3. Any automated reader of the registry (or `master_champion_selection.json`) will report RF; any reader of the new docs will report XGBoost.

**Decision required before mass edits:** which detector is the intended operational/champion model? See §9.

---

## 2. Metric claims that no artifact reproduces

Authoritative values are the three `test_metrics.json` + `champion_registry.json`.

### 2.1 `docs/WHY_XGBOOST.md` — several wrong numbers
| Claim in doc | Actual | Verdict |
|---|---|---|
| "**7,002,747** training flows" | 1,067,593 + 4,987,377 + 73,512 = **6,128,482** | **FALSE** |
| CSE RF F1 `0.8284`, acc `95.83%`, precision `80.89%`, recall `84.88%`, FPR `2.59%` | 0.886080, 0.972268, 0.824218, 0.957983, FPR 2.02% | **FALSE** (stale `0.8284` block reused) |
| UNSW RF F1 `0.8351`, acc `85.90%` | 0.854634, 0.858799 | **FALSE / rounded wrongly** |
| UNSW XGB acc `86.83%`, precision `88.94%`, recall `80.86%`, FPR `7.45%` (1,003 FP) | 85.6228%, 81.2266%, 88.5111%, FPR 16.74% (2,256 FP) | **FALSE** |
| XGB UNSW F1 `0.8471` | 0.847125 | true |
| "2,042,828 held-out test flows" | 355,865 + 1,662,459 + 24,504 = 2,042,828 | true |

### 2.2 `docs/VERIFICATION_MATRIX.md`
- CSE section repeats RF `84.88%` / `0.8284` — unreproducible.
- UNSW section says RF acc `82.35%`, XGB acc `83.12%` — actual RF `85.88%`, XGB `85.62%`.
- Header claims **623 passed** (actual 700).

### 2.3 `dashboard/workbench_data.py`
- Docstring: *"Zero fabricated numbers: all data is loaded directly from frozen experiment artifacts."*
- Reality: `BENCHMARK_REGISTRY` **hardcodes** `accuracy_rf: "95.83%"`, `f1_rf: "0.8284"` (CSE) and `f1_rf: "0.8351"` (UNSW), plus XGB/Fusion labels. These are stale/wrong.
- The "zero fabricated numbers" claim is therefore **false as written**.

### 2.4 `dashboard/server.py`
- Same hardcoded CSE `95.83%` / `0.8284` at lines 130–131, 162–163.
- `model_used: "RandomForest_CICIDS2017"` (line 883) contradicts the new XGBoost UI.

### 2.5 `docs/IMPLEMENTATION_STATUS.md` internal contradiction
- COMP-08 says CSE XGBoost `F1 = 0.1814`.
- Section 2 table says CSE XGBoost `0.9164`.
- Actual: `0.916362`. The `0.1814` is a transcription/typo and should be removed.

### 2.6 `docs/MODEL_SELECTION.md`
- Category 7/8 DQN metrics disagree with `results/feature_sweep/dqn/policy_comparison_benchmark.json`.
- Category 7 describes XGBoost as detector; `master_champion_selection.json` selects RF.

### 2.7 `models/registry/model_manifest.json`
- UNSW RF `test_f1: 0.8548`, `test_accuracy: 0.8590`; full precision is `0.854634` / `0.858799`. This is only a rounding mismatch but is the source of the `0.8590` vs `0.8588` drift seen in docs. Recommend storing 6-dp values or documenting rounding.

---

## 3. Deleted deliverables still advertised as present

`HEAD` commit `9581e12` deleted the Streamlit app, all pages, LSTM/fusion models, and temporal scripts. Docs were **not** updated.

| Deleted | Still referenced by |
|---|---|
| `dashboard/streamlit_app.py` + `dashboard/pages/*` | README line 147; `docs/ARCHITECTURE.md` lines 37, 131; `docs/DEPLOYMENT.md` 69–77, 129; `docs/EXHIBITION_GUIDE.md` 45; `docs/FINAL_DELIVERY_REPORT.md` 55, 81; `docs/FINAL_EXECUTION_ACCEPTANCE.md` 192, 201; `docs/IMPLEMENTATION_PLAN.md` 337–338, 436; `docs/VERIFICATION_MATRIX.md` 30; `dashboard/README.md` |
| `models/lstm/*`, `models/fusion/fusion_weights.json` | `REPRODUCIBILITY.md`; `docs/PROJECT_BASELINE*.md`; `docs/research/FUSION_METHODOLOGY.md`; `poster/POSTER_SOURCE_VERIFICATION.md`; README line 12 |
| `EXP-P2-LSTM-VALID-001/lstm_flowseq_best.pt` | `poster/POSTER_SOURCE_VERIFICATION.md` |
| `scripts/phase1/run_lstm_temporal_ablation.py` | `docs/audits/XRL_IDARS_AUDIT_CHECKLIST.md` |

**Code still configured for deleted components:**
- `src/xrlids/live/runner.py` defaults `enable_lstm_fusion=True`.
- `src/xrlids/flagship.py` still builds LSTM/fusion paths.
- `inference_service.py` accepts `lstm`-related params but never runs LSTM → dead/misleading surface.

**Broken relative Markdown links (14 genuine, excluding `file://` absolute links):**
- 12 × `docs/final/FINAL_VERIFICATION_REPORT.md` → `docs/screenshots/01…12*.png` (missing directory/files).
- 1 × `REPRODUCIBILITY.md` → `models/fusion/fusion_weights.json`.
- 1 × `docs/audits/XRL_IDARS_AUDIT_CHECKLIST.md` → `../../scripts/phase1/run_lstm_temporal_ablation.py`.
- (Also `docs/USER_GUIDE.md` → 4 × `docs/images/*.png` are missing; these use `file://` so were excluded from the relative-link count but are still dead.)

---

## 4. Test-count drift

Actual: **700 collected / 695 passed / 5 skipped / 0 failed**.

Documented as: 493, 550, 560, 573, 584, 585, 586, 588, 602, 605, 608, 622, 623, 658, 663, 691, and 704 in various files. Highest-risk examples:
- `README.md` — `704 passed` (line 124) and `658 tests` (line 44).
- `docs/VERIFICATION_MATRIX.md` — `623 passed`.
- `PROJECT_STATUS.md` — `602 tests` (×2).
- `docs/IMPLEMENTATION_STATUS.md` — `658`.
- `docs/TEST_REPORT.md`, `docs/FINAL_*`, `docs/audit/*`, `REPRODUCIBILITY.md`, `docs/RESEARCH_EVIDENCE_INDEX.md` — all stale.

No single source of truth is generated, so these will drift again. Recommendation: generate counts from the JUnit XML in CI and link to it.

---

## 5. Dependency / environment drift

| Package | Pinned | Installed (`.venv`) | Notes |
|---|---|---|---|
| `xgboost` | `3.1.0` | **`3.4.1`** | docs (incl. WHY_XGBOOST) claim 3.4.1; requirements do not |
| `scapy` | `2.6.1` | **`2.8.0`** | unreproducible pin |
| `torch` | `2.14.0` | `2.14.0+cpu` | expected local suffix, acceptable |
| Python | CI 3.12 | local **3.14.4** | CI/test parity not guaranteed |

`requirements.txt` and `pyproject.toml` agree with each other but not with the environment nor the docs.

---

## 6. Safety / enforcement claims

- `LabFirewallManager` correctly defaults to **dry-run**, enforces `10.200.1.0/24` allowlist, and protects gateway/DNS/immune hosts. Good.
- **`enable_enforcement(operator_token="OPERATOR_AUTHORIZED")` does not validate the token** — any string (or none) enables enforcement.
- `POST /api/live/firewall/toggle` calls `enable_enforcement()` with **no token and no auth check**.
- Mitigation: `dashboard/server.py` binds `127.0.0.1`, so remote exposure is limited; but any local process/page can toggle real `iptables` on the lab subnet.
- Docs describing "explicit cryptographic/operator authorization" are **overstated**.
- `PROJECT_STATUS.md` line 40: *"No multiclass model exists in repo"* is **false** — `models/multiclass/multiclass_rf_champion.joblib` exists (dict, 7 classes).

---

## 7. False or stale status claims

| File | Claim | Reality |
|---|---|---|
| `README.md` badge | "License Academic" | `LICENSE` + `pyproject.toml` + `CITATION.cff` = **MIT** |
| `README.md` | XGBoost "never invoked in the live path" | invoked on every `infer()` |
| `README.md` | Streamlit quick start works | `streamlit_app.py` / `pages/` deleted |
| `PROJECT_STATUS.md` | "No multiclass model exists" | multiclass champion exists |
| `PROJECT_STATUS.md` | 602 tests | 700 |
| `docs/IMPLEMENTATION_STATUS.md` | 8 Streamlit pages, 658 tests | app deleted, 700 tests |
| `dashboard/workbench_data.py` | "Zero fabricated numbers" | hardcoded stale metrics |
| `docs/IMPLEMENTATION_STATUS.md` COMP-08 | CSE XGB F1 0.1814 | 0.9164 |
| `poster/POSTER_SOURCE_VERIFICATION.md` | LSTM/fusion/Streamlit artifacts present | all deleted |

---

## 8. Severity summary

| Severity | Count | Items |
|---|---|---|
| **Blocking** | 1 | Unresolved RF vs XGBoost architecture (§1) |
| **High** | ~10 | False metric tables (`WHY_XGBOOST`, `VERIFICATION_MATRIX`), false "never invoked", false "zero fabricated numbers", deleted Streamlit/LSTM still advertised, unvalidated firewall token |
| **Medium** | ~15 | Test-count drift across 15+ docs, broken links/screenshots, dependency pins, manifest rounding, contradictory COMP-08, license badge, multiclass claim, PostgreSQL port |
| **Low** | ~8 | Dead params (`lstm`), stale poster, `file://` links, Python version parity |

---

## 9. Recommended corrective actions

### Safe to apply without an architecture decision
1. Set one canonical test count (700/695/5) and regenerate/annotate all docs from JUnit XML.
2. Fix broken links: remove or restore `docs/screenshots/*`, `docs/images/*`, `fusion_weights.json`, temporal script references.
3. Fix `WHY_XGBOOST.md` arithmetic and metric tables (training total 6,128,482; CSE/UNSW values from registry).
4. Fix `VERIFICATION_MATRIX.md` CSE/UNSW rows.
5. Fix `IMPLEMENTATION_STATUS.md` COMP-08 `0.1814` → `0.9164`.
6. Fix `workbench_data.py` + `server.py` hardcoded metrics, or delete the "zero fabricated numbers" claim.
7. Fix `PROJECT_STATUS.md` multiclass claim.
8. Fix license badge → MIT.
9. Reconcile dependency pins with installed versions (`xgboost`, `scapy`).
10. Align PostgreSQL test port with `docker-compose.yml` (or document 5433).
11. Either remove Streamlit/LSTM references or restore the files — **deletion is already committed, so removing references is the consistent choice**.
12. Validate `operator_token` (or remove the token parameter and document loopback-only safety); add auth to `/api/live/firewall/toggle`.

### Requires the §1 decision
13. Set `champion` consistently in `champion_registry.json`, `master_champion_selection.json`, README, `ARCHITECTURE.md`, `MODEL_SELECTION.md`, dashboard labels, and `inference_service.py` default.
14. Decide whether XGBoost should be *selected* in the live path or remain offline-only; update the "never invoked" language either way.
15. Decide whether LSTM/fusion code paths (`runner.py`, `flagship.py`, `inference_service.py` params) should be excised.

---

## 10. Reproduce this audit

```bash
.venv/bin/python -m pytest tests/ -q --junitxml=/tmp/opencode/junit.xml
.venv/bin/python scripts/verify_fresh_clone_exhibition.py
.venv/bin/python - <<'PY'
import json
for p in ["EXP-P1-CIC2017-R10-001","EXP-P1-CSE2018-R10-MULTI-001","EXP-P1-UNSWNB15-R10-MULTI-001"]:
    d=json.load(open(f"results/experiments/{p}/test_metrics.json"))["native"]["random_forest"]
    print(p, round(d["accuracy"],6), round(d["f1"],6))
PY
```

**Audit verdict:** artifacts and tests are genuine; the project's *claims layer* is not. Fix the architecture decision first, then the documentation will collapse into a single consistent story.
