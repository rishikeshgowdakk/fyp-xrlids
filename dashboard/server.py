#!/usr/bin/env python3
"""Minimalist HTTP server for the XRL-IDARS dashboard.

Two views, zero external dependencies (Python standard library only):

1. Live Monitor — streams packets through the observational Phase 3 pipeline
   (PacketCaptureService -> FlowBuilder (D-006) -> frozen R10 detector) and
   serves rolling per-flow observations and alerts to the browser. Includes an
   attack simulator that injects calibrated synthetic packet scripts into the
   same pipeline (in memory only; nothing is ever transmitted).
2. Replay & Evidence — replay statistics, TreeSHAP attributions, and figures.

Safety invariants:
- Observational only: never injects, drops, or reroutes traffic (no firewall,
  iptables, or routing mutations of any kind).
- Binds to 127.0.0.1 only.
- Live interface capture requires root / CAP_NET_RAW. Without it, the Sample
  stream mode replays the bundled demo capture at its original pacing through
  the exact same pipeline (clearly labeled as sample traffic in the UI).
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import queue
import socket
import subprocess
import sys
import tempfile
import threading
import time
from collections import deque
from dataclasses import asdict, replace
from datetime import datetime, timezone
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Generator
from urllib.parse import parse_qs, urlparse

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if str(REPO_ROOT / "src") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "src"))

logger = logging.getLogger("dashboard.server")

from xrlids.demo.attack_sim import build_scenario_packets, get_scenario, list_scenarios  # noqa: E402
from xrlids.demo.scapy_simulator import (  # noqa: E402
    ScapyAttackSimulator,
    SCENARIO_SPECS,
    SimulatorRunRecord,
)
from xrlids.demo.dataset_stream import (  # noqa: E402
    CATEGORIES as DATASET_CATEGORIES,
    load_dataset_samples,
)
from xrlids.demo.flow import FlowBuilder  # noqa: E402
from xrlids.demo.live_lab import AlertEvent, FlowObservation, LiveLabMonitor, classify_capture_provenance  # noqa: E402
from xrlids.demo.pcap import PacketInfo, PcapReader  # noqa: E402
from xrlids.demo.replay import ReplayEngine  # noqa: E402
from xrlids.rules.engine import RuleEngine  # noqa: E402
from xrlids.evaluation.csv_evaluator import (  # noqa: E402
    CSVValidationError,
    evaluate_csv_dataset,
    export_evaluated_csv_string,
    get_cached_evaluation,
    get_demo_sample_csv,
)
from xrlids.features.definitions import R10_FEATURES, R4_FEATURES  # noqa: E402
from xrlids.live.capture import (  # noqa: E402
    CaptureConfig,
    PacketCaptureService,
    _detect_local_ipv4,
    _is_windows_admin,
)
from xrlids.live.devices import DeviceTracker  # noqa: E402
from xrlids.models.inference_service import DEFAULT_INFERENCE_SERVICE, UnifiedInferenceService  # noqa: E402
from xrlids.response.dqn.network import DuelingQNetwork  # noqa: E402
from xrlids.response.safety import DEFAULT_CRITICAL_HOSTS, DeterministicSafetyGate  # noqa: E402
from xrlids.response.state import StateBuilder  # noqa: E402
from xrlids.response.types import Action, ActionSpaceMode  # noqa: E402
from xrlids.response.firewall import (  # noqa: E402
    AUTHORIZED_LAB_SUBNET,
    DEFAULT_AUTHORIZED_ATTACKER_IP,
    DEFAULT_PROTECTED_VICTIM_IP,
    LabFirewallManager,
)
from dashboard.workbench_data import (  # noqa: E402
    BENCHMARK_REGISTRY,
    get_comparison_data,
    get_dataset_explorer_data,
    get_evaluation_data,
    get_explainability_data,
    get_flow_explorer_data,
    get_flow_export_csv,
    get_limitations_data,
    get_overview_data,
    get_performance_benchmarks_data,
    get_response_benchmark_data,
)

DASHBOARD_DIR = REPO_ROOT / "dashboard"
FIGURES_DIR = REPO_ROOT / "reports" / "figures"
REPLAY_SUMMARY = REPO_ROOT / "results" / "demo" / "replay_summary.json"
SAMPLE_PCAP = REPO_ROOT / "data" / "demo" / "sample_traffic.pcap"
COMBINED_PCAP = REPO_ROOT / "data" / "demo" / "combined_traffic.pcap"
OFFICIAL_RAW_PCAP = REPO_ROOT / "data" / "demo" / "cse2018_official_raw_slice.pcap"
UNIFIED_METRICS_PATH = REPO_ROOT / "models" / "unified" / "unified_metrics.json"


def _load_unified_metrics() -> dict[str, Any] | None:
    """Read verified held-out metrics for the Unified Cross-Dataset model if present."""
    for cand in (
        UNIFIED_METRICS_PATH,
        REPO_ROOT / "results" / "experiments" / "EXP-P1-UNIFIED-R10-001" / "unified_metrics.json",
    ):
        if cand.exists():
            try:
                return json.loads(cand.read_text(encoding="utf-8"))
            except Exception:
                continue
    return None


BENCHMARK_CONFIGS = {
    "unified": {
        "id": "unified",
        "name": "Unified Cross-Dataset (CIC-IDS2017 + CSE-CIC-IDS2018)",
        "short_name": "Unified (CIC-2017 + CSE-2018)",
        "exp_dir": REPO_ROOT / "results" / "experiments" / "EXP-P1-UNIFIED-R10-001",
        "contract": "R10 (10 features)",
        "test_population": "2,018,324 pooled held-out test flows (CIC-IDS2017 + CSE-CIC-IDS2018)",
        "accuracy_rf": "97.26%",
        "f1_rf": "0.8967",
        "accuracy_xgb": "98.14%",
        "f1_xgb": "0.9245",
        "accuracy_fusion": "98.14%",
        "f1_fusion": "0.9245",
        "role": "Primary unified production detector trained jointly on CIC-IDS2017 + CSE-CIC-IDS2018.",
        "description": "Single cross-dataset XGBoost Champion + RF Challenger trained on both CIC-IDS2017 and CSE-CIC-IDS2018 clean populations.",
    },
    "live_ctx_v1": {
        "id": "live_ctx_v1",
        "name": "Live Context V1 (18-Feature Wire + Cross-Flow)",
        "short_name": "LIVE_CTX_V1 XGBoost",
        "exp_dir": REPO_ROOT / "models" / "live_ctx_v1",
        "contract": "LIVE_CTX_V1 (18 features)",
        "test_population": "5,654 held-out lab flows (not proven for general Wi-Fi production)",
        "accuracy_rf": "N/A",
        "f1_rf": "N/A",
        "accuracy_xgb": "99.95% (lab held-out)",
        "f1_xgb": "0.9996 (lab held-out)",
        "accuracy_fusion": "99.95% (lab held-out)",
        "f1_fusion": "0.9996 (lab held-out)",
        "role": "Explicit opt-in 18-feature model combining R10 metrics with wire/cross-flow context.",
        "description": "Separate versioned 18-feature live-context XGBoost + RF model; preserves Unified R10 unchanged.",
    },
    "cicids2017": {
        "id": "cicids2017",
        "name": "CIC-IDS2017 (Flagship Benchmark)",
        "short_name": "CIC-IDS2017",
        "exp_dir": REPO_ROOT / "results" / "experiments" / "EXP-P1-CIC2017-R10-001",
        "contract": "R10 (10 features)",
        "test_population": "355,865 test flows",
        "accuracy_rf": "97.89%",
        "f1_rf": "0.9515",
        "accuracy_xgb": "98.92%",
        "f1_xgb": "0.9585",
        "accuracy_fusion": "98.92%",
        "f1_fusion": "0.9585",
        "role": "Primary flagship; Dueling DQN autonomous response policy trained on these flow states.",
        "description": "Lab benchmark containing Friday DDoS, Wednesday DoS (Hulk/Slowloris), and PortScan attacks.",
    },
    "cse2018": {
        "id": "cse2018",
        "name": "CSE-CIC-IDS2018 (Cloud Benchmark)",
        "short_name": "CSE-CIC-IDS2018",
        "exp_dir": REPO_ROOT / "results" / "experiments" / "EXP-P1-CSE2018-R10-MULTI-001",
        "contract": "R10 (10 features)",
        "test_population": "1,662,459 test flows",
        "accuracy_rf": "95.83%",
        "f1_rf": "0.8284",
        "accuracy_xgb": "98.17%",
        "f1_xgb": "0.9164",
        "accuracy_fusion": "98.17%",
        "f1_fusion": "0.9164",
        "role": "Large-scale AWS cloud testbed; 8.3M deduplicated flows across all 10 days.",
        "description": "Amazon AWS infrastructure with 500 victim servers and diverse multi-day attack fleets.",
    },
    "unswnb15": {
        "id": "unswnb15",
        "name": "UNSW-NB15 (Auxiliary Degraded Schema)",
        "short_name": "UNSW-NB15 (Auxiliary)",
        "exp_dir": REPO_ROOT / "results" / "experiments" / "EXP-P1-UNSWNB15-R10-MULTI-001",
        "contract": "R4 (4 features)",
        "test_population": "24,504 test flows",
        "accuracy_rf": "85.90%",
        "f1_rf": "0.8351",
        "accuracy_xgb": "86.83%",
        "f1_xgb": "0.8471",
        "accuracy_fusion": "86.83%",
        "f1_fusion": "0.8471",
        "role": "Auxiliary schema degradation study (Argus omitted TCP flags; strictly excluded from full 79-column models).",
        "description": "Auxiliary Phase 1 reference benchmark evaluated under degraded 4-feature contract; excluded from prototype modeling.",
    },
    "cse2018_temporal": {
        "id": "cse2018_temporal",
        "name": "CSE-CIC-IDS2018 (Temporal Future-Day Holdout)",
        "short_name": "CSE-2018 (Temporal)",
        "exp_dir": REPO_ROOT / "results" / "experiments" / "EXP-P1-CSE2018-TEMPORAL-R10-001",
        "contract": "R10 (10 features)",
        "test_population": "1,631,630 test flows",
        "accuracy_rf": "95.83%",
        "f1_rf": "0.8284",
        "accuracy_xgb": "98.17%",
        "f1_xgb": "0.9164",
        "accuracy_fusion": "96.33%",
        "f1_fusion": "0.0113",
        "role": "Chronological future-day holdout; empirical demonstration of out-of-distribution temporal generalization collapse.",
        "description": "Chronological test partition demonstrating collapse from F1 0.8861 down to 0.0113 on future days.",
    },
}

DEFAULT_MODEL_DIR = (
    BENCHMARK_CONFIGS["unified"]["exp_dir"]
    if (BENCHMARK_CONFIGS["unified"]["exp_dir"] / "preprocessor.joblib").exists()
    else BENCHMARK_CONFIGS["cicids2017"]["exp_dir"]
)
RESEARCH_THRESHOLD = 0.50
OPERATIONAL_CANDIDATE_THRESHOLD = 0.40

# Sentinel pushed by the capture producer when the capture source is exhausted.
_CAPTURE_DONE = object()


def get_dashboard_data(benchmark: str = "cicids2017") -> dict:
    """Collect replay summary, SHAP data, and figure list for the selected benchmark."""
    cfg = BENCHMARK_CONFIGS.get(benchmark, BENCHMARK_CONFIGS["cicids2017"])
    exp_dir = cfg["exp_dir"]
    shap_summary_file = exp_dir / "shap_summary.json"
    multi_seed_file = exp_dir / "multi_seed_metrics.json"
    bootstrap_ci_file = exp_dir / "bootstrap_cis.json"

    data: dict = {
        "status": "ready",
        "benchmark": cfg["id"],
        "benchmark_info": {
            "id": cfg["id"],
            "name": cfg["name"],
            "short_name": cfg["short_name"],
            "contract": cfg["contract"],
            "test_population": cfg["test_population"],
            "accuracy_fusion": cfg["accuracy_fusion"],
            "f1_fusion": cfg["f1_fusion"],
            "role": cfg["role"],
            "description": cfg["description"],
        },
        "benchmarks": [
            {
                "id": b["id"],
                "name": b["name"],
                "short_name": b["short_name"],
                "contract": b["contract"],
                "test_population": b["test_population"],
                "accuracy": b["accuracy_fusion"],
                "f1": b["f1_fusion"],
            }
            for b in BENCHMARK_CONFIGS.values()
        ],
        "replay": None,
        "shap": None,
        "model_comparison": None,
        "figures": [],
    }

    if REPLAY_SUMMARY.exists():
        try:
            with open(REPLAY_SUMMARY, "r", encoding="utf-8") as f:
                data["replay"] = json.load(f)
        except Exception as e:
            data["replay_error"] = str(e)

    if shap_summary_file.exists():
        try:
            with open(shap_summary_file, "r", encoding="utf-8") as f:
                shap_raw = json.load(f)
                data["shap"] = {
                    "methodology": shap_raw.get("methodology", "TreeSHAP"),
                    "global_importance": shap_raw.get("global_importance", [])[:10],
                }
        except Exception as e:
            data["shap_error"] = str(e)

    if multi_seed_file.exists():
        try:
            with open(multi_seed_file, "r", encoding="utf-8") as f:
                raw = json.load(f)
            summary = raw.get("summary", {})
            models: dict = {}
            for name in ("random_forest", "lstm", "fusion"):
                if name not in summary:
                    continue
                models[name] = {}
                for metric in ("accuracy", "f1", "roc_auc"):
                    entry = summary[name].get(metric)
                    if isinstance(entry, dict) and "mean" in entry:
                        models[name][metric] = {
                            "mean": entry["mean"],
                            "std": entry.get("std", 0.0),
                        }
            data["model_comparison"] = {
                "benchmark": cfg["id"],
                "seeds": raw.get("seeds", []),
                "models": models,
                "source": str(multi_seed_file.relative_to(REPO_ROOT)),
            }

            if bootstrap_ci_file.exists():
                try:
                    with open(bootstrap_ci_file, "r", encoding="utf-8") as f:
                        ci_raw = json.load(f)
                    ci_seeds = ci_raw.get("seeds", {})
                    seed_payload = ci_seeds.get("42") or ci_seeds.get("frozen") or {}
                    seed_models = seed_payload.get("models", {})
                    for name in models:
                        model_ci = seed_models.get(name, {})
                        threshold_metrics = model_ci.get("threshold_metrics", {})
                        for metric in ("accuracy", "f1"):
                            entry = threshold_metrics.get(metric)
                            if entry and metric in models[name]:
                                models[name][metric]["ci"] = {
                                    "point": entry.get("point_estimate"),
                                    "lower": entry.get("ci_lower"),
                                    "upper": entry.get("ci_upper"),
                                }
                        auc_entry = model_ci.get("roc_auc")
                        if auc_entry and "roc_auc" in models[name]:
                            models[name]["roc_auc"]["ci"] = {
                                "point": auc_entry.get("point_estimate"),
                                "lower": auc_entry.get("ci_lower"),
                                "upper": auc_entry.get("ci_upper"),
                            }
                    data["model_comparison"]["ci_source"] = str(
                        bootstrap_ci_file.relative_to(REPO_ROOT)
                    )
                    data["model_comparison"]["ci_note"] = (
                        "95% bootstrap CI for the frozen seed-42 test predictions"
                    )
                except Exception as e:
                    data["model_comparison"]["ci_error"] = str(e)
        except Exception as e:
            data["model_comparison_error"] = str(e)

    if FIGURES_DIR.exists():
        data["figures"] = sorted([p.name for p in FIGURES_DIR.glob("*.png")])

    return data


def _is_privileged() -> bool:
    """Return True if running as root (POSIX) or Administrator (Windows)."""
    if sys.platform == "win32":
        return _is_windows_admin()
    geteuid = getattr(os, "geteuid", None)
    return bool(geteuid() == 0) if callable(geteuid) else False


def available_interfaces() -> list[str]:
    """List local network interface names across Linux, macOS, and Windows (no admin needed)."""
    if sys.platform == "win32":
        names: list[str] = []
        try:
            from scapy.arch.windows import get_windows_if_list  # type: ignore[import-untyped]

            for entry in get_windows_if_list():
                friendly = str(entry.get("name") or entry.get("description") or "").strip()
                if friendly and friendly not in names:
                    names.append(friendly)
        except Exception:
            pass
        if not names:
            try:
                proc = subprocess.run(["ipconfig"], capture_output=True, text=True, timeout=3.0)
                for line in proc.stdout.splitlines():
                    stripped = line.strip()
                    if stripped.endswith(":") and "adapter " in stripped.lower():
                        label = stripped.split("adapter ", 1)[-1].rstrip(":").strip()
                        if label and label not in names:
                            names.append(label)
            except Exception:
                pass
        if not names:
            names.append(f"IPv4 ({_detect_local_ipv4()})")
        return names

    try:
        raw = [
            name for _, name in socket.if_nameindex()
            if name.lower() != "lo" and not name.lower().startswith(("loopback", "veth", "docker", "br-", "virbr"))
        ]
        # Sort so active Wi-Fi/Ethernet adapters appear first
        def _rank(iface: str) -> tuple[int, str]:
            low = iface.lower()
            if low.startswith(("wlo", "wlan", "wl", "en", "eth")):
                return (0, iface)
            return (1, iface)

        return sorted(raw, key=_rank)
    except (OSError, AttributeError):  # pragma: no cover - fallback
        return []


def _default_live_interface() -> str | None:
    """Pick the best default non-loopback network interface for the current OS."""
    ifaces = available_interfaces()
    for iface in ifaces:
        low = iface.lower()
        if low == "lo" or low.startswith(("veth", "docker", "br-", "virbr", "loopback")):
            continue
        return iface
    return ifaces[0] if ifaces else None


def _ensure_combined_pcap(pcap_path: Path | None = None) -> Path:
    """Return the combined CIC-IDS2017 + CSE-CIC-IDS2018 PCAP, generating it if missing."""
    target = pcap_path or COMBINED_PCAP
    if target.exists():
        return target
    try:
        if str(REPO_ROOT) not in sys.path:
            sys.path.insert(0, str(REPO_ROOT))
        from scripts.demo.build_combined_pcap import generate_combined_demo_pcap

        return generate_combined_demo_pcap(target)
    except Exception:
        return _ensure_sample_pcap(SAMPLE_PCAP)


def _ensure_sample_pcap(pcap_path: Path) -> Path:
    """Return the sample PCAP path, generating the bundled synthetic capture if missing."""
    if pcap_path.exists():
        return pcap_path
    try:
        if str(REPO_ROOT) not in sys.path:
            sys.path.insert(0, str(REPO_ROOT))
        from scripts.demo.run_replay_demo import generate_synthetic_demo_pcap

        generate_synthetic_demo_pcap(pcap_path)
    except Exception as exc:  # pragma: no cover - defensive
        raise FileNotFoundError(
            f"Sample PCAP not found at {pcap_path} and could not be generated ({exc}). "
            "Run `python scripts/demo/run_replay_demo.py` once, or pass an explicit pcap path."
        ) from exc
    return pcap_path


class _VirtualLabCommandRunner:
    """In-memory virtual lab iptables command runner for unprivileged isolated-lab execution."""

    def __init__(self) -> None:
        self.rules: set[tuple[str, str]] = set()
        self.drop_counts: dict[str, int] = {}

    def __call__(self, cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        if "iptables" in cmd:
            if "-I" in cmd:
                src = cmd[cmd.index("-s") + 1]
                dst = cmd[cmd.index("-d") + 1]
                self.rules.add((src, dst))
                self.drop_counts.setdefault(src, 0)
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
            if "-C" in cmd:
                src = cmd[cmd.index("-s") + 1]
                dst = cmd[cmd.index("-d") + 1]
                rc = 0 if (src, dst) in self.rules else 1
                return subprocess.CompletedProcess(cmd, rc, stdout="", stderr="No rule" if rc else "")
            if "-D" in cmd:
                src = cmd[cmd.index("-s") + 1]
                dst = cmd[cmd.index("-d") + 1]
                self.rules.discard((src, dst))
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
            if "-L" in cmd:
                lines = [
                    "Chain INPUT (policy ACCEPT 100 packets, 8000 bytes)",
                    "    pkts      bytes target     prot opt in     out     source               destination",
                ]
                for src, dst in self.rules:
                    pkts = self.drop_counts.get(src, 0)
                    lines.append(f"      {pkts}     {pkts * 64} DROP       0    --  *      *       {src}            {dst}")
                return subprocess.CompletedProcess(cmd, 0, stdout="\n".join(lines), stderr="")
        if "ping" in cmd:
            for src, _ in self.rules:
                if src == DEFAULT_AUTHORIZED_ATTACKER_IP:
                    self.drop_counts[src] = self.drop_counts.get(src, 0) + 4
                    return subprocess.CompletedProcess(cmd, 1, stdout="100% packet loss", stderr="")
            return subprocess.CompletedProcess(cmd, 0, stdout="0% packet loss", stderr="")
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")


class LiveSession:
    """Background observational evaluation session for the Live Monitor view.

    Reuses the canonical frozen components: PacketCaptureService (live socket,
    PCAP, or synthetic source), FlowBuilder (D-006 completion policy), the
    frozen R10 feature extraction, and the frozen CIC-IDS2017 Random Forest
    detector via ReplayEngine/LiveLabMonitor.

    This class never mutates the network; it only observes and records.
    """

    def __init__(self, engine: ReplayEngine | None = None, model_dir: str | Path | None = None) -> None:
        self.model_dir = Path(model_dir) if model_dir else DEFAULT_MODEL_DIR
        self._engine = engine
        self._custom_engine = engine is not None
        self._engines_by_dir: dict[Path, ReplayEngine] = {}
        self.benchmark: str = (
            "unified"
            if (REPO_ROOT / "models" / "xgboost" / "xgboost_unified.json").exists()
            else "cicids2017"
        )
        self._models_warmed: bool = False
        self._server_port: int = 8000
        self._host_ip: str = _detect_local_ipv4()
        self._lock = threading.RLock()
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._capture: PacketCaptureService | None = None
        self._packet_queue: "queue.Queue[Any] | None" = None
        self._injection_thread: threading.Thread | None = None
        self._device_tracker: DeviceTracker | None = None
        self._trusted_gateway_ips: frozenset[str] = frozenset()

        self.status = "stopped"  # stopped | running | error
        self.mode: str | None = None
        self.detection_engine: str = "hybrid"
        self.use_live_context: bool = False
        self.streaming_snapshots: bool = False
        self.dataset_category: str | None = None
        self.interface: str | None = None
        self.bpf_filter: str | None = None
        self.pcap: str | None = None
        self.started_at: str | None = None
        self.error: str | None = None
        self.engine_warning: str | None = None

        self.packets = 0
        self.total_bytes = 0
        self.flow_count = 0
        self.alert_count = 0
        self.provenance_packets: dict[str, int] = {
            "EXTERNAL_WIFI": 0,
            "LOOPBACK": 0,
            "SIMULATOR": 0,
            "PCAP_REPLAY": 0,
        }
        self.provenance_flows: dict[str, int] = {
            "EXTERNAL_WIFI": 0,
            "LOOPBACK": 0,
            "SIMULATOR": 0,
            "PCAP_REPLAY": 0,
        }
        self._t0: float | None = None
        self._t_end: float | None = None

        self.tp = 0
        self.fp = 0
        self.tn = 0
        self.fn = 0
        self.score_bands = {"benign": 0, "low": 0, "medium": 0, "high": 0}
        self.traffic_types: dict[str, int] = {}

        self.flows: deque[dict[str, Any]] = deque(maxlen=1000)
        self.attack_flows: deque[dict[str, Any]] = deque(maxlen=200)
        self.ml_attack_flows: deque[dict[str, Any]] = deque(maxlen=100)
        self.threat_count: int = 0
        self.benign_count: int = 0
        self.incidents: deque[dict[str, Any]] = deque(maxlen=100)
        self._incident_by_key: dict[tuple[str, str, str], dict[str, Any]] = {}
        self._next_incident_id: int = 0
        self._flow_by_conn_id: dict[int, dict[str, Any]] = {}
        self._threat_conn_ids: set[int] = set()
        self._benign_conn_ids: set[int] = set()
        self._alerted_alert_conn_ids: set[int] = set()
        self.alerts: deque[dict[str, Any]] = deque(maxlen=200)
        self.events: deque[dict[str, Any]] = deque(maxlen=200)
        self.recent_packets: deque[dict[str, Any]] = deque(maxlen=200)
        self._packet_seq: int = 0
        self._update_cond = threading.Condition(self._lock)
        self._update_seq: int = 0
        self._last_pkt_notify: float = 0.0
        self.latest_explanation: dict[str, Any] | None = None
        self._explanation_cache: dict[int, dict[str, Any]] = {}
        self.experiment_runs: list[SimulatorRunRecord] = []
        self.simulator = ScapyAttackSimulator()
        self._sim_thread: threading.Thread | None = None
        self._sim_stop_event = threading.Event()
        self.simulation: dict[str, Any] | None = None
        self.latency_samples: dict[str, deque[float]] = {
            "features_ms": deque(maxlen=500),
            "inference_ms": deque(maxlen=500),
            "rules_ms": deque(maxlen=500),
            "response_ms": deque(maxlen=500),
            "total_ms": deque(maxlen=500),
        }
        self.injection: dict[str, Any] | None = None
        self.rule_engine = RuleEngine()

        self.inference_service = None if engine is not None else DEFAULT_INFERENCE_SERVICE
        self.safety_gate = DeterministicSafetyGate(action_mode=ActionSpaceMode.FOUR_ACTION)
        self.state_builder = StateBuilder(alert_threshold=RESEARCH_THRESHOLD)
        self.policy: Any | None = None
        self.rf_evaluations = 0
        self.fusion_evaluations = 0
        self.dqn_evaluations = 0
        self.safety_overrides = 0
        self.firewall_manager = LabFirewallManager(
            enforcement_enabled=False,
            default_ttl_seconds=30.0,
            allowed_subnet=AUTHORIZED_LAB_SUBNET,
            cmd_runner=_VirtualLabCommandRunner() if not _is_privileged() else None,
        )
        self._device_tracker = None
        self._init_dqn_policy()

    def _notify_update(self, *, throttle_s: float = 0.0) -> None:
        """Wake SSE live-stream subscribers immediately on state changes."""
        with self._update_cond:
            if throttle_s > 0.0:
                now = time.monotonic()
                if (now - self._last_pkt_notify) < throttle_s:
                    return
                self._last_pkt_notify = now
            self._update_seq += 1
            self._update_cond.notify_all()

    def wait_for_update(self, last_seq: int, timeout_s: float = 15.0) -> int:
        """Block until session state advances past last_seq or timeout expires."""
        with self._update_cond:
            if self._update_seq == last_seq:
                self._update_cond.wait(timeout=timeout_s)
            return self._update_seq

    def _init_dqn_policy(self) -> None:
        dqn_path = REPO_ROOT / "models" / "dqn" / "dqn_4action_best.pt"
        if dqn_path.exists():
            try:
                import torch
                dqn = DuelingQNetwork(input_dim=6, action_dim=4)
                ckpt = torch.load(dqn_path, map_location="cpu", weights_only=False)
                state_dict = ckpt.get("online_net_state_dict", ckpt.get("model_state_dict", ckpt))
                dqn.load_state_dict(state_dict)
                dqn.eval()
                self.policy = dqn
            except Exception as exc:
                logger.warning("Could not load DQN policy in LiveSession: %s", exc)

    # ------------------------------------------------------------- engine
    def _get_engine(self) -> ReplayEngine:
        """Return the loaded frozen detector, or raise instead of fabricating scores.

        A monitoring console that silently substitutes heuristic scores for model
        output would present fabricated numbers as evidence. Missing artifacts are
        therefore a hard error surfaced to the caller and the UI.
        """
        if self._engine is not None:
            return self._engine
        cached = self._engines_by_dir.get(self.model_dir)
        if cached is not None:
            self._engine = cached
            return cached
        if self.model_dir.exists():
            try:
                eng = ReplayEngine(model_path=self.model_dir)
                self._engines_by_dir[self.model_dir] = eng
                self._engine = eng
                return eng
            except Exception as exc:  # pragma: no cover - defensive
                message = (
                    f"Frozen detector could not be loaded from {self.model_dir}: {exc}. "
                    "No scores will be produced."
                )
        else:
            message = (
                f"Frozen detector directory not found: {self.model_dir}. "
                "No scores will be produced."
            )
        self.engine_warning = message
        self.status = "error"
        self.error = message
        raise RuntimeError(message)

    # ------------------------------------------------------------- control
    def start(
        self,
        mode: str = "dataset",
        dataset_category: str | None = "mixed",
        interface: str | None = None,
        bpf_filter: str | None = None,
        pcap: str | None = None,
        pace_speed: float = 1.0,
        loop: bool = True,
        max_packets: int | None = None,
        benchmark: str = "unified",
        allow_live_fallback: bool = False,
        streaming_snapshots: bool | None = None,
        detection_engine: str = "hybrid",
        use_live_context: bool | None = None,
    ) -> dict[str, Any]:
        """Start an observational capture session; return the initial snapshot or an error dict."""
        with self._lock:
            if self.status == "running":
                return {"error": "A session is already running. Stop it first."}
            if mode == "live":
                if not interface:
                    # Capture on all active interfaces ("any" = Wi-Fi/Ethernet + loopback 'lo')
                    # so both 2nd-laptop LAN traffic and same-laptop local testing work seamlessly.
                    interface = "any"
                if not PacketCaptureService.check_permissions() and not allow_live_fallback:
                    if sys.platform == "win32":
                        msg = (
                            "Live capture requires Administrator (root) privileges on Windows. "
                            "Right-click PowerShell or Command Prompt -> 'Run as Administrator' and run "
                            "`.\\run.ps1` or `run.bat` (install Npcap for full L2 sniffing, or use built-in IPv4 raw capture)."
                        )
                    else:
                        msg = (
                            "Live capture requires root / CAP_NET_RAW. Restart with "
                            "`sudo ./run.sh dashboard 8000` (or grant once: "
                            "`sudo setcap cap_net_raw,cap_net_admin=eip $(readlink -f .venv/bin/python)`)."
                        )
                    return {"error": msg}
            elif mode == "isolated_lab":
                # Isolated lab mode: uses kernel veth if root/CAP_NET_ADMIN available,
                # otherwise runs safely in VIRTUAL_ISOLATED_NETNS mode without needing root.
                pass
            elif mode == "pcap":
                if pcap == "official_raw":
                    target_pcap = OFFICIAL_RAW_PCAP if OFFICIAL_RAW_PCAP.exists() else _ensure_combined_pcap(COMBINED_PCAP)
                else:
                    target_pcap = Path(pcap) if pcap else _ensure_combined_pcap(COMBINED_PCAP)
                if not target_pcap.exists():
                    return {"error": f"PCAP file not found: {target_pcap}"}
                pcap = str(target_pcap)
            elif mode not in ("sample", "dataset", "isolated_lab"):
                return {"error": f"Unknown mode {mode!r} (expected 'live', 'isolated_lab', 'pcap', 'dataset', or 'sample')."}

            self._reset_locked()
            req_benchmark = (benchmark or "unified").strip()
            if (
                mode == "live"
                and req_benchmark == "unified"
                and use_live_context is not False
                and (REPO_ROOT / "models" / "live_ctx_v1" / "xgboost_live_ctx_v1.json").exists()
            ):
                req_benchmark = "live_ctx_v1"
            explicit_live_ctx = (req_benchmark == "live_ctx_v1") or (use_live_context is True)
            if use_live_context is True and req_benchmark == "unified":
                req_benchmark = "live_ctx_v1"
            if explicit_live_ctx and not (REPO_ROOT / "models" / "live_ctx_v1" / "xgboost_live_ctx_v1.json").exists():
                msg = (
                    "Explicitly selected LIVE_CTX_V1 model artifact is not available at "
                    "models/live_ctx_v1/xgboost_live_ctx_v1.json."
                )
                self.status = "error"
                self.error = msg
                return {"error": msg, "status": "error"}
            if req_benchmark == "unified" and not (REPO_ROOT / "models" / "xgboost" / "xgboost_unified.json").exists():
                req_benchmark = "cicids2017"
            if req_benchmark in BENCHMARK_CONFIGS:
                self.benchmark = req_benchmark
                if not self._custom_engine and req_benchmark != "live_ctx_v1":
                    new_dir = BENCHMARK_CONFIGS[req_benchmark]["exp_dir"]
                    if new_dir.exists() and new_dir != self.model_dir:
                        self.model_dir = new_dir
                        self._engine = self._engines_by_dir.get(new_dir)
            else:
                msg = f"Unknown benchmark/model {benchmark!r}."
                self.status = "error"
                self.error = msg
                return {"error": msg, "status": "error"}
            self.use_live_context = explicit_live_ctx

            # Fail before starting a session if the frozen detector is unavailable.
            # The console must never run in a mode that scores flows without a model.
            try:
                self._get_engine()
            except RuntimeError as exc:
                self.status = "error"
                self.error = str(exc)
                return {"error": str(exc), "status": "error"}

            if mode == "live" and interface:
                # Refresh active outbound LAN IP dynamically on every live start (handles DHCP/Wi-Fi changes)
                self._host_ip = _detect_local_ipv4()
                # Passive device discovery is created only for live capture.
                # It reads the local neighbour cache/iw link dynamically and
                # follows router/Wi-Fi/Ethernet switches automatically.
                self._device_tracker = DeviceTracker.from_system()
                # Dynamically protect the real local Wi-Fi/LAN gateway & this host in Safety Gate
                gateway_ips: set[str] = set()
                try:
                    net_snap = self._device_tracker.snapshot().get("network") or {}
                    gw_ip = net_snap.get("gateway_ip")
                    if gw_ip:
                        gateway_ips.add(str(gw_ip).strip())
                    extra_protected = {
                        ip for ip in (gw_ip, net_snap.get("local_ip"), self._host_ip) if ip
                    }
                    if extra_protected:
                        self.safety_gate.critical_hosts = frozenset(self.safety_gate.critical_hosts) | extra_protected
                except Exception:
                    pass
                self._trusted_gateway_ips = frozenset(gateway_ips)
            self.status = "running"
            self.mode = mode
            self.detection_engine = (
                detection_engine if detection_engine in ("hybrid", "ml_only", "rules_only") else "hybrid"
            )
            self.streaming_snapshots = (
                bool(streaming_snapshots)
                if streaming_snapshots is not None
                else (mode in ("live", "isolated_lab"))
            )
            self.dataset_category = dataset_category if mode == "dataset" else None
            self.interface = interface if mode == "live" else None
            self.pcap = (
                str(OFFICIAL_RAW_PCAP)
                if pcap == "official_raw" and OFFICIAL_RAW_PCAP.exists()
                else (
                    str(pcap)
                    if pcap and pcap != "official_raw"
                    else (str(COMBINED_PCAP) if mode == "pcap" else (str(SAMPLE_PCAP) if mode == "sample" else None))
                )
            )
            self.started_at = datetime.now(timezone.utc).isoformat()
            self._t0 = time.time()
            self._stop_event.clear()
            engine_mode_tag = "Streaming Micro-Window + Packet Fast-Path" if self.streaming_snapshots else "D-006 Complete Flow"
            self.events.append({
                "timestamp": self.started_at,
                "type": "CAPTURE_STARTED",
                "message": f"Packet monitoring started (Mode: {self.mode.upper() if self.mode else 'UNKNOWN'} | Flow Engine: {engine_mode_tag})",
                "source": "CAPTURE",
            })

            # The merge queue exists for the whole session so injections can start immediately.
            packet_queue: "queue.Queue[Any]" = queue.Queue()
            self._packet_queue = packet_queue
            self._thread = threading.Thread(
                target=self._run,
                args=(mode, interface, bpf_filter, pcap, pace_speed, loop, max_packets, dataset_category, packet_queue),
                name="xrlids-live-session",
                daemon=True,
            )
            self._thread.start()
            self._notify_update()
            return self.snapshot()

    def set_detection_engine(self, detection_engine: str) -> dict[str, Any]:
        """Switch active detection engine ('hybrid', 'ml_only', 'rules_only') on the fly."""
        if detection_engine not in ("hybrid", "ml_only", "rules_only"):
            return {"error": f"Invalid detection_engine {detection_engine!r}."}
        with self._lock:
            self.detection_engine = detection_engine
            self.latest_explanation = None
            if hasattr(self, "rule_engine") and hasattr(self.rule_engine, "reset_correlators"):
                self.rule_engine.reset_correlators()
            mon = getattr(self, "_monitor", None)
            if mon is not None:
                mon.detection_engine = detection_engine
        self._notify_update()
        return {"status": "ok", "detection_engine": self.detection_engine}

    def stop(self) -> dict[str, Any]:
        """Signal the running session to stop, wait briefly for flush, and return the final snapshot."""
        with self._lock:
            thread = self._thread
            if self.status == "running":
                self._stop_event.set()
                if self._capture is not None:
                    self._capture.stop()
                self.events.append({
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "type": "CAPTURE_STOPPED",
                    "message": f"Packet monitoring stopped. Processed {self.flow_count} flows, {self.alert_count} alerts.",
                    "source": "CAPTURE",
                })
        if thread is not None and thread.is_alive():
            thread.join(timeout=5.0)
        self._notify_update()
        return self.snapshot()

    # ------------------------------------------------------ attack simulator
    def inject_scenario(self, scenario_id: str, speed: float = 1.0) -> dict[str, Any]:
        """Inject a calibrated attack-simulation scenario into the live pipeline.

        Simulation only: packets are synthesised in memory by
        :mod:`xrlids.demo.attack_sim` and pushed through the same observational
        pipeline as captured traffic. Nothing is transmitted on the network.

        ``speed`` is a test aid (compresses inter-packet pacing); production
        injections run at 1x because the calibrated scores are time-shape dependent.
        """
        with self._lock:
            if self.status != "running" or self._packet_queue is None:
                return {"error": "No running session — start the monitor before injecting an attack scenario."}
            if self.injection is not None and self.injection.get("active"):
                active = self.injection.get("scenario")
                return {"error": f"Injection {active!r} is still running; wait for it to finish."}
            spec = get_scenario(scenario_id)
            if spec is None:
                return {"error": f"Unknown scenario {scenario_id!r}. See GET /api/live/scenarios."}

            packets = build_scenario_packets(spec)
            self.injection = {
                "active": True,
                "scenario": spec.id,
                "name": spec.name,
                "category": spec.category,
                "packets_total": len(packets),
                "packets_sent": 0,
                "duration_s": round(spec.duration_s, 3),
                "expected_score": spec.expected_score,
                "expected_band": spec.expected_band,
                "expected_flows": spec.expected_flows,
                "speed": speed,
                "started_at": datetime.now(timezone.utc).isoformat(),
                "finished_at": None,
            }
            thread = threading.Thread(
                target=self._injection_worker,
                args=(packets, max(speed, 1e-9), self._packet_queue),
                name="xrlids-attack-injection",
                daemon=True,
            )
            self._injection_thread = thread
            thread.start()
            return {"status": "injecting", "injection": dict(self.injection)}

    # ------------------------------------------------------ scapy live simulator
    def simulate_scenario(self, scenario_id: str, packet_count: int | None = None, speed: float = 1.0) -> dict[str, Any]:
        """Launch an isolated lab attack simulator scenario via Scapy.

        Genuine Scapy packets are generated and pushed into the live capture pipeline.
        """
        with self._lock:
            if self.status != "running" or self._packet_queue is None:
                return {"error": "Monitoring session is not running. Start monitoring before launching a simulation."}
            if self.simulation is not None and self.simulation.get("active"):
                active = self.simulation.get("scenario")
                return {"error": f"Simulation {active!r} is already active. Wait for it to finish or press Stop Simulation."}

            spec = SCENARIO_SPECS.get(scenario_id)
            if spec is None:
                return {"error": f"Unknown scenario {scenario_id!r}. Supported: {list(SCENARIO_SPECS.keys())}"}

            self.simulation = {
                "active": True,
                "scenario": spec.scenario_id,
                "name": spec.name,
                "category": spec.category,
                "family": spec.attack_family,
                "target_ports": spec.target_ports,
                "packets_total": packet_count or spec.default_packet_count,
                "packets_sent": 0,
                "started_at": datetime.now(timezone.utc).isoformat(),
                "finished_at": None,
                "status": "RUNNING",
            }
            self._sim_stop_event.clear()

            self.events.append({
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "type": "SIMULATION_STARTED",
                "message": f"Simulator launched {spec.name} (Category: {spec.category}, Family: {spec.attack_family})",
                "source": "SIMULATOR",
            })

            def _sim_worker() -> None:
                try:
                    def _on_pkt(pinfo: PacketInfo) -> None:
                        with self._lock:
                            if self.simulation is not None and self.simulation.get("active"):
                                self.simulation["packets_sent"] += 1
                        if self._packet_queue is not None:
                            self._packet_queue.put(pinfo)

                    record = self.simulator.run_simulation(
                        scenario_id=scenario_id,
                        packet_count=packet_count,
                        pace_multiplier=speed,
                        stop_event=self._sim_stop_event,
                        on_packet_emitted=_on_pkt,
                    )
                    # Flush any half-open / active flows from simulator
                    time.sleep(0.02)
                    with self._lock:
                        mon = self._monitor
                    if mon is not None:
                        mon.flush_flows(mode=self.mode or "live")
                    with self._lock:
                        if self.simulation is not None:
                            self.simulation["active"] = False
                            self.simulation["finished_at"] = record.end_time
                            self.simulation["status"] = record.status
                        self.experiment_runs.append(record)
                        self.events.append({
                            "timestamp": record.end_time or datetime.now(timezone.utc).isoformat(),
                            "type": "SIMULATION_FINISHED",
                            "message": f"Simulator finished {spec.name}: {record.generated_packets} pkts generated in {record.duration_s:.3f}s",
                            "source": "SIMULATOR",
                        })
                except Exception as exc:
                    logger.error("Simulation worker failed: %s", exc)
                    with self._lock:
                        if self.simulation is not None:
                            self.simulation["active"] = False
                            self.simulation["status"] = "FAILED"
                            self.simulation["error"] = str(exc)

            thread = threading.Thread(target=_sim_worker, name="xrlids-scapy-simulation", daemon=True)
            self._sim_thread = thread
            thread.start()
            return {"status": "simulating", "simulation": dict(self.simulation)}

    def stop_simulation(self) -> dict[str, Any]:
        """Signal running simulation to stop cleanly."""
        self._sim_stop_event.set()
        with self._lock:
            if self.simulation is not None:
                self.simulation["active"] = False
                self.simulation["status"] = "STOPPED"
                self.simulation["finished_at"] = datetime.now(timezone.utc).isoformat()
            return {"status": "stopped", "simulation": self.simulation}

    def reset_demo(self) -> dict[str, Any]:
        """Reset demo session counters, buffers, flow IDs, and event timeline."""
        with self._lock:
            pq = self._packet_queue
            if pq is not None:
                sentinels = []
                while not pq.empty():
                    try:
                        item = pq.get_nowait()
                        if item is _CAPTURE_DONE:
                            sentinels.append(item)
                    except queue.Empty:
                        break
                for item in sentinels:
                    pq.put(item)
            if hasattr(self, "firewall_manager"):
                self.firewall_manager.clear()
                self.firewall_manager.enforcement_enabled = False
            self._reset_locked()
            if self.status == "running":
                self._t0 = time.time()
            self._notify_update()
            return self.demo_snapshot()

    def explain_flow(self, flow_id: int) -> dict[str, Any]:
        """Compute exact native XGBoost TreeSHAP (<1 ms) for a specific flow, with RF fallback."""
        with self._lock:
            cached = self._explanation_cache.get(flow_id)
            if cached is not None:
                return dict(cached)
            target_flow = next((f for f in self.flows if f.get("flow_id") == flow_id), None)
            if target_flow is None:
                target_flow = next((f for f in self.ml_attack_flows if f.get("flow_id") == flow_id), None)
            if target_flow is None:
                target_flow = next((f for f in self.attack_flows if f.get("flow_id") == flow_id), None)
            if target_flow is None:
                return {
                    "status": "error",
                    "error": f"Flow #{flow_id} not found in current session buffer.",
                    "explanation_available": False,
                }
            features = target_flow.get("features")
            if not features:
                return {
                    "status": "error",
                    "error": "Features unavailable for flow.",
                    "explanation_available": False,
                }
            bench = str(target_flow.get("benchmark") or getattr(self, "benchmark", "unified"))
            flow_contract = str(target_flow.get("feature_contract") or "")
            eng_mode = getattr(self, "detection_engine", "hybrid")

        if eng_mode == "rules_only" or target_flow.get("detection_engine") == "rules_only":
            return {
                "status": "disabled_in_rules_only",
                "explanation_available": False,
                "flow_id": flow_id,
                "benchmark": bench,
                "feature_contract": flow_contract or ("LIVE_CTX_V1" if bench == "live_ctx_v1" else ("R4" if "unsw" in bench.lower() else "R10")),
                "detection_engine": "rules_only" if eng_mode == "rules_only" else str(target_flow.get("detection_engine")),
                "error": "XGBoost TreeSHAP explanation is disabled in rules_only detection mode.",
                "rule_matches": target_flow.get("rule_matches", []),
            }

        try:
            explanation: dict[str, Any] | None = None
            exp_bench = "live_ctx_v1" if (bench == "live_ctx_v1" or flow_contract == "LIVE_CTX_V1") else bench
            exp_contract = flow_contract or ("LIVE_CTX_V1" if exp_bench == "live_ctx_v1" else ("R4" if "unsw" in exp_bench.lower() else "R10"))
            if self.inference_service is not None:
                try:
                    explanation = self.inference_service.explain_xgb_flow(features, benchmark=exp_bench)
                except Exception as xgb_exc:
                    logger.debug("Fast XGBoost TreeSHAP fell back to RF TreeSHAP: %s", xgb_exc)
            if explanation is None:
                from xrlids.evaluation.csv_evaluator import explain_flow_prediction

                explanation = explain_flow_prediction(features, benchmark=exp_bench)
            result = {
                "status": "ok",
                "explanation_available": True,
                "flow_id": flow_id,
                "benchmark": exp_bench,
                "feature_contract": exp_contract,
                "detection_engine": eng_mode,
                "model_used": target_flow.get("model_name") or f"xgboost_{exp_bench}.json",
                "explainer_model": explanation.get("explainer_model", f"TreeSHAP ({exp_bench.upper()})"),
                "explain_latency_ms": explanation.get("explain_latency_ms"),
                "attack_score": target_flow.get("attack_score"),
                "hybrid_threat_score": target_flow.get("hybrid_threat_score"),
                "xgb_score": target_flow.get("xgb_score"),
                "rf_score": target_flow.get("rf_score"),
                "prediction_label": target_flow.get("prediction_label"),
                "detection_source": target_flow.get("detection_source"),
                "flow_stage": target_flow.get("flow_stage", "COMPLETED"),
                "confirmation_state": target_flow.get("confirmation_state", "BENIGN"),
                "causal_state": target_flow.get("causal_state"),
                "dqn_q_values": target_flow.get("dqn_q_values"),
                "dqn_action": target_flow.get("dqn_action") or "ALLOW",
                "enforced_action": target_flow.get("enforced_action") or "ALLOW",
                "safety_override": target_flow.get("safety_override", False),
                "override_reason": target_flow.get("override_reason"),
                "rule_matches": target_flow.get("rule_matches", []),
                "src_endpoint": target_flow.get("src_endpoint", ""),
                "dst_endpoint": target_flow.get("dst_endpoint", ""),
                "source_ip": target_flow.get("source_ip") or str(target_flow.get("src_endpoint", "")).split(":")[0],
                "capture_iface": target_flow.get("capture_iface", ""),
                "capture_provenance": target_flow.get("capture_provenance", ""),
                "base_value": explanation.get("base_value", 0.5),
                "top_features": explanation.get("features", []),
                "attributions": explanation.get("attributions", []),
            }
            with self._lock:
                if len(self._explanation_cache) >= 200:
                    self._explanation_cache.pop(next(iter(self._explanation_cache)))
                self._explanation_cache[flow_id] = result
            return result
        except Exception as exc:
            return {
                "status": "error",
                "error": f"Explanation unavailable: {exc}",
                "explanation_available": False,
            }

    def demo_snapshot(self) -> dict[str, Any]:
        """Return the consolidated snapshot for the viva demo interface."""
        with self._lock:
            import numpy as np
            latency_summary = {}
            for k, samples in self.latency_samples.items():
                if samples:
                    arr = np.array(samples)
                    latency_summary[k] = {
                        "p50": round(float(np.percentile(arr, 50)), 2),
                        "p95": round(float(np.percentile(arr, 95)), 2),
                        "p99": round(float(np.percentile(arr, 99)), 2),
                    }
                else:
                    latency_summary[k] = {"p50": 0.0, "p95": 0.0, "p99": 0.0}

            # Check firewall rule expirations
            expired = self.firewall_manager.check_expirations()
            for exp_rule in expired:
                self.events.append({
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "type": "FIREWALL_EXPIRED",
                    "message": f"Firewall Rule #{exp_rule.rule_id} expired. Traffic restored to {exp_rule.source_ip}.",
                    "source": "FIREWALL",
                })

            all_flows = list(self.flows)
            threat_count = self.threat_count
            recent_flows = all_flows[-40:]
            recent_flows.reverse()

            # Chronological newest-first order in the main live evaluation stream (no attack pinning).
            # Suspicious/attack rows remain accessible separately in attack_detections for Suspicious Only view.
            detection_rows = list(reversed(all_flows))[:85]
            attack_detection_rows = list(reversed(list(self.attack_flows)))[:85]

            latest_flow = self.flows[-1] if self.flows else None
            active_rules = self.firewall_manager.get_active_rules()
            is_blocked = bool(active_rules) or self.firewall_manager.is_source_blocked("10.200.1.2")
            device_data = self.device_snapshot()
            response_info = {
                "dqn_action": latest_flow.get("dqn_action") if latest_flow else "ALLOW",
                "enforced_action": latest_flow.get("enforced_action") if latest_flow else "ALLOW",
                "safety_override": latest_flow.get("safety_override") if latest_flow else False,
                "override_reason": latest_flow.get("override_reason") if latest_flow else None,
                "causal_state": latest_flow.get("causal_state") if latest_flow else None,
                "mode": "ACTIVE LAB FIREWALL ENFORCEMENT" if self.firewall_manager.enforcement_enabled else "ADVISORY / DRY_RUN",
                "is_blocked": is_blocked,
                "active_rule_count": len(active_rules),
                "active_rules": active_rules,
            }

            if self.mode == "live":
                mode_display = "LIVE NETWORK"
            elif self.mode == "isolated_lab":
                mode_display = "ISOLATED LAB"
            elif self.mode == "pcap":
                mode_display = "PCAP REPLAY"
            elif self.mode == "sample":
                mode_display = "SAMPLE STREAM"
            elif self.mode == "dataset":
                mode_display = "DATASET STREAM"
            else:
                mode_display = "STANDBY (LIVE READY)"
            capture_status = "RUNNING" if self.status == "running" else ("ERROR" if self.status == "error" else "STOPPED")
            model_status = "LOADED" if (self.inference_service is not None or self._engine is not None) else "ERROR"
            bench_id = getattr(self, "benchmark", "unified")
            session_contract = (
                "LIVE_CTX_V1"
                if (bench_id == "live_ctx_v1" or getattr(self, "use_live_context", False))
                else ("R4" if "unsw" in str(bench_id).lower() else "R10")
            )
            recent_packets = list(self.recent_packets)[-40:]
            recent_packets.reverse()

            now = time.time()
            elapsed_s = max(0.001, (now - self._t0)) if (self._t0 and self.status == "running") else 0.001
            pps = round(self.packets / elapsed_s, 1) if elapsed_s > 0 else 0.0
            fps = round(self.flow_count / elapsed_s, 1) if elapsed_s > 0 else 0.0

            def _serialize_detection(f: dict[str, Any]) -> dict[str, Any]:
                row_eng = f.get("detection_engine") or self.detection_engine
                is_ro = row_eng == "rules_only"
                return {
                    "flow_id": f.get("flow_id", 0),
                    "result": (
                        "ATTACK"
                        if (
                            f.get("prediction_class") == 1
                            or f.get("rule_triggered")
                            or f.get("is_alert")
                            or f.get("prediction_label") == "ATTACK"
                        )
                        else "BENIGN"
                    ),
                    "detection_engine": row_eng,
                    "detection_source": (
                        f.get("detection_source")
                        if f.get("detection_source") not in ("NONE", None)
                        else (
                            "NONE"
                            if is_ro
                            else ("XGBOOST" if f.get("xgb_score") is not None else "NONE")
                        )
                    ),
                    "rf_score": None if is_ro else f.get("rf_score"),
                    "xgb_score": None if is_ro else f.get("xgb_score"),
                    "lstm_score": f.get("lstm_score"),
                    "fusion_score": f.get("fusion_score"),
                    "attack_score": f.get("attack_score", 0.0),
                    "hybrid_threat_score": f.get("hybrid_threat_score"),
                    "rule_matches": f.get("rule_matches", []),
                    "model_used": (
                        None
                        if is_ro
                        else (f.get("model_name") or f"XGBoost_{(f.get('benchmark') or bench_id).upper()}")
                    ),
                    "benchmark": f.get("benchmark") or bench_id,
                    "feature_contract": f.get("feature_contract") or session_contract,
                    "timestamp": f.get("timestamp", ""),
                    "src_endpoint": f.get("src_endpoint", ""),
                    "dst_endpoint": f.get("dst_endpoint", ""),
                    "source_ip": f.get("source_ip") or str(f.get("src_endpoint", "")).split(":")[0],
                    "capture_iface": f.get("capture_iface", ""),
                    "capture_provenance": f.get("capture_provenance", ""),
                    "dqn_action": f.get("dqn_action") or "ALLOW",
                    "dqn_q_values": f.get("dqn_q_values"),
                    "enforced_action": f.get("enforced_action") or "ALLOW",
                    "safety_override": f.get("safety_override", False),
                    "override_reason": f.get("override_reason"),
                    "causal_state": f.get("causal_state"),
                    "flow_stage": f.get("flow_stage", "COMPLETED"),
                    "is_partial": f.get("is_partial", False),
                    "connection_id": f.get("connection_id", 0),
                    "confirmation_state": f.get("confirmation_state", "BENIGN"),
                    "incident_id": f.get("incident_id"),
                }

            return {
                "capture_status": capture_status,
                "mode": mode_display,
                "raw_mode": self.mode,
                "detection_engine": self.detection_engine,
                "benchmark": bench_id,
                "feature_contract": session_contract,
                "use_live_context": bool(getattr(self, "use_live_context", False)),
                "model_used": (
                    None
                    if self.detection_engine == "rules_only"
                    else ("xgboost_live_ctx_v1.json" if session_contract == "LIVE_CTX_V1" else f"xgboost_{bench_id}.json")
                ),
                "interface": self.interface,
                "pcap_name": Path(self.pcap).name if self.pcap else None,
                "host_ip": self._host_ip,
                "platform": sys.platform,
                "permissions": {"raw_socket": PacketCaptureService.check_permissions()},
                "models_ready": self._models_warmed,
                "unified_metrics": _load_unified_metrics(),
                "error": self.error,
                "flow_engine_mode": "STREAMING_MICRO_WINDOW" if self.streaming_snapshots else "D006_COMPLETE_FLOW",
                "model_status": model_status,
                "metrics": {
                    "packets_captured": self.packets,
                    "flows_processed": self.flow_count,
                    "incident_count": len(self.incidents),
                    "threats_detected": threat_count,
                    "suspicious_flows": threat_count,
                    "benign_flows": self.benign_count,
                    "active_alerts": self.alert_count,
                    "rf_inferences": self.rf_evaluations,
                    "fusion_inferences": self.fusion_evaluations,
                },
                "incidents": [
                    {
                        "incident_id": inc["incident_id"],
                        "source_ip": inc["source_ip"],
                        "target_ip": inc["target_ip"],
                        "detection_type": inc["detection_type"],
                        "status": inc["status"],
                        "unique_ports_count": inc["unique_ports_count"],
                        "ports_preview": list(inc["ports_preview"]),
                        "linked_flow_count": len(inc["linked_flow_ids"]),
                        "representative_flow_id": inc["representative_flow_id"],
                        "confidence": inc["confidence"],
                        "detection_source": inc["detection_source"],
                        "explanation": inc["explanation"],
                        "first_seen": inc["first_seen"],
                        "last_seen": inc["last_seen"],
                        "dqn_action": inc.get("dqn_action") or "ALLOW",
                        "enforced_action": inc.get("enforced_action") or "ALLOW",
                        "safety_override": bool(inc.get("safety_override", False)),
                        "override_reason": inc.get("override_reason"),
                    }
                    for inc in reversed(list(self.incidents))
                ],
                "provenance": {
                    "packets": dict(self.provenance_packets),
                    "flows": dict(self.provenance_flows),
                },
                "recent_packets": recent_packets,
                "traffic": [
                    {
                        "timestamp": f.get("timestamp", ""),
                        "src_endpoint": f.get("src_endpoint", ""),
                        "dst_endpoint": f.get("dst_endpoint", ""),
                        "source_ip": f.get("source_ip") or str(f.get("src_endpoint", "")).split(":")[0],
                        "capture_iface": f.get("capture_iface", ""),
                        "capture_provenance": f.get("capture_provenance", ""),
                        "protocol": f.get("protocol", ""),
                        "flow_id": f.get("flow_id", 0),
                        "packet_count": f.get("packet_count", 0),
                        "duration_ms": f.get("duration_ms", 0.0),
                        "flow_stage": f.get("flow_stage", "COMPLETED"),
                        "is_partial": f.get("is_partial", False),
                    }
                    for f in recent_flows
                ],
                "detections": [_serialize_detection(f) for f in detection_rows],
                "attack_detections": [_serialize_detection(f) for f in attack_detection_rows],
                "latest_explanation": self.latest_explanation,
                "response": response_info,
                "events": list(reversed(list(self.events)))[:50],
                "simulation": self.simulation,
                "latency": latency_summary,
                "throughput": {
                    "packets_per_second": pps,
                    "flows_per_second": fps,
                    "queue_drops": 0,
                    "capture_errors": 0,
                },
                "firewall": {
                    "enforcement_enabled": self.firewall_manager.enforcement_enabled,
                    "active_rules": active_rules,
                    "history": self.firewall_manager.get_history()[-20:],
                    "is_attacker_blocked": is_blocked,
                },
                "network": None if (self.mode == "sample") else device_data.get("network"),
                "devices": [] if (self.mode == "sample") else device_data.get("devices", []),
                "device_counters": {} if (self.mode == "sample") else device_data.get("counters", {}),
                "latest_alert": dict(self.alerts[-1]) if self.alerts else None,
            }

    def export_demo_report(self) -> dict[str, Any]:
        """Export session experiment records and flow audit trail as JSON."""
        with self._lock:
            return {
                "export_timestamp": datetime.now(timezone.utc).isoformat(),
                "session_summary": {
                    "mode": self.mode,
                    "started_at": self.started_at,
                    "total_packets": self.packets,
                    "total_flows": self.flow_count,
                    "total_alerts": self.alert_count,
                    "rf_evaluations": self.rf_evaluations,
                    "fusion_evaluations": self.fusion_evaluations,
                    "dqn_evaluations": self.dqn_evaluations,
                    "safety_overrides": self.safety_overrides,
                },
                "experiment_runs": [r.to_dict() for r in self.experiment_runs],
                "flows": list(self.flows),
                "alerts": list(self.alerts),
                "events": list(self.events),
            }

    def export_demo_csv(self) -> str:
        """Export current session flows as CSV string."""
        import csv
        import io
        with self._lock:
            out = io.StringIO()
            fieldnames = [
                "flow_id",
                "timestamp",
                "src_endpoint",
                "dst_endpoint",
                "protocol",
                "packet_count",
                "duration_ms",
                "attack_score",
                "prediction_label",
                "detection_source",
                "rule_matches",
                "rf_score",
                "lstm_score",
                "fusion_score",
                "dqn_action",
                "enforced_action",
                "safety_override",
            ]
            writer = csv.DictWriter(out, fieldnames=fieldnames, extrasaction="ignore")
            writer.writeheader()
            for fl in self.flows:
                row = dict(fl)
                if isinstance(row.get("rule_matches"), list):
                    row["rule_matches"] = ";".join(row["rule_matches"])
                writer.writerow(row)
            return out.getvalue()

    def device_snapshot(self, force_refresh: bool = False) -> dict[str, Any]:
        """Return the passive device-discovery view."""
        with self._lock:
            tracker = self._device_tracker
        if tracker is None:
            try:
                tracker = DeviceTracker.from_system()
                with self._lock:
                    self._device_tracker = tracker
            except Exception:
                pass
        if tracker is None:
            return {
                "scope": "passive-observed",
                "network": None,
                "devices": [],
                "counters": {"total": 0, "seen": 0, "cached": 0},
                "note": "Passive observation only. No active wifi interface detected.",
            }
        if force_refresh:
            tracker.refresh_neighbours(force=True, probe=True)
        return tracker.snapshot()

    def snapshot(self) -> dict[str, Any]:
        """Return a consistent view of the session for the API/UI."""
        with self._lock:
            # Check firewall rule expirations
            expired = self.firewall_manager.check_expirations()
            for exp_rule in expired:
                self.events.append({
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "type": "FIREWALL_EXPIRED",
                    "message": f"Firewall Rule #{exp_rule.rule_id} expired. Traffic restored to {exp_rule.source_ip}.",
                    "source": "FIREWALL",
                })

            elapsed = 0.0
            if self._t0 is not None:
                end = self._t_end if self._t_end is not None else time.time()
                elapsed = max(0.0, end - self._t0)
            pps = (self.packets / elapsed) if elapsed > 0 else 0.0
            device_data = self.device_snapshot()

            total_eval = self.tp + self.tn + self.fp + self.fn
            live_acc = ((self.tp + self.tn) / total_eval) if total_eval > 0 else None
            live_prec = (self.tp / (self.tp + self.fp)) if (self.tp + self.fp) > 0 else (1.0 if total_eval > 0 and self.tp == 0 else 1.0 if total_eval > 0 else None)
            live_rec = (self.tp / (self.tp + self.fn)) if (self.tp + self.fn) > 0 else (1.0 if total_eval > 0 and self.tp == 0 else 1.0 if total_eval > 0 else None)
            live_f1 = (2 * live_prec * live_rec / (live_prec + live_rec)) if (live_prec is not None and live_rec is not None and (live_prec + live_rec) > 0) else (0.0 if total_eval > 0 else None)

            bench_id = getattr(self, "benchmark", "unified")
            session_contract = (
                "LIVE_CTX_V1"
                if (bench_id == "live_ctx_v1" or getattr(self, "use_live_context", False))
                else ("R4" if "unsw" in str(bench_id).lower() else "R10")
            )
            return {
                "status": self.status,
                "mode": self.mode,
                "is_simulated": (self.mode == "sample"),
                "detection_engine": self.detection_engine,
                "benchmark": bench_id,
                "feature_contract": session_contract,
                "use_live_context": bool(getattr(self, "use_live_context", False)),
                "model_used": (
                    None
                    if self.detection_engine == "rules_only"
                    else ("xgboost_live_ctx_v1.json" if session_contract == "LIVE_CTX_V1" else f"xgboost_{bench_id}.json")
                ),
                "benchmarks": [
                    {
                        "id": k,
                        "name": v["name"],
                        "short_name": v["short_name"],
                        "contract": v["contract"],
                        "test_population": v["test_population"],
                    }
                    for k, v in BENCHMARK_CONFIGS.items()
                ],
                "dataset_category": self.dataset_category,
                "dataset_categories": DATASET_CATEGORIES,
                "interface": self.interface,
                "bpf_filter": self.bpf_filter,
                "pcap": self.pcap,
                "started_at": self.started_at,
                "error": self.error,
                "engine_warning": self.engine_warning,
                "permissions": {"raw_socket": PacketCaptureService.check_permissions()},
                "thresholds": {
                    "research": RESEARCH_THRESHOLD,
                    "operational_candidate": OPERATIONAL_CANDIDATE_THRESHOLD,
                },
                "counters": {
                    "packets": self.packets,
                    "bytes": self.total_bytes,
                    "flows": self.flow_count,
                    "alerts": self.alert_count,
                    "elapsed_s": round(elapsed, 2),
                    "packets_per_s": round(pps, 2),
                    "rf_inferences": self.rf_evaluations,
                    "fusion_inferences": self.fusion_evaluations,
                    "dqn_evaluations": self.dqn_evaluations,
                    "safety_overrides": self.safety_overrides,
                },
                "live_analysis": {
                    "has_ground_truth": total_eval > 0,
                    "total_evaluated": total_eval,
                    "tp": self.tp,
                    "fp": self.fp,
                    "tn": self.tn,
                    "fn": self.fn,
                    "accuracy": round(live_acc, 4) if live_acc is not None else None,
                    "precision": round(live_prec, 4) if live_prec is not None else None,
                    "recall": round(live_rec, 4) if live_rec is not None else None,
                    "f1": round(live_f1, 4) if live_f1 is not None else None,
                    "score_distribution": dict(self.score_bands),
                    "traffic_types": dict(self.traffic_types),
                },
                "recent_flows": list(self.flows)[-500:],
                "recent_alerts": list(self.alerts)[-100:],
                "recent_packets": list(self.recent_packets)[-100:],
                "host_ip": self._host_ip,
                "platform": sys.platform,
                "flow_engine_mode": "STREAMING_MICRO_WINDOW" if self.streaming_snapshots else "D006_COMPLETE_FLOW",
                "injection": dict(self.injection) if self.injection else None,
                "network": None if (self.mode == "sample") else device_data.get("network"),
                "devices": [] if (self.mode == "sample") else device_data.get("devices", []),
                "device_counters": {} if (self.mode == "sample") else device_data.get("counters", {}),
                "firewall": {
                    "enforcement_enabled": self.firewall_manager.enforcement_enabled,
                    "active_rules": self.firewall_manager.get_active_rules(),
                    "history": self.firewall_manager.get_history()[-20:],
                    "is_attacker_blocked": self.firewall_manager.is_source_blocked("10.200.1.2"),
                },
                "rules": self.rule_engine.list_rules(),
                "device_discovery": {
                    "available": False if (self.mode == "sample") else True,
                    "scope": device_data.get("scope", "passive-observed"),
                    "note": device_data.get("note", ""),
                },
                "detection_semantics": {
                    "model_type": "binary",
                    "model_output": "BENIGN (0) or ATTACK (1) with continuous P(ATTACK) probability",
                    "attack_family_prediction": None,
                    "attack_family_note": (
                        "No multiclass attack-family model is deployed. Ground-truth family labels "
                        "(when available from dataset replay) are evaluation metadata, not model predictions."
                    ),
                },
                "response_semantics": {
                    "mode": "active" if self.firewall_manager.enforcement_enabled else "advisory",
                    "note": (
                        "Temporary safety-gated firewall isolation available for verified lab attacker IP. "
                        "Critical assets, gateways, loopback and DNS are strictly protected."
                    ),
                    "active_rules": self.firewall_manager.get_active_rules(),
                    "dqn_integration": "Dueling DQN response policy (models/dqn/dqn_4action_best.pt) actively evaluated in advisory mode via 6D state vectors; governed by DeterministicSafetyGate.",
                    "policy_model": "dqn_4action_best.pt",
                    "inference_engine": "UnifiedInferenceService (Random Forest + session-buffered LSTM + Fusion)",
                    "safety_gate": {
                        "cooldown_steps": 30,
                        "blast_radius_threshold": 0.05,
                        "critical_hosts": list(DEFAULT_CRITICAL_HOSTS),
                        "total_overrides": self.safety_overrides,
                    },
                },
            }

    # ------------------------------------------------------------- internals
    def _reset_locked(self) -> None:
        self.error = None
        self.dataset_category = None
        self.packets = 0
        self.total_bytes = 0
        self.flow_count = 0
        self.alert_count = 0
        for k in self.provenance_packets:
            self.provenance_packets[k] = 0
        for k in self.provenance_flows:
            self.provenance_flows[k] = 0
        self.tp = 0
        self.fp = 0
        self.tn = 0
        self.fn = 0
        self.score_bands = {"benign": 0, "low": 0, "medium": 0, "high": 0}
        self.traffic_types.clear()
        self.rf_evaluations = 0
        self.fusion_evaluations = 0
        self.dqn_evaluations = 0
        self.safety_overrides = 0
        if hasattr(self, "safety_gate"):
            self.safety_gate.reset()
        if hasattr(self, "state_builder"):
            self.state_builder.reset()
        self._t0 = None
        self._t_end = None
        self.flows.clear()
        self.attack_flows.clear()
        self.ml_attack_flows.clear()
        self.threat_count = 0
        self.benign_count = 0
        self.incidents.clear()
        self._incident_by_key.clear()
        self._next_incident_id = 0
        self._flow_by_conn_id.clear()
        self._threat_conn_ids.clear()
        self._benign_conn_ids.clear()
        self._alerted_alert_conn_ids.clear()
        self.alerts.clear()
        self.events.clear()
        self.recent_packets.clear()
        self._packet_seq = 0
        self.latest_explanation = None
        self._explanation_cache.clear()
        if hasattr(self, "rule_engine") and hasattr(self.rule_engine, "reset_correlators"):
            self.rule_engine.reset_correlators()
        mon = getattr(self, "_monitor", None)
        if mon is not None and hasattr(mon, "reset_state"):
            mon.reset_state()
        self.simulation = None
        for k in self.latency_samples:
            self.latency_samples[k].clear()
        self.injection = None
        if self._device_tracker is None:
            try:
                self._device_tracker = DeviceTracker.from_system()
            except Exception:
                pass

    def _run(
        self,
        mode: str,
        interface: str | None,
        bpf_filter: str | None,
        pcap: str | None,
        pace_speed: float,
        loop: bool,
        max_packets: int | None,
        dataset_category: str | None,
        packet_queue: "queue.Queue[Any]",
    ) -> None:
        try:
            engine = self._get_engine()
            if mode == "dataset":
                self._run_dataset_stream(
                    engine=engine,
                    dataset_category=dataset_category or "mixed",
                    pace_speed=pace_speed,
                    loop=loop,
                    packet_queue=packet_queue,
                )
                return

            monitor = LiveLabMonitor(
                engine=engine,
                inference_service=self.inference_service,
                alert_threshold=RESEARCH_THRESHOLD,
                on_alert_callback=self._on_alert,
                on_flow_callback=self._on_flow,
                rule_engine=self.rule_engine,
                policy=self.policy,
                safety_gate=self.safety_gate,
                state_builder=self.state_builder,
                benchmark=getattr(self, "benchmark", "unified"),
                idle_timeout_s=15.0 if mode == "pcap" else None,
                streaming_snapshots=self.streaming_snapshots,
                detection_engine=self.detection_engine,
                trusted_gateway_ips=self._trusted_gateway_ips,
                use_live_context=bool(getattr(self, "use_live_context", False)),
                combine_live_context=False,
            )
            with self._lock:
                self._monitor = monitor
            if mode == "live":
                with self._lock:
                    tracker = self._device_tracker
                if PacketCaptureService.check_permissions():
                    capture = PacketCaptureService(
                        CaptureConfig(interface=interface, bpf_filter=bpf_filter, max_packets=max_packets),
                        raw_packet_callback=tracker.observe_frame if tracker is not None else None,
                    )
                else:
                    pcap_path = _ensure_sample_pcap(Path(pcap) if pcap else SAMPLE_PCAP)
                    capture = PacketCaptureService(
                        CaptureConfig(max_packets=max_packets),
                        synthetic_stream=self._paced_pcap_stream(pcap_path, pace_speed, loop, max_packets),
                    )
            elif mode == "isolated_lab":
                with self._lock:
                    tracker = self._device_tracker
                if PacketCaptureService.check_permissions() and interface:
                    capture = PacketCaptureService(
                        CaptureConfig(interface=interface, bpf_filter=bpf_filter, max_packets=max_packets),
                        raw_packet_callback=tracker.observe_frame if tracker is not None else None,
                    )
                else:
                    capture = None
            else:
                default_pcap = _ensure_combined_pcap(COMBINED_PCAP) if mode == "pcap" else _ensure_sample_pcap(SAMPLE_PCAP)
                if pcap == "official_raw" and OFFICIAL_RAW_PCAP.exists():
                    pcap_path = OFFICIAL_RAW_PCAP
                else:
                    pcap_path = Path(pcap) if (pcap and pcap != "official_raw") else default_pcap
                if not pcap_path.exists():
                    pcap_path = _ensure_sample_pcap(pcap_path)
                capture = PacketCaptureService(
                    CaptureConfig(max_packets=max_packets),
                    synthetic_stream=self._paced_pcap_stream(pcap_path, pace_speed, loop, max_packets),
                )
            with self._lock:
                self._capture = capture

            def _produce() -> None:
                """Feed captured packets into the merge queue (single consumer: the monitor)."""
                if capture is None:
                    self._stop_event.wait()
                    packet_queue.put(_CAPTURE_DONE)
                    return

                try:
                    for pkt in capture.stream_packets():
                        if self._stop_event.is_set():
                            return
                        packet_queue.put(pkt)
                except (OSError, ValueError, AttributeError):
                    # Raw-socket teardown on stop() may raise from a closed descriptor; treat as a clean stop.
                    if not self._stop_event.is_set():
                        with self._lock:
                            self.error = "Capture stream failed (see server log)."
                        self._stop_event.set()
                except Exception as exc:  # pragma: no cover - defensive
                    if not self._stop_event.is_set():
                        with self._lock:
                            self.error = str(exc)
                        self._stop_event.set()
                finally:
                    packet_queue.put(_CAPTURE_DONE)

            producer = threading.Thread(target=_produce, name="xrlids-capture-producer", daemon=True)
            producer.start()
            monitor.process_packet_stream(
                self._count_packets(self._merge_packets(packet_queue)),
                mode=mode,
            )
        except Exception as exc:
            with self._lock:
                if not self._stop_event.is_set():
                    self.error = str(exc)
                    self.status = "error"
        finally:
            with self._lock:
                self._t_end = time.time()
                self._packet_queue = None
                if self.status == "running":
                    self.status = "error" if self.error else "stopped"

    def _run_dataset_stream(
        self,
        engine: ReplayEngine,
        dataset_category: str,
        pace_speed: float,
        loop: bool,
        packet_queue: "queue.Queue[Any]",
    ) -> None:
        """Stream real flows from the benchmark dataset into the live monitor session."""
        samples = load_dataset_samples(dataset_category)
        if not samples:
            with self._lock:
                self.error = f"No samples found for dataset category {dataset_category!r}"
                self.status = "error"
            return

        speed = pace_speed if pace_speed and pace_speed > 0 else 1.0
        delay = max(0.4 / speed, 0.05)
        injected_builder = FlowBuilder(idle_timeout_s=engine.idle_timeout_s)
        flow_idx = 0

        try:
            while not self._stop_event.is_set():
                for item in samples:
                    if self._stop_event.is_set():
                        return

                    # Drain any attack simulator packets injected while dataset replay is active
                    while not packet_queue.empty():
                        try:
                            pkt = packet_queue.get_nowait()
                            if pkt is not _CAPTURE_DONE:
                                with self._lock:
                                    self.packets += 1
                                    self.total_bytes += pkt.packet_length
                                for inf_flow in injected_builder.process_packet(pkt):
                                    flow_idx += 1
                                    inf_features = inf_flow.to_features()
                                    pred, conf = engine.predict_features(inf_features)
                                    rule_matches = self.rule_engine.evaluate_flow(inf_flow)
                                    rule_ids = [r.rule_id for r in rule_matches]
                                    rule_alert = len(rule_matches) > 0
                                    rf_alert = bool(pred == 1 and conf >= RESEARCH_THRESHOLD)
                                    is_alert = rf_alert or rule_alert
                                    detection_src = "HYBRID" if (rf_alert and rule_alert) else ("RULE" if rule_alert else ("RF" if rf_alert else "NONE"))

                                    obs = FlowObservation(
                                        timestamp=datetime.now(timezone.utc).isoformat(),
                                        flow_id=flow_idx,
                                        src_endpoint=f"{inf_flow.source_first_ip}:{inf_flow.source_first_port}",
                                        dst_endpoint=f"{inf_flow.dest_first_ip}:{inf_flow.dest_first_port}",
                                        protocol="TCP",
                                        packet_count=inf_flow.packet_count,
                                        duration_ms=round(inf_flow.duration_ms, 2),
                                        attack_score=round(conf, 4),
                                        prediction_class=pred,
                                        prediction_label="ATTACK" if pred == 1 else "BENIGN",
                                        is_alert=is_alert,
                                        ground_truth="SIMULATED ATTACK",
                                        features=inf_features,
                                        mode="sample",
                                        is_simulated=True,
                                        rule_triggered=rule_alert,
                                        rule_matches=rule_ids,
                                        detection_source=detection_src,
                                    )
                                    self._on_flow(obs)
                                    if obs.is_alert:
                                        has_high = any(r.severity == "HIGH" for r in rule_matches)
                                        lvl = "HIGH" if (conf >= 0.85 or has_high) else ("MEDIUM" if (conf >= 0.65 or any(r.severity == "MEDIUM" for r in rule_matches)) else "LOW")
                                        self._on_alert(
                                             AlertEvent(
                                                 timestamp=obs.timestamp,
                                                 flow_id=flow_idx,
                                                 alert_level=lvl,
                                                 confidence=round(conf, 4),
                                                 src_endpoint=obs.src_endpoint,
                                                 dst_endpoint=obs.dst_endpoint,
                                                 protocol="TCP",
                                                 packet_count=inf_flow.packet_count,
                                                 duration_ms=round(inf_flow.duration_ms, 2),
                                                 details={k: round(v, 4) for k, v in inf_features.items()},
                                                 ground_truth="SIMULATED ATTACK",
                                                 mode="sample",
                                                 rule_triggered=rule_alert,
                                                 rule_matches=rule_ids,
                                                 detection_source=detection_src,
                                             )
                                         )
                        except queue.Empty:
                            break

                    flow_idx += 1
                    raw_features = item.get("features", {})
                    src_ep = item.get("src_endpoint", "172.16.0.1:49152")
                    dst_ep = item.get("dst_endpoint", "192.168.10.50:80")
                    bench = getattr(self, "benchmark", "cicids2017")
                    expected = R10_FEATURES if bench in ("unified", "cicids2017", "cse2018") else R4_FEATURES
                    valid_features = None
                    if isinstance(raw_features, dict) and all(f in raw_features and raw_features[f] is not None for f in expected):
                        valid_features = {k: float(raw_features[k]) for k in expected}

                    session_key = f"{src_ep}->{dst_ep}"
                    eng_mode = self.detection_engine if self.detection_engine in ("hybrid", "ml_only", "rules_only") else "hybrid"
                    use_ml = eng_mode in ("hybrid", "ml_only")
                    use_rules = eng_mode in ("hybrid", "rules_only")
                    rf_score = None
                    xgb_score = None
                    lstm_score = None
                    fusion_score = None
                    inf_source = "RULE" if not use_ml else "XGBOOST"
                    obs_contract = "R10" if bench in ("unified", "cicids2017", "cse2018", "cse2018_temporal") else "R4"
                    obs_model_name: str | None = None

                    if not use_ml:
                        pred, score = 0, 0.0
                    elif self.inference_service is not None and valid_features is not None:
                        inf_res = self.inference_service.infer(
                            features=valid_features,
                            session_key=session_key,
                            benchmark=bench,
                            threshold=RESEARCH_THRESHOLD,
                            primary_detector="xgboost",
                        )
                        pred = inf_res.prediction
                        score = float(inf_res.attack_score)
                        rf_score = float(inf_res.rf_score) if inf_res.rf_score is not None else None
                        xgb_score = float(inf_res.xgb_score) if inf_res.xgb_score is not None else score
                        lstm_score = float(inf_res.lstm_score) if inf_res.lstm_score is not None else None
                        fusion_score = float(inf_res.fusion_score) if inf_res.fusion_score is not None else None
                        inf_source = "XGBOOST" if "XGB" in inf_res.inference_source else inf_res.inference_source
                        obs_model_name = getattr(inf_res, "xgb_model_id", None) or f"xgboost_{bench}.json"
                    else:
                        pred, score = engine.predict_features(raw_features)
                        rf_score = score
                        xgb_score = score
                        obs_model_name = getattr(engine, "model_id", None) or f"rf_{bench}"

                    if use_rules:
                        rule_matches = self.rule_engine.evaluate_features(
                            raw_features,
                            endpoints={"src_ip": src_ep.split(":")[0], "dst_ip": dst_ep.split(":")[0]},
                        )
                    else:
                        rule_matches = []
                    rule_ids = [r.rule_id for r in rule_matches]
                    rule_alert = len(rule_matches) > 0
                    model_alert = bool(use_ml and pred == 1 and score >= RESEARCH_THRESHOLD)
                    is_alert = model_alert or rule_alert
                    detection_src = "HYBRID" if (model_alert and rule_alert) else ("RULE" if rule_alert else (inf_source if model_alert else "NONE"))
                    gt = item.get("ground_truth", "UNKNOWN")

                    # Advisory DQN response policy and deterministic safety gate evaluation
                    dqn_action_str: str | None = None
                    enforced_action_str: str | None = None
                    override_applied = False
                    override_reason: str | None = None
                    causal_state_list: list[float] | None = None

                    if self.policy is not None and self.safety_gate is not None and self.state_builder is not None:
                        try:
                            import torch
                            bytes_per_s = float(raw_features.get("flow_bytes_per_s", 0.0))
                            state_vec = self.state_builder.build_state(attack_score=score, flow_bytes_per_s=bytes_per_s)
                            causal_state_list = [round(float(x), 4) for x in state_vec.tolist()]
                            with torch.no_grad():
                                q_vals = self.policy(torch.from_numpy(state_vec).float().unsqueeze(0))
                                proposed_idx = int(torch.argmax(q_vals, dim=-1).item())
                                proposed_action = Action(proposed_idx)
                            dqn_action_str = proposed_action.name

                            enforced_action, override_applied, override_reason = self.safety_gate.enforce_safety(
                                step=flow_idx,
                                flow_id=f"flow_{flow_idx}",
                                host_id=src_ep.split(":")[0],
                                proposed_action=proposed_action,
                            )
                            enforced_action_str = enforced_action.name
                            rem_cool = self.safety_gate.get_remaining_cooldown(src_ep.split(":")[0], flow_idx)
                            self.state_builder.update_history(
                                attack_score=score,
                                enforced_action=enforced_action,
                                cooldown_remaining=rem_cool,
                            )
                        except Exception as exc:
                            logger.debug("DQN evaluation bypassed in dataset stream: %s", exc)

                    obs = FlowObservation(
                        timestamp=datetime.now(timezone.utc).isoformat(),
                        flow_id=flow_idx,
                        src_endpoint=src_ep,
                        dst_endpoint=dst_ep,
                        protocol=item.get("protocol", "TCP"),
                        packet_count=item.get("packet_count", 10),
                        duration_ms=round(float(item.get("duration_ms", 1000.0)), 2),
                        attack_score=round(score, 4),
                        prediction_class=pred,
                        prediction_label="ATTACK" if pred == 1 else "BENIGN",
                        is_alert=is_alert,
                        ground_truth=gt,
                        features=valid_features,
                        mode="dataset",
                        is_simulated=False,
                        rule_triggered=rule_alert,
                        rule_matches=rule_ids,
                        detection_source=detection_src,
                        rf_score=round(rf_score, 4) if rf_score is not None else None,
                        xgb_score=round(xgb_score, 4) if xgb_score is not None else None,
                        lstm_score=round(lstm_score, 4) if lstm_score is not None else None,
                        fusion_score=round(fusion_score, 4) if fusion_score is not None else None,
                        dqn_action=dqn_action_str,
                        enforced_action=enforced_action_str,
                        safety_override=override_applied,
                        override_reason=override_reason,
                        causal_state=causal_state_list,
                        detection_engine=eng_mode,
                        benchmark=bench,
                        feature_contract=obs_contract,
                        model_name=obs_model_name,
                    )

                    with self._lock:
                        self.packets += obs.packet_count
                        self.total_bytes += int(
                            item["features"].get("flow_bytes_per_s", 100.0)
                            * max(obs.duration_ms / 1000.0, 0.001)
                        )

                    self._on_flow(obs)

                    if is_alert:
                        has_high = any(r.severity == "HIGH" for r in rule_matches)
                        lvl = "HIGH" if (score >= 0.85 or has_high) else ("MEDIUM" if (score >= 0.65 or any(r.severity == "MEDIUM" for r in rule_matches)) else "LOW")
                        alert = AlertEvent(
                            timestamp=obs.timestamp,
                            flow_id=flow_idx,
                            alert_level=lvl,
                            confidence=round(score, 4),
                            src_endpoint=obs.src_endpoint,
                            dst_endpoint=obs.dst_endpoint,
                            protocol=obs.protocol,
                            packet_count=obs.packet_count,
                            duration_ms=obs.duration_ms,
                            details={k: round(v, 4) for k, v in item["features"].items()},
                            ground_truth=gt,
                            mode="dataset",
                            rule_triggered=rule_alert,
                            rule_matches=rule_ids,
                            detection_source=detection_src,
                            rf_score=obs.rf_score,
                            lstm_score=obs.lstm_score,
                            fusion_score=obs.fusion_score,
                            dqn_action=dqn_action_str,
                            enforced_action=enforced_action_str,
                            safety_override=override_applied,
                            override_reason=override_reason,
                        )
                        self._on_alert(alert)

                    if self._stop_event.wait(delay):
                        return

                if not loop:
                    break
        except Exception as exc:
            with self._lock:
                if not self._stop_event.is_set():
                    self.error = str(exc)
                    self.status = "error"
        finally:
            with self._lock:
                self._t_end = time.time()
                self._packet_queue = None
                if self.status == "running":
                    self.status = "error" if self.error else "stopped"

    def _merge_packets(self, packet_queue: "queue.Queue[Any]") -> Generator[PacketInfo, None, None]:
        """Merge captured and injected packets into one ordered stream for the monitor.

        Both sources enqueue into ``packet_queue``; this single consumer guarantees
        the FlowBuilder state is only ever touched from the monitor thread.
        In streaming mode, periodically sweeps half-open/idle flows during quiet intervals.
        """
        last_sweep = time.monotonic()
        while not self._stop_event.is_set():
            try:
                item = packet_queue.get(timeout=0.1)
            except queue.Empty:
                if self.streaming_snapshots and (time.monotonic() - last_sweep) >= 0.5:
                    last_sweep = time.monotonic()
                    mon = getattr(self, "_monitor", None)
                    if mon is not None:
                        try:
                            mon.sweep_idle_flows(mode=self.mode or "live")
                        except Exception:
                            pass
                continue
            if item is _CAPTURE_DONE:
                # Capture source exhausted (single-pass sample stream): flush queued packets, then stop.
                while not self._stop_event.is_set():
                    try:
                        pending = packet_queue.get_nowait()
                    except queue.Empty:
                        break
                    if pending is not _CAPTURE_DONE:
                        yield pending
                return
            yield item

    def _count_packets(self, packet_iter: Generator[PacketInfo, None, None]) -> Generator[PacketInfo, None, None]:
        proto_names = {6: "TCP", 17: "UDP", 1: "ICMP"}
        last_ip_refresh = time.monotonic()
        local_addrs = {"127.0.0.1", "::1", self._host_ip}
        try:
            for pkt in packet_iter:
                if self._stop_event.is_set():
                    break
                if (time.monotonic() - last_ip_refresh) >= 5.0:
                    last_ip_refresh = time.monotonic()
                    self._host_ip = _detect_local_ipv4()
                    local_addrs = {"127.0.0.1", "::1", self._host_ip}
                src = getattr(pkt, "src_ip", getattr(pkt, "source_ip", ""))
                dst = getattr(pkt, "dst_ip", getattr(pkt, "dest_ip", ""))
                src_port = int(getattr(pkt, "src_port", 0) or 0)
                dst_port = int(getattr(pkt, "dst_port", 0) or 0)
                cap_iface = getattr(pkt, "capture_iface", "") or (
                    self.interface if (self.mode == "live" and self.interface and self.interface != "any") else ""
                )
                pkt_prov = classify_capture_provenance(
                    mode=self.mode or "live",
                    capture_iface=cap_iface,
                    src_ip=src,
                    dst_ip=dst,
                    is_simulated=(self.mode in ("sample", "isolated_lab", "dataset")),
                    local_host_ips=local_addrs,
                )

                # In live mode, filter out local browser<->dashboard self-polling on server port
                # while still capturing external hosts connecting to this machine on any port.
                if self.mode == "live" and self._server_port > 0:
                    if (
                        src in local_addrs
                        and dst in local_addrs
                        and (src_port == self._server_port or dst_port == self._server_port)
                    ):
                        continue

                # Active firewall filtering: drop packet if source IP is blocked
                if not self.firewall_manager.filter_packet(src, dst, pkt.packet_length):
                    continue

                flags = []
                if getattr(pkt, "syn", False):
                    flags.append("SYN")
                if getattr(pkt, "ack", False):
                    flags.append("ACK")
                if getattr(pkt, "psh", False):
                    flags.append("PSH")
                if getattr(pkt, "fin", False):
                    flags.append("FIN")
                if getattr(pkt, "rst", False):
                    flags.append("RST")
                if getattr(pkt, "urg", False):
                    flags.append("URG")
                proto_num = int(getattr(pkt, "protocol", 0) or 0)
                proto_str = proto_names.get(proto_num, f"IP({proto_num})")

                with self._lock:
                    self.packets += 1
                    self.total_bytes += pkt.packet_length
                    self.provenance_packets[pkt_prov] = self.provenance_packets.get(pkt_prov, 0) + 1
                    self._packet_seq += 1
                    ts_iso = (
                        datetime.fromtimestamp(pkt.timestamp, tz=timezone.utc).isoformat()
                        if pkt.timestamp > 0
                        else datetime.now(timezone.utc).isoformat()
                    )
                    self.recent_packets.append({
                        "seq": self._packet_seq,
                        "timestamp": ts_iso,
                        "src_ip": src,
                        "dst_ip": dst,
                        "src_endpoint": f"{src}:{src_port}",
                        "dst_endpoint": f"{dst}:{dst_port}",
                        "protocol": proto_str,
                        "flags": ",".join(flags) if flags else ("-" if proto_num != 6 else "NONE"),
                        "length": int(pkt.packet_length),
                        "capture_iface": cap_iface,
                        "capture_provenance": pkt_prov,
                    })
                self._notify_update(throttle_s=0.5)
                yield pkt
        except (OSError, ValueError):
            # Raw-socket teardown on stop() may raise from a closed descriptor; treat as a clean stop.
            if not self._stop_event.is_set():
                raise

    def _paced_pcap_stream(
        self,
        pcap_path: Path,
        pace_speed: float,
        loop: bool,
        max_packets: int | None,
    ) -> Generator[PacketInfo, None, None]:
        """Yield PCAP packets at their original inter-packet pacing (restamped to wall-clock time).

        This plays recorded traffic through the exact same live pipeline in
        real time; it is a sample stream, not a live network capture.
        """
        packets = list(PcapReader(pcap_path).read_packets())
        if not packets:
            return
        speed = pace_speed if pace_speed and pace_speed > 0 else 1.0
        emitted = 0
        pass_idx = 0
        first_ts = packets[0].timestamp
        while not self._stop_event.is_set():
            prev_ts: float | None = None
            pass_wall_start = time.time()
            port_shift = (pass_idx * 100) % 20000
            for pkt in packets:
                if self._stop_event.is_set():
                    return
                if max_packets and emitted >= max_packets:
                    return
                if prev_ts is not None:
                    max_gap = 0.05 if speed >= 10.0 else (0.2 if speed >= 3.0 else 0.5)
                    delay = min(max(pkt.timestamp - prev_ts, 0.0) / speed, max_gap)
                    if delay > 0 and self._stop_event.wait(delay):
                        return
                prev_ts = pkt.timestamp
                emitted += 1
                # Preserve exact original inter-packet deltas for faithful R10 duration/rate parity,
                # and rotate ephemeral ports across loop passes so loops never merge into one giant flow.
                exact_ts = pass_wall_start + max(0.0, pkt.timestamp - first_ts)
                src_p = pkt.src_port
                dst_p = pkt.dst_port
                if pass_idx > 0:
                    if src_p >= 10000:
                        src_p = 10000 + ((src_p - 10000 + port_shift) % 50000)
                    if dst_p >= 10000:
                        dst_p = 10000 + ((dst_p - 10000 + port_shift) % 50000)
                yield replace(pkt, timestamp=exact_ts, src_port=src_p, dst_port=dst_p)
            if not loop:
                return
            pass_idx += 1
            if self._stop_event.wait(1.0):
                return

    def _injection_worker(
        self, packets: list[PacketInfo], speed: float, packet_queue: "queue.Queue[Any] | None"
    ) -> None:
        """Pace scenario packets into the merge queue, restamped to wall-clock time.

        Restamping preserves inter-packet deltas, so the resulting flow features
        (and therefore the frozen model's scores) match the calibrated values.
        """
        prev_ts: float | None = None
        sent = 0
        try:
            for pkt in packets:
                if self._stop_event.is_set() or packet_queue is None:
                    break
                if prev_ts is not None:
                    delay = (pkt.timestamp - prev_ts) / speed
                    if delay > 0 and self._stop_event.wait(delay):
                        break
                prev_ts = pkt.timestamp
                packet_queue.put(replace(pkt, timestamp=time.time()))
                sent += 1
                with self._lock:
                    if self.injection is not None:
                        self.injection["packets_sent"] = sent
        finally:
            with self._lock:
                if self.injection is not None:
                    self.injection["active"] = False
                    self.injection["packets_sent"] = sent
                    self.injection["finished_at"] = datetime.now(timezone.utc).isoformat()

    def _on_flow(self, observation: FlowObservation) -> None:
        with self._lock:
            src_ip_only = observation.source_ip or observation.src_endpoint.split(":")[0]
            dst_ip_only = observation.dst_endpoint.split(":")[0]
            cap_if = observation.capture_iface or (
                self.interface if (self.mode == "live" and self.interface and self.interface != "any") else ""
            )
            flow_prov = classify_capture_provenance(
                mode=self.mode or observation.mode,
                capture_iface=cap_if,
                src_ip=src_ip_only,
                dst_ip=dst_ip_only,
                is_simulated=(observation.is_simulated or self.mode in ("sample", "isolated_lab", "dataset")),
                local_host_ips={"127.0.0.1", "::1", self._host_ip},
            )
            observation.source_ip = src_ip_only
            observation.capture_iface = cap_if
            observation.capture_provenance = flow_prov
            obs_dict = asdict(observation)
            conn_id = int(getattr(observation, "connection_id", 0) or 0)
            is_threat = bool(
                observation.prediction_class == 1
                or observation.rule_triggered
                or observation.is_alert
                or observation.prediction_label == "ATTACK"
            )
            is_ml_attack = bool(observation.prediction_class == 1 or observation.prediction_label == "ATTACK")
            existing_obs = self._flow_by_conn_id.get(conn_id) if conn_id > 0 else None

            if existing_obs is None:
                self.flow_count += 1
                self.provenance_flows[flow_prov] = self.provenance_flows.get(flow_prov, 0) + 1
                self.flows.append(obs_dict)
                target_dict = obs_dict
                if conn_id > 0:
                    self._flow_by_conn_id[conn_id] = target_dict
                if is_threat:
                    self.threat_count += 1
                    if conn_id > 0:
                        self._threat_conn_ids.add(conn_id)
                    self.attack_flows.append(target_dict)
                    if is_ml_attack:
                        self.ml_attack_flows.append(target_dict)
                else:
                    self.benign_count += 1
                    if conn_id > 0:
                        self._benign_conn_ids.add(conn_id)
            else:
                # Reconcile lifecycle update (FAST_PATH/MID_FLOW -> COMPLETED) on the same connection
                preserved_inc_id = existing_obs.get("incident_id")
                if conn_id in self._threat_conn_ids and not is_threat:
                    obs_dict["rule_triggered"] = bool(existing_obs.get("rule_triggered"))
                    obs_dict["rule_matches"] = list(existing_obs.get("rule_matches") or [])
                    obs_dict["rule_details"] = list(existing_obs.get("rule_details") or [])
                    obs_dict["is_alert"] = bool(existing_obs.get("is_alert"))
                    obs_dict["prediction_class"] = existing_obs.get("prediction_class", 0)
                    obs_dict["prediction_label"] = existing_obs.get("prediction_label", "BENIGN")
                    obs_dict["detection_source"] = existing_obs.get("detection_source", "RULE")
                    obs_dict["hybrid_threat_score"] = max(
                        float(existing_obs.get("hybrid_threat_score") or 0.0),
                        float(obs_dict.get("hybrid_threat_score") or 0.0),
                    )
                    if existing_obs.get("dqn_action"):
                        obs_dict["dqn_action"] = existing_obs.get("dqn_action")
                    if existing_obs.get("enforced_action"):
                        obs_dict["enforced_action"] = existing_obs.get("enforced_action")
                        obs_dict["safety_override"] = existing_obs.get("safety_override", False)
                        obs_dict["override_reason"] = existing_obs.get("override_reason")
                existing_obs.update(obs_dict)
                if preserved_inc_id is not None and existing_obs.get("incident_id") is None:
                    existing_obs["incident_id"] = preserved_inc_id
                target_dict = existing_obs
                if is_threat and conn_id not in self._threat_conn_ids:
                    self._threat_conn_ids.add(conn_id)
                    self.threat_count += 1
                    if conn_id in self._benign_conn_ids:
                        self._benign_conn_ids.discard(conn_id)
                        self.benign_count = max(0, self.benign_count - 1)
                    self.attack_flows.append(target_dict)
                    if is_ml_attack:
                        self.ml_attack_flows.append(target_dict)

            self._correlate_port_scan_incident_locked(
                observation=observation,
                target_dict=target_dict,
                src_ip=src_ip_only,
                dst_ip=dst_ip_only,
                is_threat=is_threat,
            )
            if observation.fusion_score is not None or observation.detection_source == "RF+LSTM_FUSION":
                self.fusion_evaluations += 1
            else:
                self.rf_evaluations += 1
            if observation.dqn_action is not None:
                self.dqn_evaluations += 1
            if observation.safety_override:
                self.safety_overrides += 1

            score = observation.attack_score
            if score >= 0.85:
                self.score_bands["high"] += 1
            elif score >= 0.65:
                self.score_bands["medium"] += 1
            elif score >= 0.50:
                self.score_bands["low"] += 1
            else:
                self.score_bands["benign"] += 1

            # Ground-truth label from dataset/capture source — used for evaluation metrics only.
            # This is NOT a model prediction. The detector outputs binary BENIGN/ATTACK only.
            gt = observation.ground_truth or "UNKNOWN"
            self.traffic_types[gt] = self.traffic_types.get(gt, 0) + 1

            if gt not in ("UNKNOWN", "SIMULATED ATTACK", None):
                is_gt_attack = str(gt).strip().upper() != "BENIGN"
                is_pred_attack = (observation.prediction_class == 1)
                if is_gt_attack and is_pred_attack:
                    self.tp += 1
                elif not is_gt_attack and not is_pred_attack:
                    self.tn += 1
                elif not is_gt_attack and is_pred_attack:
                    self.fp += 1
                elif is_gt_attack and not is_pred_attack:
                    self.fn += 1

            # Latency profiling
            if hasattr(observation, "stage_latencies_ms") and observation.stage_latencies_ms:
                for k, v in observation.stage_latencies_ms.items():
                    if k in self.latency_samples:
                        self.latency_samples[k].append(v)

            # Record event in timeline
            eng_mode = getattr(self, "detection_engine", "hybrid")
            event_type = "FUSION_EVALUATED" if observation.fusion_score is not None else ("ALERT_GENERATED" if observation.is_alert else "FLOW_COMPLETED")
            eval_src = (
                "RULE_ENGINE"
                if eng_mode == "rules_only"
                else (
                    "XGBOOST"
                    if getattr(observation, "xgb_score", None) is not None or "XGB" in str(observation.detection_source)
                    else ("RF+LSTM_FUSION" if observation.fusion_score is not None else "XGBOOST")
                )
            )
            msg = (
                f"Flow #{observation.flow_id} [{observation.protocol}] {observation.src_endpoint}->{observation.dst_endpoint}: "
                f"{observation.prediction_label} ({observation.attack_score:.3f}) via {observation.detection_source if observation.detection_source != 'NONE' else eval_src}"
            )
            if observation.fusion_score is not None:
                msg += f" [Fusion α=0.5: RF={observation.rf_score:.3f}, LSTM={observation.lstm_score:.3f}, Fusion={observation.fusion_score:.3f}]"
            if observation.rule_triggered:
                msg += f" [Rules: {', '.join(observation.rule_matches)}]"
            self.events.append({
                "timestamp": observation.timestamp,
                "type": event_type,
                "message": msg,
                "source": "RF+LSTM_FUSION" if observation.fusion_score is not None else (observation.detection_source or "XGBOOST"),
                "flow_id": observation.flow_id,
                "is_alert": observation.is_alert,
                "attack_score": observation.attack_score,
                "xgb_score": getattr(observation, "xgb_score", observation.attack_score),
                "rf_score": observation.rf_score,
                "lstm_score": observation.lstm_score,
                "fusion_score": observation.fusion_score,
            })
            if observation.dqn_action:
                self.events.append({
                    "timestamp": observation.timestamp,
                    "type": "DQN_RECOMMENDED",
                    "message": (
                        f"DQN proposed {observation.dqn_action} -> Safety gate enforced {observation.enforced_action}"
                        + (f" ({observation.override_reason})" if observation.safety_override else " (Approved)")
                    ),
                    "source": "RESPONSE_POLICY",
                    "flow_id": observation.flow_id,
                })

            # Auto-compute sub-millisecond Native XGBoost TreeSHAP in real time for threats (and initial flows)
            # Disabled strictly in rules_only mode so no XGBoost inference or TreeSHAP executes.
            auto_exp: dict[str, Any] | None = None
            eng_mode = getattr(self, "detection_engine", "hybrid")
            if (
                eng_mode != "rules_only"
                and getattr(observation, "detection_engine", eng_mode) != "rules_only"
                and self.inference_service is not None
                and observation.features
                and (observation.is_alert or self.latest_explanation is None)
            ):
                try:
                    bench = str(getattr(observation, "benchmark", None) or getattr(self, "benchmark", "unified"))
                    obs_contract = str(getattr(observation, "feature_contract", "") or "")
                    exp_bench = "live_ctx_v1" if (bench == "live_ctx_v1" or obs_contract == "LIVE_CTX_V1") else bench
                    exp_contract = obs_contract or ("LIVE_CTX_V1" if exp_bench == "live_ctx_v1" else ("R4" if "unsw" in exp_bench.lower() else "R10"))
                    raw_exp = self.inference_service.explain_xgb_flow(observation.features, benchmark=exp_bench)
                    auto_exp = {
                        "status": "ok",
                        "explanation_available": True,
                        "flow_id": observation.flow_id,
                        "benchmark": exp_bench,
                        "feature_contract": exp_contract,
                        "detection_engine": getattr(observation, "detection_engine", eng_mode),
                        "model_used": getattr(observation, "model_name", None) or f"xgboost_{exp_bench}.json",
                        "explainer_model": raw_exp.get("explainer_model", f"TreeSHAP ({exp_bench.upper()})"),
                        "explain_latency_ms": raw_exp.get("explain_latency_ms"),
                        "attack_score": observation.attack_score,
                        "hybrid_threat_score": observation.hybrid_threat_score,
                        "xgb_score": observation.xgb_score,
                        "rf_score": observation.rf_score,
                        "prediction_label": observation.prediction_label,
                        "detection_source": observation.detection_source,
                        "flow_stage": observation.flow_stage,
                        "confirmation_state": observation.confirmation_state,
                        "causal_state": observation.causal_state,
                        "dqn_q_values": observation.dqn_q_values,
                        "dqn_action": observation.dqn_action or "ALLOW",
                        "enforced_action": observation.enforced_action or "ALLOW",
                        "safety_override": observation.safety_override,
                        "override_reason": observation.override_reason,
                        "rule_matches": list(observation.rule_matches),
                        "src_endpoint": observation.src_endpoint,
                        "dst_endpoint": observation.dst_endpoint,
                        "base_value": raw_exp.get("base_value", 0.5),
                        "top_features": raw_exp.get("features", []),
                        "attributions": raw_exp.get("attributions", []),
                    }
                    self.latest_explanation = auto_exp
                    if len(self._explanation_cache) >= 200:
                        self._explanation_cache.pop(next(iter(self._explanation_cache)))
                    self._explanation_cache[observation.flow_id] = auto_exp
                except Exception as exc:
                    logger.debug("Auto Native TreeSHAP skipped on flow #%d: %s", observation.flow_id, exc)

            # Append 9-stage audit provenance record for live captures (advisory-only; zero firewall mutations)
            if self.mode == "live":
                try:
                    audit_dir = REPO_ROOT / "results" / "audits"
                    audit_dir.mkdir(parents=True, exist_ok=True)
                    obs_bench = str(getattr(observation, "benchmark", None) or getattr(self, "benchmark", "unified"))
                    obs_contract = str(
                        getattr(observation, "feature_contract", None)
                        or ("LIVE_CTX_V1" if obs_bench == "live_ctx_v1" else ("R4" if "unsw" in obs_bench.lower() else "R10"))
                    )
                    is_live_ctx = (obs_contract == "LIVE_CTX_V1")
                    ordered_r10 = (
                        {f: observation.features.get(f) for f in R10_FEATURES}
                        if observation.features
                        else None
                    )
                    audit_entry = {
                        "timestamp": observation.timestamp,
                        "flow_id": observation.flow_id,
                        "flow_stage": observation.flow_stage,
                        "capture_provenance": observation.capture_provenance,
                        "capture_iface": observation.capture_iface,
                        "source_ip": observation.source_ip,
                        "src_endpoint": observation.src_endpoint,
                        "dst_endpoint": observation.dst_endpoint,
                        "protocol": observation.protocol,
                        "packet_count": observation.packet_count,
                        "duration_ms": observation.duration_ms,
                        "feature_contract": obs_contract,
                        "r10_feature_order": list(R10_FEATURES),
                        "r10_features": ordered_r10,
                        "live_ctx_features": dict(observation.features) if is_live_ctx else None,
                        "benchmark": obs_bench,
                        "detection_engine": getattr(observation, "detection_engine", eng_mode),
                        "xgb_model_artifact": (
                            None
                            if getattr(observation, "detection_engine", eng_mode) == "rules_only"
                            else (
                                "models/live_ctx_v1/xgboost_live_ctx_v1.json"
                                if is_live_ctx
                                else f"models/xgboost/xgboost_{obs_bench}.json"
                            )
                        ),
                        "xgb_score": observation.xgb_score,
                        "rf_score": observation.rf_score,
                        "r10_xgb_score": getattr(observation, "r10_xgb_score", None),
                        "live_ctx_xgb_score": getattr(observation, "live_ctx_xgb_score", None),
                        "rule_matches": list(observation.rule_matches),
                        "detection_source": observation.detection_source,
                        "verdict": observation.prediction_label if not observation.is_alert else "ATTACK",
                        "treeshap": {
                            "explainer_model": auto_exp.get("explainer_model"),
                            "base_value": auto_exp.get("base_value"),
                            "top_features": auto_exp.get("top_features", [])[:5],
                        } if auto_exp else None,
                        "causal_state_6d": observation.causal_state,
                        "dqn_checkpoint": "models/dqn/dqn_4action_best.pt",
                        "dqn_q_values": observation.dqn_q_values,
                        "dqn_action": observation.dqn_action,
                        "safety_gate_decision": observation.enforced_action,
                        "safety_override": observation.safety_override,
                        "override_reason": observation.override_reason,
                        "execution_mode": "ADVISORY_ONLY",
                        "kernel_mutations": 0,
                    }
                    with open(audit_dir / "live_physical_validation.jsonl", "a", encoding="utf-8") as af:
                        af.write(json.dumps(audit_entry) + "\n")
                except Exception as audit_exc:
                    logger.debug("Live validation JSONL write skipped: %s", audit_exc)

            if observation.enforced_action == "ISOLATE" and self.mode == "isolated_lab":
                src_ip = observation.src_endpoint.split(":")[0]
                is_safe, _ = self.firewall_manager.validate_target_safety(src_ip)
                if is_safe and not self.firewall_manager.is_source_blocked(src_ip):
                    self.firewall_manager.enforcement_enabled = True
                    rule = self.firewall_manager.install_rule(
                        source_ip=src_ip,
                        action=Action.ISOLATE,
                        ttl_seconds=30.0,
                    )
                    self.events.append({
                        "timestamp": datetime.now(timezone.utc).isoformat(),
                        "type": "FIREWALL_BLOCKED",
                        "message": f"🚨 FIREWALL ENFORCED: Blocked attacker IP {src_ip} [Rule #{rule.rule_id}] (TTL: {rule.ttl_seconds}s)",
                        "source": "LAB_FIREWALL",
                        "rule_id": rule.rule_id,
                        "source_ip": src_ip,
                        "status": "BLOCKED",
                    })
        # Push attacks immediately (0ms); pace benign flow updates cleanly at ~2 Hz
        self._notify_update(throttle_s=0.0 if observation.is_alert else 0.5)

    def _correlate_port_scan_incident_locked(
        self,
        *,
        observation: FlowObservation,
        target_dict: dict[str, Any],
        src_ip: str,
        dst_ip: str,
        is_threat: bool,
    ) -> None:
        """Correlate related port-scan flows for (src_ip, dst_ip) into one live Port Scan incident."""
        try:
            dst_port = int(str(observation.dst_endpoint).rsplit(":", 1)[-1])
        except (ValueError, IndexError):
            dst_port = 0

        is_port_scan_rule = any(
            rid in ("RULE-PORT-SCAN-MULTI-FLOW", "RULE-PORT-SCAN")
            for rid in observation.rule_matches
        )
        pair_stats: dict[str, Any] | None = None
        if hasattr(self.rule_engine, "port_scan_correlator"):
            pair_stats = self.rule_engine.port_scan_correlator.get_pair_stats(src_ip, dst_ip)

        inc_key = (src_ip, dst_ip, "Port Scan")
        existing_inc = self._incident_by_key.get(inc_key)

        is_scan_probe_shape = (
            observation.protocol == "TCP"
            and pair_stats is not None
            and pair_stats.get("alert_emitted")
            and (
                is_threat
                or observation.packet_count <= 3
                or bool(observation.features and observation.features.get("rst_count", 0.0) > 0)
            )
        )
        if not is_port_scan_rule and not (existing_inc is not None and is_scan_probe_shape):
            return

        conf_val = round(
            float(
                observation.hybrid_threat_score
                if observation.hybrid_threat_score is not None
                else observation.attack_score
            ),
            4,
        )
        rule_desc = ""
        for rd in getattr(observation, "rule_details", ()) or ():
            if rd.get("rule_id") in ("RULE-PORT-SCAN-MULTI-FLOW", "RULE-PORT-SCAN"):
                rule_desc = str(rd.get("description") or "")
                break

        if existing_inc is None:
            self._next_incident_id += 1
            ports_set: set[int] = set(pair_stats.get("probed_ports", []) if pair_stats else [])
            if dst_port > 0:
                ports_set.add(dst_port)
            sorted_ports = sorted(ports_set)
            unique_cnt = max(
                len(sorted_ports),
                int(pair_stats["unique_ports_count"]) if pair_stats else 0,
            )
            default_expl = (
                rule_desc
                or f"Multi-flow TCP port scan detected: {src_ip} probed {unique_cnt} distinct destination ports on {dst_ip}."
            )
            inc = {
                "incident_id": self._next_incident_id,
                "source_ip": src_ip,
                "target_ip": dst_ip,
                "detection_type": "Port Scan",
                "status": "ACTIVE",
                "ports_set": ports_set,
                "unique_ports_count": unique_cnt,
                "ports_preview": sorted_ports[:20],
                "linked_flow_ids": [observation.flow_id],
                "linked_conn_keys": {int(getattr(observation, "connection_id", 0) or 0) or observation.flow_id},
                "representative_flow_id": observation.flow_id,
                "confidence": conf_val,
                "detection_source": observation.detection_source if observation.detection_source != "NONE" else "RULE",
                "explanation": default_expl,
                "first_seen": observation.timestamp,
                "last_seen": observation.timestamp,
                "dqn_action": observation.dqn_action or "ALLOW",
                "enforced_action": observation.enforced_action or "ALLOW",
                "safety_override": bool(observation.safety_override),
                "override_reason": observation.override_reason,
            }
            self.incidents.append(inc)
            self._incident_by_key[inc_key] = inc
            target_dict["incident_id"] = inc["incident_id"]
            self.events.append({
                "timestamp": observation.timestamp,
                "type": "INCIDENT_CREATED",
                "message": f"Incident #{inc['incident_id']} [Port Scan] {src_ip} -> {dst_ip} ({unique_cnt} ports observed)",
                "source": inc["detection_source"],
                "flow_id": observation.flow_id,
            })
        else:
            if pair_stats and pair_stats.get("probed_ports"):
                existing_inc["ports_set"].update(pair_stats["probed_ports"])
            if dst_port > 0:
                existing_inc["ports_set"].add(dst_port)
            sorted_ports = sorted(existing_inc["ports_set"])
            unique_cnt = max(
                len(sorted_ports),
                int(pair_stats["unique_ports_count"]) if pair_stats else 0,
            )
            existing_inc["unique_ports_count"] = unique_cnt
            existing_inc["ports_preview"] = sorted_ports[:20]
            conn_key = int(getattr(observation, "connection_id", 0) or 0) or observation.flow_id
            if conn_key not in existing_inc["linked_conn_keys"]:
                existing_inc["linked_conn_keys"].add(conn_key)
                existing_inc["linked_flow_ids"].append(observation.flow_id)
            if is_port_scan_rule or existing_inc["representative_flow_id"] is None:
                existing_inc["representative_flow_id"] = observation.flow_id
            existing_inc["confidence"] = max(float(existing_inc["confidence"]), conf_val)
            existing_inc["last_seen"] = observation.timestamp
            if observation.detection_source not in ("NONE", None) and is_port_scan_rule:
                existing_inc["detection_source"] = observation.detection_source
            if observation.dqn_action:
                existing_inc["dqn_action"] = observation.dqn_action
            if observation.enforced_action:
                existing_inc["enforced_action"] = observation.enforced_action
                existing_inc["safety_override"] = bool(observation.safety_override)
                existing_inc["override_reason"] = observation.override_reason
            win_s = pair_stats.get("window_seconds", 60) if pair_stats else 60
            existing_inc["explanation"] = (
                f"Multi-flow vertical port scan detected: source {src_ip} probed {unique_cnt} "
                f"distinct ports on target {dst_ip} ({len(existing_inc['linked_flow_ids'])} scan probes correlated, {win_s}s span)."
            )
            target_dict["incident_id"] = existing_inc["incident_id"]

    def _on_alert(self, alert: AlertEvent) -> None:
        with self._lock:
            conn_id = int(getattr(alert, "connection_id", 0) or 0)
            if conn_id > 0:
                if conn_id in self._alerted_alert_conn_ids:
                    return
                self._alerted_alert_conn_ids.add(conn_id)
            elif alert.deduplicated:
                return
            self.alert_count += 1
            self.alerts.append(asdict(alert))
            self.events.append({
                "timestamp": alert.timestamp,
                "type": "ALERT_GENERATED",
                "message": f"Alert {alert.alert_level} on Flow #{alert.flow_id}: {alert.src_endpoint} -> {alert.dst_endpoint} (Confidence: {alert.confidence:.3f})",
                "source": alert.detection_source or "ALERT_MANAGER",
                "flow_id": alert.flow_id,
            })
        self._notify_update()


LIVE_SESSION = LiveSession()


class DashboardHandler(BaseHTTPRequestHandler):
    """Handle dashboard requests (static assets + JSON APIs)."""

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path

        if path in ("/", "/index.html", "/demo", "/demo.html"):
            self.serve_file(DASHBOARD_DIR / "demo.html", "text/html; charset=utf-8")
        elif path in ("/demo.js", "/app.js"):
            self.serve_file(DASHBOARD_DIR / "demo.js", "application/javascript; charset=utf-8")
        elif path == "/api/data":
            query = parse_qs(parsed.query)
            bench = query.get("benchmark", ["cicids2017"])[0]
            self.send_json(get_dashboard_data(benchmark=bench))
        elif path == "/api/overview":
            self.send_json(get_overview_data())
        elif path == "/api/evaluation":
            query = parse_qs(parsed.query)
            bench = query.get("benchmark", ["cicids2017"])[0]
            slice_type = query.get("slice", ["aligned"])[0]
            self.send_json(get_evaluation_data(bench, slice_type=slice_type))
        elif path == "/api/comparison":
            query = parse_qs(parsed.query)
            bench = query.get("benchmark", ["cicids2017"])[0]
            self.send_json(get_comparison_data(bench))
        elif path == "/api/flows":
            query = parse_qs(parsed.query)
            bench = query.get("benchmark", ["cicids2017"])[0]
            page = int(query.get("page", ["1"])[0])
            limit = int(query.get("limit", ["50"])[0])
            f_status = query.get("status", ["all"])[0]
            f_label = query.get("label", ["all"])[0]
            self.send_json(get_flow_explorer_data(bench, page=page, limit=limit, filter_status=f_status, label_filter=f_label))
        elif path == "/api/flows/export":
            query = parse_qs(parsed.query)
            bench = query.get("benchmark", ["cicids2017"])[0]
            f_status = query.get("status", ["all"])[0]
            f_label = query.get("label", ["all"])[0]
            csv_content = get_flow_export_csv(bench, filter_status=f_status, label_filter=f_label, limit=2000)
            payload = csv_content.encode("utf-8")
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/csv; charset=utf-8")
            self.send_header("Content-Disposition", f'attachment; filename="xrlids_{bench}_flows.csv"')
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
        elif path == "/api/explainability":
            query = parse_qs(parsed.query)
            bench = query.get("benchmark", ["cicids2017"])[0]
            self.send_json(get_explainability_data(bench))
        elif path == "/api/dataset-explorer":
            query = parse_qs(parsed.query)
            bench = query.get("benchmark", ["cicids2017"])[0]
            self.send_json(get_dataset_explorer_data(benchmark_id=bench))
        elif path == "/api/performance-benchmarks":
            self.send_json(get_performance_benchmarks_data())
        elif path == "/api/response-benchmark":
            query = parse_qs(parsed.query)
            regime = query.get("regime", ["standard_enterprise"])[0]
            mode = query.get("mode", ["4-action"])[0]
            self.send_json(get_response_benchmark_data(regime=regime, mode=mode))
        elif path == "/api/limitations":
            self.send_json(get_limitations_data())
        elif path == "/api/benchmarks":
            self.send_json(
                {
                    "benchmarks": [
                        {
                            "id": k,
                            "name": v["name"],
                            "short_name": v["short_name"],
                            "contract": v["contract"],
                            "test_population": v["test_population"],
                            "accuracy": v["accuracy_fusion"],
                            "f1": v["f1_fusion"],
                            "role": v["role"],
                            "description": v["description"],
                        }
                        for k, v in BENCHMARK_CONFIGS.items()
                    ]
                }
            )
        elif path == "/api/replay-lab/config":
            from xrlids.demo.replay_lab import ReplayLabEngine
            engine = ReplayLabEngine.get_instance()
            self.send_json(engine.get_available_config())
        elif path == "/api/replay-lab/status":
            from xrlids.demo.replay_lab import ReplayLabEngine
            engine = ReplayLabEngine.get_instance()
            self.send_json(engine.get_status())
        elif path == "/api/replay-lab/export":
            from xrlids.demo.replay_lab import ReplayLabEngine
            engine = ReplayLabEngine.get_instance()
            csv_content = engine.export_csv_string()
            payload = csv_content.encode("utf-8")
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/csv; charset=utf-8")
            self.send_header("Content-Disposition", 'attachment; filename="xrlids_replay_lab_evaluation.csv"')
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
        elif path == "/api/live":
            self.send_json(LIVE_SESSION.snapshot())
        elif path == "/api/live/stream":
            query = parse_qs(parsed.query)
            max_events = int(query.get("max_events", ["0"])[0])
            self._handle_live_sse(max_events=max_events)
        elif path == "/api/demo/status":
            self.send_json(LIVE_SESSION.demo_snapshot())
        elif path == "/api/demo/scenarios":
            self.send_json({"scenarios": ScapyAttackSimulator.get_scenarios()})
        elif path == "/api/demo/explain":
            query = parse_qs(parsed.query)
            flow_id = int(query.get("flow_id", [1])[0])
            self.send_json(LIVE_SESSION.explain_flow(flow_id))
        elif path == "/api/demo/export":
            query = parse_qs(parsed.query)
            fmt = query.get("format", ["json"])[0].lower()
            if fmt == "csv":
                csv_content = LIVE_SESSION.export_demo_csv()
                payload = csv_content.encode("utf-8")
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "text/csv; charset=utf-8")
                self.send_header("Content-Disposition", 'attachment; filename="xrlids_demo_report.csv"')
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
            else:
                self.send_json(LIVE_SESSION.export_demo_report())
        elif path == "/api/live/dataset-categories":
            self.send_json({"categories": DATASET_CATEGORIES})
        elif path == "/api/live/devices":
            query = parse_qs(parsed.query)
            force = query.get("refresh", ["false"])[0].lower() in ("true", "1")
            self.send_json(LIVE_SESSION.device_snapshot(force_refresh=force))
        elif path == "/api/live/firewall":
            LIVE_SESSION.firewall_manager.check_expirations()
            self.send_json({
                "enforcement_enabled": LIVE_SESSION.firewall_manager.enforcement_enabled,
                "active_rules": LIVE_SESSION.firewall_manager.get_active_rules(),
                "history": LIVE_SESSION.firewall_manager.get_history()[-20:],
                "is_attacker_blocked": LIVE_SESSION.firewall_manager.is_source_blocked("10.200.1.2"),
            })
        elif path == "/api/live/interfaces":
            ifaces = available_interfaces()
            self.send_json(
                {
                    "interfaces": ifaces,
                    "default_interface": _default_live_interface(),
                    "host_ip": _detect_local_ipv4(),
                    "platform": sys.platform,
                    "permissions": {"raw_socket": PacketCaptureService.check_permissions()},
                    "default_pcap": COMBINED_PCAP.name if COMBINED_PCAP.exists() else SAMPLE_PCAP.name,
                    "unified_metrics": _load_unified_metrics(),
                }
            )
        elif path == "/api/live/scenarios":
            self.send_json(
                {
                    "scenarios": list_scenarios(),
                    "thresholds": {
                        "research": RESEARCH_THRESHOLD,
                        "operational_candidate": OPERATIONAL_CANDIDATE_THRESHOLD,
                    },
                    "notice": (
                        "Simulation only: scenarios synthesise TCP packets in memory and push them through the "
                        "observational pipeline; nothing is transmitted and no firewall/routing state is touched. "
                        "Scores are the frozen CIC-IDS2017 R10 Random Forest's real outputs."
                    ),
                }
            )
        elif path == "/api/csv/sample" or path.startswith("/api/csv/sample?"):
            query = parse_qs(urlparse(self.path).query)
            n_samples = int(query.get("limit", [200])[0]) if "limit" in query else 200
            bench = query.get("benchmark", ["cicids2017"])[0]
            sample_csv = get_demo_sample_csv(n_samples=n_samples, benchmark=bench)
            contract = "R4" if "unsw" in bench.lower() else "R10"
            self.send_json({
                "csv_text": sample_csv,
                "contract": contract,
                "benchmark": bench,
                "rows": 200 if n_samples >= 200 else n_samples,
                "mode": "exhibition",
            })
        elif path.startswith("/figures/"):
            filename = os.path.basename(path)
            fig_path = FIGURES_DIR / filename
            if fig_path.exists() and fig_path.suffix.lower() == ".png":
                self.serve_file(fig_path, "image/png")
            else:
                self.send_error(HTTPStatus.NOT_FOUND, "Figure not found")
        elif path in ("/video", "/demo-video.mp4", "/artifacts/open_day_2026/XRL_IDARS_Open_Day_Demo.mp4"):
            video_path = REPO_ROOT / "artifacts" / "open_day_2026" / "XRL_IDARS_Open_Day_Demo.mp4"
            if video_path.exists():
                self.serve_file(video_path, "video/mp4")
            else:
                self.send_error(HTTPStatus.NOT_FOUND, "Demo video not found")
        elif path in ("/qr", "/QR_CODE_DEMO_VIDEO.png", "/artifacts/open_day_2026/QR_CODE_DEMO_VIDEO.png"):
            qr_path = REPO_ROOT / "artifacts" / "open_day_2026" / "QR_CODE_DEMO_VIDEO.png"
            if qr_path.exists():
                self.serve_file(qr_path, "image/png")
            else:
                self.send_error(HTTPStatus.NOT_FOUND, "QR code not found")
        else:
            self.send_error(HTTPStatus.NOT_FOUND, "Not found")

    def _validate_origin(self) -> bool:
        """Reject cross-origin or foreign host requests to prevent DNS rebinding / CSRF."""
        allowed_hosts = {"127.0.0.1", "localhost", "::1", "0.0.0.0", "testserver"}
        try:
            bind_host = self.server.server_address[0]  # type: ignore[attr-defined]
            if bind_host in ("0.0.0.0", "::"):
                allowed_hosts.add(_detect_local_ipv4())
        except Exception:
            pass
        host = self.headers.get("Host", "")
        host_name = host.split(":")[0].strip().lower()
        if host_name and host_name not in allowed_hosts:
            self.send_error(HTTPStatus.FORBIDDEN, "Forbidden: Invalid Host header.")
            return False

        origin = self.headers.get("Origin")
        if origin:
            parsed_origin = urlparse(origin)
            origin_host = (parsed_origin.hostname or "").lower()
            if origin_host not in allowed_hosts:
                self.send_error(HTTPStatus.FORBIDDEN, "Forbidden: Cross-origin requests not allowed.")
                return False

        sec_fetch_site = self.headers.get("Sec-Fetch-Site", "").lower()
        if sec_fetch_site == "cross-site":
            self.send_error(HTTPStatus.FORBIDDEN, "Forbidden: Cross-site requests rejected.")
            return False

        return True

    def _is_safe_pcap_path(self, pcap_str: str) -> bool:
        """Ensure PCAP file is within allowed paths and has a valid PCAP extension."""
        if not pcap_str or pcap_str == "official_raw":
            return True
        try:
            target = Path(pcap_str).expanduser().resolve()
            if not target.is_file():
                return False
            if target.suffix.lower() not in (".pcap", ".pcapng", ".cap"):
                return False
            repo_resolved = REPO_ROOT.resolve()
            tmp_resolved = Path(tempfile.gettempdir()).resolve()
            is_under_repo = str(target).startswith(str(repo_resolved))
            is_under_tmp = str(target).startswith(str(tmp_resolved))
            return is_under_repo or is_under_tmp
        except Exception:
            return False

    def do_POST(self) -> None:
        if not self._validate_origin():
            return
        parsed = urlparse(self.path)
        if parsed.path == "/api/run-replay":
            self._handle_run_replay()
        elif parsed.path == "/api/replay-lab/start":
            body = self.read_json_body()
            from xrlids.demo.replay_lab import ReplayLabEngine, ReplayLabConfig
            engine = ReplayLabEngine.get_instance()
            cfg = ReplayLabConfig(
                dataset=str(body.get("dataset", "cicids2017")),
                count=int(body.get("count", 1000)),
                selection=str(body.get("selection", "mixed")),
                speed=str(body.get("speed", "fast")),
                seed=int(body.get("seed", 42)),
                compute_shap_per_record=bool(body.get("compute_shap_per_record", False)),
            )
            result = engine.start(cfg)
            self.send_json(result)
        elif parsed.path == "/api/replay-lab/pause":
            from xrlids.demo.replay_lab import ReplayLabEngine
            engine = ReplayLabEngine.get_instance()
            self.send_json(engine.pause())
        elif parsed.path == "/api/replay-lab/resume":
            from xrlids.demo.replay_lab import ReplayLabEngine
            engine = ReplayLabEngine.get_instance()
            self.send_json(engine.resume())
        elif parsed.path == "/api/replay-lab/restart":
            from xrlids.demo.replay_lab import ReplayLabEngine
            engine = ReplayLabEngine.get_instance()
            self.send_json(engine.restart())
        elif parsed.path == "/api/replay-lab/stop":
            from xrlids.demo.replay_lab import ReplayLabEngine
            engine = ReplayLabEngine.get_instance()
            self.send_json(engine.stop())
        elif parsed.path == "/api/replay-lab/explain":
            body = self.read_json_body()
            flow_id = int(body.get("flow_id", 1))
            from xrlids.demo.replay_lab import ReplayLabEngine
            engine = ReplayLabEngine.get_instance()
            try:
                result = engine.explain_flow(flow_id)
                self.send_json(result)
            except Exception as exc:
                self.send_json({"error": str(exc), "status": "error"}, status=HTTPStatus.BAD_REQUEST)
        elif parsed.path == "/api/live/start":
            body = self.read_json_body()
            pcap_path = body.get("pcap") or None
            if pcap_path and not self._is_safe_pcap_path(str(pcap_path)):
                self.send_json(
                    {"error": f"Invalid or disallowed PCAP path: '{pcap_path}'. Path must be an existing .pcap file within workspace.", "status": "error"},
                    status=HTTPStatus.BAD_REQUEST,
                )
                return
            result = LIVE_SESSION.start(
                mode=str(body.get("mode", "dataset")),
                benchmark=str(body.get("benchmark", "cicids2017")),
                dataset_category=body.get("dataset_category") or None,
                interface=body.get("interface") or None,
                bpf_filter=body.get("bpf_filter") or None,
                pcap=pcap_path,
                pace_speed=float(body.get("pace_speed", 2.0)),
                loop=bool(body.get("loop", True)),
                max_packets=int(body["max_packets"]) if body.get("max_packets") else None,
                streaming_snapshots=body.get("streaming_snapshots"),
            )
            self.send_json(result, status=HTTPStatus.BAD_REQUEST if result.get("error") else HTTPStatus.OK)
        elif parsed.path == "/api/live/stop":
            self.send_json(LIVE_SESSION.stop())
        elif parsed.path == "/api/live/inject-attack":
            body = self.read_json_body()
            scenario_id = str(body.get("scenario") or body.get("scenario_id", "")).strip()
            if not scenario_id:
                self.send_json({"error": "Missing 'scenario' in request body."}, status=HTTPStatus.BAD_REQUEST)
                return
            result = LIVE_SESSION.inject_scenario(scenario_id)
            self.send_json(result, status=HTTPStatus.BAD_REQUEST if result.get("error") else HTTPStatus.OK)
        elif parsed.path == "/api/demo/upload-pcap":
            import base64
            body = self.read_json_body()
            filename = Path(str(body.get("filename") or "uploaded.pcap")).name
            b64_data = str(body.get("data_base64") or "")
            if not b64_data:
                self.send_json({"error": "No PCAP file data provided."}, status=HTTPStatus.BAD_REQUEST)
                return
            if Path(filename).suffix.lower() not in (".pcap", ".pcapng", ".cap"):
                self.send_json({"error": "Invalid file type. Upload a .pcap, .pcapng, or .cap file."}, status=HTTPStatus.BAD_REQUEST)
                return
            try:
                raw_bytes = base64.b64decode(b64_data)
            except Exception as exc:
                self.send_json({"error": f"Invalid base64 PCAP payload: {exc}"}, status=HTTPStatus.BAD_REQUEST)
                return
            if len(raw_bytes) > 50 * 1024 * 1024:
                self.send_json({"error": "PCAP file exceeds 50 MB upload limit."}, status=HTTPStatus.BAD_REQUEST)
                return
            upload_dir = Path(tempfile.gettempdir()) / "xrlids_uploads"
            upload_dir.mkdir(parents=True, exist_ok=True)
            safe_stem = "".join(ch if ch.isalnum() or ch in ("-", "_") else "_" for ch in Path(filename).stem)[:64] or "capture"
            out_path = upload_dir / f"{safe_stem}_{int(time.time())}{Path(filename).suffix.lower()}"
            out_path.write_bytes(raw_bytes)
            self.send_json({"status": "ok", "pcap_path": str(out_path), "filename": filename, "size_bytes": len(raw_bytes)})
        elif parsed.path == "/api/demo/start":
            body = self.read_json_body()
            mode = str(body.get("mode", "live"))
            pcap_path = body.get("pcap") or None
            if pcap_path and not self._is_safe_pcap_path(str(pcap_path)):
                self.send_json(
                    {"error": f"Invalid or disallowed PCAP path: '{pcap_path}'.", "status": "error"},
                    status=HTTPStatus.BAD_REQUEST,
                )
                return
            result = LIVE_SESSION.start(
                mode=mode,
                benchmark=str(body.get("benchmark", "unified")),
                interface=body.get("interface") or None,
                bpf_filter=body.get("bpf_filter") or None,
                pcap=pcap_path,
                pace_speed=float(body.get("pace_speed", 1.0)),
                allow_live_fallback=bool(body.get("allow_live_fallback", False)),
                streaming_snapshots=body.get("streaming_snapshots"),
                detection_engine=str(body.get("detection_engine", "hybrid")),
                use_live_context=body.get("use_live_context"),
            )
            self.send_json(result, status=HTTPStatus.BAD_REQUEST if result.get("error") else HTTPStatus.OK)
        elif parsed.path == "/api/demo/engine":
            body = self.read_json_body()
            result = LIVE_SESSION.set_detection_engine(str(body.get("detection_engine", "hybrid")))
            self.send_json(result, status=HTTPStatus.BAD_REQUEST if result.get("error") else HTTPStatus.OK)
        elif parsed.path == "/api/demo/stop":
            self.send_json(LIVE_SESSION.stop())
        elif parsed.path == "/api/demo/reset":
            self.send_json(LIVE_SESSION.reset_demo())
        elif parsed.path == "/api/demo/simulate":
            body = self.read_json_body()
            scenario_id = str(body.get("scenario") or body.get("scenario_id", "")).strip()
            if not scenario_id:
                self.send_json({"error": "Missing 'scenario' in request body."}, status=HTTPStatus.BAD_REQUEST)
                return
            pkt_count = int(body["packet_count"]) if body.get("packet_count") else None
            speed = float(body.get("speed", 1.0))
            result = LIVE_SESSION.simulate_scenario(scenario_id, packet_count=pkt_count, speed=speed)
            self.send_json(result, status=HTTPStatus.BAD_REQUEST if result.get("error") else HTTPStatus.OK)
        elif parsed.path == "/api/demo/simulate/stop":
            self.send_json(LIVE_SESSION.stop_simulation())
        elif parsed.path == "/api/demo/explain":
            body = self.read_json_body()
            flow_id = int(body.get("flow_id", 1))
            self.send_json(LIVE_SESSION.explain_flow(flow_id))
        elif parsed.path == "/api/live/block":
            body = self.read_json_body()
            src_ip = str(body.get("source_ip", DEFAULT_AUTHORIZED_ATTACKER_IP)).strip()
            ttl = float(body.get("ttl", 30.0))
            is_safe, msg = LIVE_SESSION.firewall_manager.validate_target_safety(src_ip)
            if not is_safe:
                self.send_json({"error": msg, "status": "rejected"}, status=HTTPStatus.FORBIDDEN)
                return
            LIVE_SESSION.firewall_manager.enforcement_enabled = True
            rule = LIVE_SESSION.firewall_manager.install_rule(
                source_ip=src_ip,
                action=Action.ISOLATE,
                ttl_seconds=ttl,
            )
            LIVE_SESSION.events.append({
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "type": "FIREWALL_BLOCKED",
                "message": f"🚨 FIREWALL ENFORCED: Blocked attacker IP {src_ip} [Rule #{rule.rule_id}] (TTL: {rule.ttl_seconds}s)",
                "source": "FIREWALL",
                "rule_id": rule.rule_id,
                "source_ip": src_ip,
                "status": "BLOCKED",
            })
            self.send_json({"status": "blocked", "rule": rule.to_dict()})
        elif parsed.path == "/api/live/unblock":
            body = self.read_json_body()
            src_ip = str(body.get("source_ip", DEFAULT_AUTHORIZED_ATTACKER_IP)).strip()
            success, msg, report = LIVE_SESSION.firewall_manager.rollback_rule(src_ip)
            LIVE_SESSION.events.append({
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "type": "FIREWALL_UNBLOCKED",
                "message": f"Firewall Rule rolled back for {src_ip}: {msg}",
                "source": "FIREWALL",
            })
            self.send_json({"status": "unblocked", "success": success, "message": msg, "report": report})
        elif parsed.path == "/api/demo/ping-test":
            body = self.read_json_body()
            count = int(body.get("count", 4))
            sim = ScapyAttackSimulator()
            res = sim.test_ping_connectivity(
                firewall_filter_fn=LIVE_SESSION.firewall_manager.filter_packet,
                count=count,
            )
            LIVE_SESSION.events.append({
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "type": "CONNECTIVITY_PROBE",
                "message": f"Ping probe ({res.get('source_ip')} -> {res.get('target_ip')}): {res.get('status')}",
                "source": "PROBE",
            })
            self.send_json(res)
        elif parsed.path in ("/api/live/devices/refresh", "/api/demo/devices/refresh"):
            self.send_json(LIVE_SESSION.device_snapshot(force_refresh=True))
        elif parsed.path == "/api/live/firewall/toggle":
            if LIVE_SESSION.firewall_manager.enforcement_enabled:
                LIVE_SESSION.firewall_manager.disable_enforcement()
            else:
                LIVE_SESSION.firewall_manager.enable_enforcement()
            self.send_json({"enforcement_enabled": LIVE_SESSION.firewall_manager.enforcement_enabled})
        elif parsed.path == "/api/csv/evaluate":
            body = self.read_json_body()
            mode = str(body.get("mode", "custom")).strip().lower()
            csv_content = body.get("csv_text") or body.get("file_path") or ""
            if mode not in ("full_test", "exhibition") and not csv_content:
                self.send_json(
                    {"error": "Missing 'csv_text' or 'file_path' in request body.", "status": "error"},
                    status=HTTPStatus.BAD_REQUEST,
                )
                return
            contract = str(body.get("contract", "R10"))
            benchmark = str(body.get("benchmark", "cicids2017"))
            label_col = body.get("label_column") or None
            threshold = float(body.get("threshold", 0.50))
            try:
                result = evaluate_csv_dataset(
                    csv_source=csv_content if mode not in ("full_test", "exhibition") else None,
                    contract=contract,
                    benchmark=benchmark,
                    label_column=label_col,
                    threshold=threshold,
                    max_display_flows=int(body.get("max_rows", 100)),
                    mode=mode,
                )
                # Return clean client payload without bloat of internal full export records
                client_result = {k: v for k, v in result.items() if k != "_full_records"}
                self.send_json(client_result)
            except CSVValidationError as e:
                self.send_json({"error": str(e), "status": "validation_error"}, status=HTTPStatus.BAD_REQUEST)
            except Exception as e:
                logger.exception("CSV evaluation error: %s", e)
                self.send_json({"error": f"Evaluation failed: {str(e)}", "status": "error"}, status=HTTPStatus.INTERNAL_SERVER_ERROR)
        elif parsed.path == "/api/csv/explain":
            body = self.read_json_body()
            features = body.get("features")
            benchmark = str(body.get("benchmark", "cicids2017"))
            if not features:
                flow_id = body.get("flow_id")
                if flow_id is not None:
                    with LIVE_SESSION._lock:
                        for f in LIVE_SESSION.flows:
                            if f.get("flow_id") == flow_id:
                                features = f.get("features")
                                break
            if not features or not isinstance(features, dict):
                self.send_json(
                    {"error": "No valid features provided or preserved for TreeSHAP explanation.", "status": "error"},
                    status=HTTPStatus.BAD_REQUEST,
                )
                return
            try:
                from xrlids.evaluation.csv_evaluator import explain_flow_prediction
                explanation = explain_flow_prediction(features, benchmark=benchmark)
                self.send_json(explanation)
            except ValueError as e:
                logger.warning("SHAP validation error: %s", e)
                self.send_json({"error": str(e), "status": "error"}, status=HTTPStatus.BAD_REQUEST)
            except Exception as e:
                logger.exception("SHAP explain error: %s", e)
                self.send_json({"error": str(e), "status": "error"}, status=HTTPStatus.INTERNAL_SERVER_ERROR)
        elif parsed.path == "/api/csv/export":
            body = self.read_json_body()
            evaluation_id = body.get("evaluation_id")
            cached_eval: dict[str, Any] | None = None
            if evaluation_id:
                cached_eval = get_cached_evaluation(evaluation_id)
            if cached_eval is None and isinstance(body.get("eval_result"), dict):
                fallback_id = body["eval_result"].get("evaluation_id")
                if fallback_id:
                    cached_eval = get_cached_evaluation(fallback_id)
                if cached_eval is None:
                    cached_eval = body["eval_result"]
            if not cached_eval:
                self.send_json(
                    {"error": "Evaluation session not found or empty. Please run evaluation first.", "status": "not_found"},
                    status=HTTPStatus.NOT_FOUND,
                )
                return
            csv_str = export_evaluated_csv_string(cached_eval, export_all=True)
            payload = csv_str.encode("utf-8")
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/csv; charset=utf-8")
            self.send_header("Content-Disposition", 'attachment; filename="xrlids_custom_csv_evaluation.csv"')
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
        else:
            self.send_error(HTTPStatus.NOT_FOUND, "Not found")

    def _handle_live_sse(self, max_events: int = 0) -> None:
        """Stream zero-latency real-time snapshots over Server-Sent Events (text/event-stream)."""
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-cache, no-transform")
        self.send_header("Connection", "close" if max_events > 0 else "keep-alive")
        self.send_header("X-Accel-Buffering", "no")
        self.end_headers()
        if max_events > 0:
            self.close_connection = True

        sent = 0
        last_seq = -1
        try:
            while True:
                snap = LIVE_SESSION.demo_snapshot()
                with LIVE_SESSION._lock:
                    last_seq = LIVE_SESSION._update_seq
                chunk = f"event: snapshot\ndata: {json.dumps(snap)}\n\n".encode("utf-8")
                self.wfile.write(chunk)
                self.wfile.flush()
                sent += 1
                if max_events > 0 and sent >= max_events:
                    return
                new_seq = LIVE_SESSION.wait_for_update(last_seq, timeout_s=10.0)
                if new_seq == last_seq:
                    # Periodic heartbeat & status refresh so client never stalls
                    self.wfile.write(b": keepalive\n\n")
                    self.wfile.flush()
                else:
                    # Coalesce bursts at ~30 FPS max so a 10k-pps DDoS never floods the browser
                    time.sleep(0.03)
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError):
            return

    def _handle_run_replay(self) -> None:
        try:
            script_path = REPO_ROOT / "scripts" / "demo" / "run_replay_demo.py"
            proc = subprocess.run(
                [sys.executable, str(script_path)],
                capture_output=True,
                text=True,
                cwd=str(REPO_ROOT),
                timeout=30,
            )
            data = get_dashboard_data()
            data["run_output"] = proc.stdout
            data["run_exit_code"] = proc.returncode
            self.send_json(data)
        except Exception as e:
            self.send_json({"error": str(e)}, status=HTTPStatus.INTERNAL_SERVER_ERROR)

    def read_json_body(self) -> dict[str, Any]:
        try:
            content_type = self.headers.get("Content-Type", "")
            if content_type and not content_type.startswith("application/json"):
                logger.warning("Rejected request with non-JSON Content-Type: %s", content_type)
                return {}
            length = int(self.headers.get("Content-Length", 0))
            if length <= 0:
                return {}
            return json.loads(self.rfile.read(length).decode("utf-8"))
        except (ValueError, json.JSONDecodeError):
            return {}

    def send_json(self, data: dict[str, Any], status: HTTPStatus = HTTPStatus.OK) -> None:
        payload = json.dumps(data).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def serve_file(self, file_path: Path, content_type: str) -> None:
        if not file_path.exists():
            self.send_error(HTTPStatus.NOT_FOUND, "File not found")
            return
        content = file_path.read_bytes()
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(content)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(content)

    def log_message(self, format: str, *args) -> None:
        # Keep server log concise
        sys.stderr.write(f"[{self.log_date_time_string()}] {format % args}\n")


def create_server(port: int = 8000, host: str = "127.0.0.1") -> ThreadingHTTPServer:
    """Create (but do not start) the dashboard HTTP server."""
    httpd = ThreadingHTTPServer((host, port), DashboardHandler)
    httpd.daemon_threads = True
    LIVE_SESSION._server_port = httpd.server_address[1]
    LIVE_SESSION._host_ip = _detect_local_ipv4()
    return httpd


def _warmup_models_async() -> None:
    """Pre-warm Unified + CIC-IDS2017 + CSE-CIC-IDS2018 XGBoost/RF models in background."""
    def _worker() -> None:
        t0 = time.perf_counter()
        status = DEFAULT_INFERENCE_SERVICE.warmup(("unified", "cicids2017", "cse2018"))
        try:
            LIVE_SESSION._get_engine()
        except Exception:
            pass
        LIVE_SESSION._models_warmed = True
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        logger.info("Pre-warmed models in %.1f ms: %s", elapsed_ms, status)

    threading.Thread(target=_worker, name="xrlids-model-warmup", daemon=True).start()


def run(port: int = 8000, autostart: dict[str, Any] | None = None, host: str = "127.0.0.1") -> None:
    httpd = create_server(port, host=host)
    _warmup_models_async()
    local_ip = _detect_local_ipv4()
    print(f"XRL-IDARS Dashboard running at http://{host}:{port}/")
    print(f"Host LAN IP: {local_ip} | OS: {sys.platform} | Raw-Socket Capture: {'READY' if PacketCaptureService.check_permissions() else 'NEEDS ADMIN/ROOT'}")
    if autostart is not None:
        result = LIVE_SESSION.start(**autostart)
        if result.get("error"):
            print(f"Live session did not start: {result['error']}")
        else:
            print(f"Live session started: mode={result['mode']} benchmark={result.get('benchmark')} interface={result.get('interface') or '-'}")
    if not PacketCaptureService.check_permissions():
        if sys.platform == "win32":
            print("Note: live packet capture requires Administrator privileges (right-click PowerShell -> Run as Administrator).")
        else:
            print("Note: live packet capture requires root/CAP_NET_RAW (`sudo ./run.sh dashboard 8000` or `sudo setcap cap_net_raw,cap_net_admin=eip $(readlink -f .venv/bin/python)`).")
    print("Press Ctrl+C to stop.")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping server...")
        LIVE_SESSION.stop()
        httpd.server_close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="XRL-IDARS dashboard server (observational; no network mutations).")
    parser.add_argument("port", nargs="?", type=int, default=8000, help="HTTP port (default 8000)")
    parser.add_argument("--host", default="127.0.0.1", help="Bind address (default 127.0.0.1)")
    parser.add_argument(
        "--benchmark",
        default="unified",
        choices=["unified", "cicids2017", "cse2018", "unswnb15"],
        help="Initial model benchmark (default: unified CIC-IDS2017 + CSE-CIC-IDS2018)",
    )
    parser.add_argument("--live", action="store_true", help="Auto-start live interface capture (requires root / CAP_NET_RAW or Windows Admin)")
    parser.add_argument("--iface", default=None, help="Interface for --live (default: 'any' on Linux to capture both Wi-Fi/wlo1 and lo)")
    parser.add_argument("--bpf", default=None, help='Optional capture filter, e.g. "tcp port 443"')
    parser.add_argument("--sample", action="store_true", help="Auto-start the paced Sample stream (no root required)")
    parser.add_argument("--stream", action="store_true", help="Auto-start the dataset demonstration stream")
    args = parser.parse_args(argv)

    autostart: dict[str, Any] | None = None
    if args.live:
        interface = args.iface or ("any" if hasattr(socket, "AF_PACKET") else _default_live_interface())
        autostart = {"mode": "live", "interface": interface, "bpf_filter": args.bpf, "benchmark": args.benchmark}
    elif args.sample:
        autostart = {"mode": "sample", "bpf_filter": args.bpf, "benchmark": args.benchmark}
    elif args.stream:
        autostart = {"mode": "dataset", "dataset_category": "mixed", "benchmark": args.benchmark}
    else:
        # Default: Research Evaluation Workbench mode (observational state; streams start on explicit user request)
        autostart = None

    run(port=args.port, autostart=autostart, host=args.host)
    return 0


if __name__ == "__main__":
    sys.exit(main())
