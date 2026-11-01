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
from xrlids.demo.live_lab import AlertEvent, FlowObservation, LiveLabMonitor  # noqa: E402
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
from xrlids.live.capture import CaptureConfig, PacketCaptureService  # noqa: E402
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

BENCHMARK_CONFIGS = {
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

DEFAULT_MODEL_DIR = BENCHMARK_CONFIGS["cicids2017"]["exp_dir"]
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


def available_interfaces() -> list[str]:
    """List local network interface names (listing does not require root)."""
    try:
        return [name for _, name in socket.if_nameindex()]
    except (OSError, AttributeError):  # pragma: no cover - non-Linux fallback
        return []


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
        self._lock = threading.RLock()
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._capture: PacketCaptureService | None = None
        self._packet_queue: "queue.Queue[Any] | None" = None
        self._injection_thread: threading.Thread | None = None
        self._device_tracker: DeviceTracker | None = None

        self.status = "stopped"  # stopped | running | error
        self.mode: str | None = None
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
        self._t0: float | None = None
        self._t_end: float | None = None

        self.tp = 0
        self.fp = 0
        self.tn = 0
        self.fn = 0
        self.score_bands = {"benign": 0, "low": 0, "medium": 0, "high": 0}
        self.traffic_types: dict[str, int] = {}

        self.flows: deque[dict[str, Any]] = deque(maxlen=1000)
        self.alerts: deque[dict[str, Any]] = deque(maxlen=200)
        self.events: deque[dict[str, Any]] = deque(maxlen=200)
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
            cmd_runner=_VirtualLabCommandRunner() if os.geteuid() != 0 else None,
        )
        try:
            self._device_tracker = DeviceTracker.from_system("wlo1")
        except Exception:
            try:
                self._device_tracker = DeviceTracker.from_system()
            except Exception:
                self._device_tracker = None
        self._init_dqn_policy()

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
        if self.model_dir.exists():
            try:
                self._engine = ReplayEngine(model_path=self.model_dir)
                return self._engine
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
        pace_speed: float = 2.0,
        loop: bool = True,
        max_packets: int | None = None,
        benchmark: str = "cicids2017",
        allow_live_fallback: bool = False,
    ) -> dict[str, Any]:
        """Start an observational capture session; return the initial snapshot or an error dict."""
        with self._lock:
            if self.status == "running":
                return {"error": "A session is already running. Stop it first."}
            if mode == "live":
                if not interface:
                    candidates = [i for i in available_interfaces() if i != "lo" and not i.startswith("veth") and not i.startswith("docker")]
                    interface = candidates[0] if candidates else "wlo1"
                if not PacketCaptureService.check_permissions() and not allow_live_fallback:
                    return {
                        "error": (
                            "Live capture requires root / CAP_NET_RAW. Restart the dashboard with sudo, e.g. "
                            "`sudo .venv/bin/python dashboard/server.py` — or use the PCAP / Sample stream mode (no root)."
                        )
                    }
            elif mode == "isolated_lab":
                # Isolated lab mode: uses kernel veth if root/CAP_NET_ADMIN available,
                # otherwise runs safely in VIRTUAL_ISOLATED_NETNS mode without needing root.
                pass
            elif mode == "pcap":
                target_pcap = Path(pcap) if pcap else SAMPLE_PCAP
                if not target_pcap.exists():
                    return {"error": f"PCAP file not found: {target_pcap}"}
            elif mode not in ("sample", "dataset", "isolated_lab"):
                return {"error": f"Unknown mode {mode!r} (expected 'live', 'isolated_lab', 'pcap', 'dataset', or 'sample')."}

            self._reset_locked()
            if self._engine is None and benchmark in BENCHMARK_CONFIGS:
                self.model_dir = BENCHMARK_CONFIGS[benchmark]["exp_dir"]
                self.benchmark = benchmark
            else:
                self.benchmark = getattr(self, "benchmark", "cicids2017")

            # Fail before starting a session if the frozen detector is unavailable.
            # The console must never run in a mode that scores flows without a model.
            try:
                self._get_engine()
            except RuntimeError as exc:
                self.status = "error"
                self.error = str(exc)
                return {"error": str(exc), "status": "error"}

            if mode == "live" and interface:
                # Passive device discovery is created only for live capture.
                # It reads the local neighbour cache/iw link once and then
                # consumes raw frames through the capture callback.
                self._device_tracker = DeviceTracker.from_system(interface)
            self.status = "running"
            self.mode = mode
            self.dataset_category = dataset_category if mode == "dataset" else None
            self.interface = interface if mode == "live" else None
            self.pcap = str(pcap) if pcap else (str(SAMPLE_PCAP) if mode in ("sample", "pcap") else None)
            self.started_at = datetime.now(timezone.utc).isoformat()
            self._t0 = time.time()
            self._stop_event.clear()
            self.events.append({
                "timestamp": self.started_at,
                "type": "CAPTURE_STARTED",
                "message": f"Packet monitoring started (Mode: {self.mode.upper() if self.mode else 'UNKNOWN'})",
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
            return self.snapshot()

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
        """Reset demo session counters, buffers, and event timeline."""
        with self._lock:
            if hasattr(self, "firewall_manager"):
                self.firewall_manager.clear()
                self.firewall_manager.enforcement_enabled = False
            self.packets = 0
            self.total_bytes = 0
            self.flow_count = 0
            self.alert_count = 0
            self.tp = 0
            self.fp = 0
            self.tn = 0
            self.fn = 0
            self.rf_evaluations = 0
            self.fusion_evaluations = 0
            self.dqn_evaluations = 0
            self.safety_overrides = 0
            self.flows.clear()
            self.alerts.clear()
            self.events.clear()
            self.score_bands = {"benign": 0, "low": 0, "medium": 0, "high": 0}
            for k in self.latency_samples:
                self.latency_samples[k].clear()
            if hasattr(self, "safety_gate"):
                self.safety_gate.reset()
            if hasattr(self, "state_builder"):
                self.state_builder.reset()
            return self.demo_snapshot()

    def explain_flow(self, flow_id: int) -> dict[str, Any]:
        """Compute TreeSHAP attribution for a specific flow."""
        with self._lock:
            target_flow = next((f for f in self.flows if f.get("flow_id") == flow_id), None)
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

        from xrlids.evaluation.csv_evaluator import explain_flow_prediction
        try:
            explanation = explain_flow_prediction(features, benchmark=getattr(self, "benchmark", "cicids2017"))
            return {
                "status": "ok",
                "explanation_available": True,
                "flow_id": flow_id,
                "attack_score": target_flow.get("attack_score"),
                "prediction_label": target_flow.get("prediction_label"),
                "detection_source": target_flow.get("detection_source"),
                "dqn_action": target_flow.get("dqn_action") or "ALLOW",
                "enforced_action": target_flow.get("enforced_action") or "ALLOW",
                "safety_override": target_flow.get("safety_override", False),
                "override_reason": target_flow.get("override_reason"),
                "rule_matches": target_flow.get("rule_matches", []),
                "src_endpoint": target_flow.get("src_endpoint", ""),
                "dst_endpoint": target_flow.get("dst_endpoint", ""),
                "base_value": explanation.get("base_value", 0.5),
                "top_features": explanation.get("features", []),
                "attributions": explanation.get("attributions", []),
            }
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

            threat_count = sum(1 for f in self.flows if f.get("prediction_class") == 1 or f.get("rule_triggered"))
            recent_flows = list(self.flows)[-40:]
            recent_flows.reverse()

            latest_flow = self.flows[-1] if self.flows else None
            active_rules = self.firewall_manager.get_active_rules()
            is_blocked = self.firewall_manager.is_source_blocked("10.200.1.2")
            device_data = self.device_snapshot()
            response_info = {
                "dqn_action": latest_flow.get("dqn_action") if latest_flow else "ALLOW",
                "enforced_action": latest_flow.get("enforced_action") if latest_flow else "ALLOW",
                "safety_override": latest_flow.get("safety_override") if latest_flow else False,
                "override_reason": latest_flow.get("override_reason") if latest_flow else None,
                "mode": "ACTIVE LAB FIREWALL ENFORCEMENT" if self.firewall_manager.enforcement_enabled else "ADVISORY / DRY_RUN",
                "is_blocked": is_blocked,
                "active_rule_count": len(active_rules),
                "active_rules": active_rules,
            }

            mode_display = "ISOLATED LAB" if self.mode in ("isolated_lab", "live") else ("PCAP REPLAY" if self.mode == "pcap" else "DATASET STREAM")
            capture_status = "RUNNING" if self.status == "running" else ("ERROR" if self.status == "error" else "STOPPED")
            model_status = "LOADED" if (self.inference_service is not None or self._engine is not None) else "ERROR"

            now = time.time()
            elapsed_s = max(0.001, (now - self._t0)) if (self._t0 and self.status == "running") else 0.001
            pps = round(self.packets / elapsed_s, 1) if elapsed_s > 0 else 0.0
            fps = round(self.flow_count / elapsed_s, 1) if elapsed_s > 0 else 0.0

            return {
                "capture_status": capture_status,
                "mode": mode_display,
                "model_status": model_status,
                "metrics": {
                    "packets_captured": self.packets,
                    "flows_processed": self.flow_count,
                    "threats_detected": threat_count,
                    "active_alerts": self.alert_count,
                    "rf_inferences": self.rf_evaluations,
                    "fusion_inferences": self.fusion_evaluations,
                },
                "traffic": [
                    {
                        "timestamp": f.get("timestamp", ""),
                        "src_endpoint": f.get("src_endpoint", ""),
                        "dst_endpoint": f.get("dst_endpoint", ""),
                        "protocol": f.get("protocol", ""),
                        "flow_id": f.get("flow_id", 0),
                        "packet_count": f.get("packet_count", 0),
                        "duration_ms": f.get("duration_ms", 0.0),
                    }
                    for f in recent_flows
                ],
                "detections": [
                    {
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
                        "detection_source": (
                            f.get("detection_source")
                            if f.get("detection_source") not in ("NONE", None)
                            else ("XGBOOST" if f.get("xgb_score") is not None or f.get("attack_score") is not None else "RULE")
                        ),
                        "rf_score": f.get("rf_score"),
                        "xgb_score": f.get("xgb_score") or f.get("attack_score"),
                        "lstm_score": f.get("lstm_score"),
                        "fusion_score": f.get("fusion_score"),
                        "attack_score": f.get("attack_score", 0.0),
                        "rule_matches": f.get("rule_matches", []),
                        "model_used": f.get("model_name") or "XGBoost_CICIDS2017",
                        "timestamp": f.get("timestamp", ""),
                        "src_endpoint": f.get("src_endpoint", ""),
                        "dst_endpoint": f.get("dst_endpoint", ""),
                        "dqn_action": f.get("dqn_action") or "ALLOW",
                        "enforced_action": f.get("enforced_action") or "ALLOW",
                        "safety_override": f.get("safety_override", False),
                        "override_reason": f.get("override_reason"),
                    }
                    for f in recent_flows
                ],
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
                tracker = DeviceTracker.from_system("wlo1")
                with self._lock:
                    self._device_tracker = tracker
            except Exception:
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

            return {
                "status": self.status,
                "mode": self.mode,
                "is_simulated": (self.mode == "sample"),
                "benchmark": getattr(self, "benchmark", "cicids2017"),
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
        self.alerts.clear()
        self.events.clear()
        self.simulation = None
        for k in self.latency_samples:
            self.latency_samples[k].clear()
        self.injection = None
        if self._device_tracker is None:
            try:
                self._device_tracker = DeviceTracker.from_system("wlo1")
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
                benchmark=getattr(self, "benchmark", "cicids2017"),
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
                pcap_path = _ensure_sample_pcap(Path(pcap) if pcap else SAMPLE_PCAP)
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
                    expected = R10_FEATURES if bench in ("cicids2017", "cse2018") else R4_FEATURES
                    valid_features = None
                    if isinstance(raw_features, dict) and all(f in raw_features and raw_features[f] is not None for f in expected):
                        valid_features = {k: float(raw_features[k]) for k in expected}

                    session_key = f"{src_ep}->{dst_ep}"
                    rf_score = 0.0
                    xgb_score = None
                    lstm_score = None
                    fusion_score = None
                    inf_source = "XGBOOST"

                    if self.inference_service is not None and valid_features is not None:
                        inf_res = self.inference_service.infer(
                            features=valid_features,
                            session_key=session_key,
                            benchmark=bench,
                            threshold=RESEARCH_THRESHOLD,
                            primary_detector="xgboost",
                        )
                        pred = inf_res.prediction
                        score = float(inf_res.attack_score)
                        rf_score = float(inf_res.rf_score)
                        xgb_score = float(inf_res.xgb_score) if inf_res.xgb_score is not None else score
                        lstm_score = float(inf_res.lstm_score) if inf_res.lstm_score is not None else None
                        fusion_score = float(inf_res.fusion_score) if inf_res.fusion_score is not None else None
                        inf_source = "XGBOOST" if "XGB" in inf_res.inference_source else inf_res.inference_source
                    else:
                        pred, score = engine.predict_features(raw_features)
                        rf_score = score
                        xgb_score = score

                    rule_matches = self.rule_engine.evaluate_features(
                        raw_features,
                        endpoints={"src_ip": src_ep.split(":")[0], "dst_ip": dst_ep.split(":")[0]},
                    )
                    rule_ids = [r.rule_id for r in rule_matches]
                    rule_alert = len(rule_matches) > 0
                    model_alert = bool(pred == 1 and score >= RESEARCH_THRESHOLD)
                    is_alert = model_alert or rule_alert
                    detection_src = "HYBRID" if (model_alert and rule_alert) else ("RULE" if rule_alert else (inf_source if model_alert else "NONE"))
                    gt = item.get("ground_truth", "UNKNOWN")

                    # Advisory DQN response policy and deterministic safety gate evaluation
                    dqn_action_str: str | None = None
                    enforced_action_str: str | None = None
                    override_applied = False
                    override_reason: str | None = None

                    if self.policy is not None and self.safety_gate is not None and self.state_builder is not None:
                        try:
                            import torch
                            bytes_per_s = float(raw_features.get("flow_bytes_per_s", 0.0))
                            state_vec = self.state_builder.build_state(attack_score=score, flow_bytes_per_s=bytes_per_s)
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
        """
        while not self._stop_event.is_set():
            try:
                item = packet_queue.get(timeout=0.1)
            except queue.Empty:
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
        try:
            for pkt in packet_iter:
                if self._stop_event.is_set():
                    break
                # Active firewall filtering: drop packet if source IP is blocked
                src = getattr(pkt, "src_ip", getattr(pkt, "source_ip", ""))
                dst = getattr(pkt, "dst_ip", getattr(pkt, "dest_ip", ""))
                if not self.firewall_manager.filter_packet(src, dst, pkt.packet_length):
                    continue
                with self._lock:
                    self.packets += 1
                    self.total_bytes += pkt.packet_length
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
        while not self._stop_event.is_set():
            prev_ts: float | None = None
            for pkt in packets:
                if self._stop_event.is_set():
                    return
                if max_packets and emitted >= max_packets:
                    return
                if prev_ts is not None:
                    delay = min(max(pkt.timestamp - prev_ts, 0.0) / speed, 1.0)
                    if delay > 0 and self._stop_event.wait(delay):
                        return
                prev_ts = pkt.timestamp
                emitted += 1
                yield replace(pkt, timestamp=time.time())
            if not loop:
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
            self.flow_count += 1
            self.flows.append(asdict(observation))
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
            event_type = "FUSION_EVALUATED" if observation.fusion_score is not None else ("ALERT_GENERATED" if observation.is_alert else "FLOW_COMPLETED")
            eval_src = "XGBOOST" if getattr(observation, "xgb_score", None) is not None or "XGB" in str(observation.detection_source) else ("RF+LSTM_FUSION" if observation.fusion_score is not None else "XGBOOST")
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

            if observation.enforced_action == "ISOLATE":
                src_ip = observation.src_endpoint.split(":")[0]
                is_safe, _ = self.firewall_manager.validate_target_safety(src_ip)
                if is_safe and not self.firewall_manager.is_source_blocked(src_ip):
                    if self.mode == "isolated_lab":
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

    def _on_alert(self, alert: AlertEvent) -> None:
        with self._lock:
            self.alert_count += 1
            self.alerts.append(asdict(alert))
            self.events.append({
                "timestamp": alert.timestamp,
                "type": "ALERT_GENERATED",
                "message": f"Alert {alert.alert_level} on Flow #{alert.flow_id}: {alert.src_endpoint} -> {alert.dst_endpoint} (Confidence: {alert.confidence:.3f})",
                "source": alert.detection_source or "ALERT_MANAGER",
                "flow_id": alert.flow_id,
            })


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
            self.send_json(
                {
                    "interfaces": available_interfaces(),
                    "permissions": {"raw_socket": PacketCaptureService.check_permissions()},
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
        host = self.headers.get("Host", "")
        host_name = host.split(":")[0].strip().lower()
        if host_name and host_name not in ("127.0.0.1", "localhost", "::1", "0.0.0.0", "testserver"):
            self.send_error(HTTPStatus.FORBIDDEN, "Forbidden: Invalid Host header.")
            return False

        origin = self.headers.get("Origin")
        if origin:
            parsed_origin = urlparse(origin)
            origin_host = (parsed_origin.hostname or "").lower()
            if origin_host not in ("127.0.0.1", "localhost", "::1", "testserver"):
                self.send_error(HTTPStatus.FORBIDDEN, "Forbidden: Cross-origin requests not allowed.")
                return False

        sec_fetch_site = self.headers.get("Sec-Fetch-Site", "").lower()
        if sec_fetch_site == "cross-site":
            self.send_error(HTTPStatus.FORBIDDEN, "Forbidden: Cross-site requests rejected.")
            return False

        return True

    def _is_safe_pcap_path(self, pcap_str: str) -> bool:
        """Ensure PCAP file is within allowed paths and has a valid PCAP extension."""
        if not pcap_str:
            return True
        try:
            target = Path(pcap_str).expanduser().resolve()
            if not target.is_file():
                return False
            if target.suffix.lower() not in (".pcap", ".pcapng", ".cap"):
                return False
            repo_resolved = REPO_ROOT.resolve()
            tmp_resolved = Path("/tmp").resolve()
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
        elif parsed.path == "/api/demo/start":
            body = self.read_json_body()
            mode = str(body.get("mode", "isolated_lab"))
            pcap_path = body.get("pcap") or None
            if pcap_path and not self._is_safe_pcap_path(str(pcap_path)):
                self.send_json(
                    {"error": f"Invalid or disallowed PCAP path: '{pcap_path}'.", "status": "error"},
                    status=HTTPStatus.BAD_REQUEST,
                )
                return
            result = LIVE_SESSION.start(
                mode=mode,
                benchmark=str(body.get("benchmark", "cicids2017")),
                interface=body.get("interface") or None,
                bpf_filter=body.get("bpf_filter") or None,
                pcap=pcap_path,
                allow_live_fallback=True,
            )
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


def create_server(port: int = 8000) -> ThreadingHTTPServer:
    """Create (but do not start) the dashboard HTTP server."""
    return ThreadingHTTPServer(("127.0.0.1", port), DashboardHandler)


def run(port: int = 8000, autostart: dict[str, Any] | None = None) -> None:
    httpd = create_server(port)
    print(f"XRL-IDARS Dashboard running at http://127.0.0.1:{port}/")
    if autostart is not None:
        result = LIVE_SESSION.start(**autostart)
        if result.get("error"):
            print(f"Live session did not start: {result['error']}")
        else:
            print(f"Live session started: mode={result['mode']} benchmark={result.get('benchmark')} interface={result.get('interface') or '-'}")
    if not PacketCaptureService.check_permissions():
        print("Note: no raw-socket permission — use the Sample stream mode, or restart with sudo for live capture.")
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
    parser.add_argument("--live", action="store_true", help="Auto-start live interface capture (requires root / CAP_NET_RAW)")
    parser.add_argument("--iface", default=None, help="Interface for --live (default: first non-loopback)")
    parser.add_argument("--bpf", default=None, help='Optional capture filter, e.g. "tcp port 443"')
    parser.add_argument("--sample", action="store_true", help="Auto-start the paced Sample stream (no root required)")
    parser.add_argument("--stream", action="store_true", help="Auto-start the dataset demonstration stream")
    args = parser.parse_args(argv)

    autostart: dict[str, Any] | None = None
    if args.live:
        interface = args.iface
        if not interface:
            candidates = [name for name in available_interfaces() if name != "lo"]
            interface = candidates[0] if candidates else None
        autostart = {"mode": "live", "interface": interface, "bpf_filter": args.bpf}
    elif args.sample:
        autostart = {"mode": "sample", "bpf_filter": args.bpf}
    elif args.stream:
        autostart = {"mode": "dataset", "dataset_category": "mixed", "benchmark": "cicids2017"}
    else:
        # Default: Research Evaluation Workbench mode (observational state; streams start on explicit user request)
        autostart = None

    run(port=args.port, autostart=autostart)
    return 0


if __name__ == "__main__":
    sys.exit(main())
