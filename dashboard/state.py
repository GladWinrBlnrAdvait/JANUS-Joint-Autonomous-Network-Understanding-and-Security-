"""Thread-safe run state: what the page polls to show a run live."""

import threading
import time
from typing import Any, Dict, List, Optional

MAX_LOG = 400


class RunState:
    def __init__(self):
        self._lock = threading.RLock()
        self.reset()

    def reset(self) -> None:
        with self._lock:
            self.status = "idle"            # idle | running | done | error
            self.kind: Optional[str] = None  # demo | benchmark | rescan
            self.options: Dict[str, Any] = {}
            self.steps: List[Dict[str, Any]] = []
            self.findings: Dict[str, Dict[str, Any]] = {}
            self.order: List[str] = []
            self.log: List[Dict[str, Any]] = []
            self.error: Optional[str] = None
            self.started: Optional[float] = None
            self.finished: Optional[float] = None
            self.labels: Dict[str, str] = {}
            self.can_rescan = False
            self.benchmark: Optional[Dict[str, Any]] = None
            self.rescan: Optional[Dict[str, Any]] = None
            self.result_ready = False

    # ---- control ----
    def try_start(self, kind: str, options: Dict[str, Any], steps: List[tuple]) -> bool:
        with self._lock:
            if self.status == "running":
                return False
            keep_rescan = kind == "rescan"
            saved = (self.findings, self.order, self.result_ready, self.labels) if keep_rescan else None
            self.reset()
            if saved:                      # a re-scan keeps the earlier run's findings on screen
                self.findings, self.order, self.result_ready, self.labels = saved
            self.steps = [{"id": i, "label": l, "state": "pending", "detail": ""} for i, l in steps]
            self.status, self.kind, self.options = "running", kind, dict(options)
            self.started = time.time()
            return True

    def finish(self) -> None:
        with self._lock:
            self.status, self.finished = "done", time.time()

    def fail(self, message: str) -> None:
        with self._lock:
            self.status, self.error, self.finished = "error", message, time.time()
            for s in self.steps:
                if s["state"] == "active":
                    s["state"] = "error"

    # ---- updates ----
    def say(self, message: str) -> None:
        with self._lock:
            self.log.append({"t": round(time.time() - (self.started or time.time()), 1), "msg": str(message)[:500]})
            del self.log[:-MAX_LOG]

    def step(self, step_id: str, state: str, detail: Optional[str] = None) -> None:
        with self._lock:
            for s in self.steps:
                if s["id"] == step_id:
                    s["state"] = state
                    if detail is not None:
                        s["detail"] = detail

    def finding(self, finding_id: str, **fields: Any) -> None:
        with self._lock:
            if finding_id not in self.findings:
                self.findings[finding_id] = {"id": finding_id}
                self.order.append(finding_id)
            self.findings[finding_id].update(fields)

    def snapshot(self) -> Dict[str, Any]:
        with self._lock:
            now = time.time()
            return {
                "status": self.status, "kind": self.kind, "options": self.options,
                "steps": [dict(s) for s in self.steps],
                "findings": [dict(self.findings[i]) for i in self.order],
                "log": list(self.log[-120:]), "error": self.error,
                "elapsed": round((self.finished or now) - self.started, 1) if self.started else 0,
                "labels": dict(self.labels), "can_rescan": self.can_rescan,
                "result_ready": self.result_ready, "benchmark": self.benchmark,
                "rescan": self.rescan,
            }
