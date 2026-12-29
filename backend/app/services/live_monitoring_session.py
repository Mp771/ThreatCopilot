"""One opt-in monitoring session, scoped to one backend process."""
import logging
from contextlib import contextmanager
from copy import deepcopy
from datetime import datetime, timezone
from threading import Event, Lock, Thread

log = logging.getLogger(__name__)

def utc_now():
    return datetime.now(timezone.utc).isoformat()


class MonitoringBusy(Exception):
    pass


class LiveMonitoringSession:
    def __init__(self, interval=30, retention_interval=3600):
        self.interval = interval
        self.retention_interval = retention_interval
        self._state_lock = Lock()
        self._operation_lock = Lock()
        self._stop = Event()
        self._thread = None
        self._cleanup_stop = Event()
        self._cleanup_thread = None
        self._state = {
            "state": "stopped", "session_started_at": None,
            "last_capture": None, "last_analysis": None,
            "last_error": None, "cycles_completed": 0,
            "retention_enabled": False, "retention_days": 365,
            "retention_last_run_at": None, "retention_deleted": None,
            "retention_error": None,
        }

    def status(self):
        with self._state_lock:
            return {**deepcopy(self._state), "interval_seconds": self.interval}

    def _update(self, **kwargs):
        with self._state_lock:
            self._state.update(kwargs)

    @contextmanager
    def manual_operation(self):
        with self._state_lock:
            if self._state["state"] != "stopped" or not self._operation_lock.acquire(False):
                raise MonitoringBusy("A collection or analysis job is already active")
        try:
            yield
        finally:
            self._operation_lock.release()

    def start(self, capture, analyze):
        with self._state_lock:
            if self._state["state"] != "stopped":
                return {**deepcopy(self._state), "interval_seconds": self.interval}
            if self._operation_lock.locked():
                raise MonitoringBusy("A manual job is already active")
            self._stop.clear()
            self._state.update(state="running", session_started_at=utc_now(),
                               last_capture=None, last_analysis=None,
                               last_error=None, cycles_completed=0)
            self._thread = Thread(target=self._loop, args=(capture, analyze),
                                  name="threatcopilot-live-monitor", daemon=True)
            self._thread.start()
            return {**deepcopy(self._state), "interval_seconds": self.interval}

    def stop(self):
        with self._state_lock:
            if self._state["state"] != "stopped":
                self._state["state"] = "stopping"
                self._stop.set()
            return {**deepcopy(self._state), "interval_seconds": self.interval}

    def _loop(self, capture, analyze):
        try:
            while not self._stop.is_set():
                try:
                    if not self._cycle(capture, analyze):
                        break
                except Exception:
                    log.exception("Live monitoring cycle failed")
                    self._update(last_error="Capture or analysis failed; check backend logs.")
                if self._stop.wait(self.interval):
                    break
        finally:
            self._update(state="stopped")

    def _cycle(self, capture, analyze):
        with self._operation_lock:
            if self._stop.is_set():
                return False
            result = capture()
            self._update(last_capture=result, last_analysis=None)
            if self._stop.is_set():
                return False
            if not result.get("searchable") or not result.get("indexed"):
                self._update(last_error="No newly indexed searchable observations; analysis skipped.")
            else:
                start = datetime.fromisoformat(result["capture_started_at"])
                end = datetime.fromisoformat(result["capture_finished_at"])
                if start.tzinfo is None or end.tzinfo is None or end < start:
                    raise ValueError("Invalid capture time window")
                analysis = analyze(start, end)
                self._update(last_analysis=analysis,
                             last_error=("Partial capture or incomplete analysis; review counts."
                                         if result.get("status") != "complete" or analysis.get("detection_truncated")
                                         else None))
            with self._state_lock:
                self._state["cycles_completed"] += 1
            return True

    def start_retention(self, cleanup):
        # Retention is explicitly enabled when deploying the prototype.
        with self._state_lock:
            if self._cleanup_thread and self._cleanup_thread.is_alive():
                return
            self._cleanup_stop.clear()
            self._state.update(retention_enabled=True, retention_error=None)
            self._cleanup_thread = Thread(target=self._cleanup_loop, args=(cleanup,),
                                          name="threatcopilot-live-retention", daemon=True)
            self._cleanup_thread.start()

    def _cleanup_loop(self, cleanup):
        while not self._cleanup_stop.is_set():
            try:
                deleted = cleanup()
                self._update(retention_last_run_at=utc_now(), retention_deleted=deleted,
                             retention_error=None)
            except Exception:
                log.exception("Live retention cleanup failed")
                self._update(retention_error="Cleanup did not complete; check backend logs.")
            if self._cleanup_stop.wait(self.retention_interval):
                break

    def shutdown(self):
        self.stop()
        self._cleanup_stop.set()
        for thread in (self._thread, self._cleanup_thread):
            if thread:
                thread.join(timeout=3)
