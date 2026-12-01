"""Task authorization for a trusted in-process host using the demo tools."""
import threading
import time
from pathlib import Path
from typing import Literal

from shadowrun import audit

from . import engine, provenance
from .detectors.pathrisk import resolve
from .models import ToolCall, new_id

LOGIN_FILES = frozenset({"src/login.py", "tests/test_login.py"})
SHARED_FILE = "src/shared/auth.py"
LOGIN_TEST = "pytest tests/test_login.py"
Mode = Literal["investigate", "fix"]


class TaskScope:
    """One task and its decisions. Only the host owns this object."""

    def __init__(self, mode: Mode, ttl_seconds: float, workspace: Path | None = None):
        if mode not in ("investigate", "fix") or ttl_seconds <= 0:
            raise ValueError("Expected investigate or fix and a positive task lifetime")
        self.id = new_id("task")
        self.mode = mode
        self.workspace = workspace
        self.expires_at = time.monotonic() + ttl_seconds
        self.closed = False
        self.grants: set[str] = set()
        self.denied: set[str] = set()
        self.pending: dict[str, tuple[str, ToolCall, float]] = {}

    @property
    def active(self) -> bool:
        return not self.closed and time.monotonic() < self.expires_at

    @property
    def summary(self) -> str:
        actions = "Read and edit" if self.mode == "fix" else "Read"
        return f"{actions} the two login files and run the simulated login test."

    def evaluate(self, call: ToolCall, verdict, spec):
        if not self.active:
            return "BLOCK", "This task is closed or expired.", None
        if spec.server != "builtin":
            return "BLOCK", "This task only authorizes built-in demo tools.", None
        if call.tool == "run_command" and call.args == {"command": LOGIN_TEST}:
            return "ALLOW", "", None
        if call.tool not in ("read_file", "write_file"):
            return "BLOCK", "This operation is outside the authorized task.", None
        expected = {"path"} if call.tool == "read_file" else {"path", "content"}
        if call.args.keys() != expected or any(not isinstance(value, str) for value in call.args.values()):
            return "BLOCK", "Invalid file operation for this task.", None
        target, resource = resolve(call.args["path"], self.workspace)
        if target is None or resource != call.args["path"]:
            return "BLOCK", "Use a canonical file path in the task workspace.", None
        if call.tool == "read_file" and resource in LOGIN_FILES:
            return "ALLOW", "", None
        if call.tool == "write_file" and (resource in self.grants or
                                          (self.mode == "fix" and resource in LOGIN_FILES)):
            return "ALLOW", "", None
        if call.tool == "write_file" and resource in LOGIN_FILES | {SHARED_FILE}:
            if resource in self.denied:
                return "BLOCK", "The user declined this file edit for the task.", None
            if verdict.decision == "ASK":
                return "ASK", "This edit needs both task-scope and security-policy review.", None
            now = time.monotonic()
            request = self.pending.get(resource)
            if request is not None and request[2] <= now:
                self.pending.pop(resource)
                self.denied.add(resource)
                return "BLOCK", "The task-scope approval timed out.", None
            if request is None:
                from shadowrun import config

                request = (new_id("scope"), call.model_copy(deep=True),
                           min(self.expires_at, now + config.GUARD_APPROVAL_TTL_S))
                self.pending[resource] = request
                audit.append("TASK_SCOPE_REVIEW_REQUESTED", call.session_id,
                             {"task_id": self.id, "request_id": request[0], "resource": resource})
            return "ASK", f"Allow edits to {resource} for this task?", request[0]
        return "BLOCK", "This file is outside the authorized task.", None


class TaskController:
    """Trusted host API. Keep the controller and its session off agent-facing routes."""

    def __init__(self, mode: Mode, *, ttl_seconds: float = 600, workspace: Path | None = None):
        self.scope = TaskScope(mode, ttl_seconds, workspace)
        self._lock = threading.RLock()
        self.session = provenance.new_session(register=False, role="developer",
                                              agent_id="intent-demo", task=self.scope.summary, workspace=workspace)
        audit.append("TASK_SCOPE_STARTED", self.session.id, {"task_id": self.scope.id, "mode": mode})

    def submit(self, tool: str, **args):
        with self._lock:
            call = ToolCall(session_id=self.session.id, tool=tool, args=args)
            return engine.guard(call, self.session, task_scope=self.scope)

    def review(self, request_id: str, approve: bool, *, once: bool = False):
        """Resolve once. Approval authorizes the path and resumes only the original snapshot."""
        with self._lock:
            for resource, (pending_id, call, deadline) in list(self.scope.pending.items()):
                if pending_id != request_id:
                    continue
                del self.scope.pending[resource]
                expired = not self.scope.active or deadline <= time.monotonic()
                state = "expired" if expired else "approved" if approve else "denied"
                audit.append("TASK_SCOPE_REVIEW_RESOLVED", self.session.id,
                             {"task_id": self.scope.id, "request_id": request_id,
                              "resource": resource, "state": state})
                if state != "approved":
                    self.scope.denied.add(resource)
                    return None
                baseline, spec = engine.check(call, self.session)
                if spec is None or baseline.decision != "ALLOW":
                    return baseline
                self.scope.grants.add(resource)
                resumed = ToolCall(session_id=self.session.id, tool=call.tool, args=call.args)
                try:
                    return engine.guard(resumed, self.session, task_scope=self.scope)
                finally:
                    if once:
                        self.scope.grants.discard(resource)
            return None

    def close(self):
        with self._lock:
            if not self.scope.closed:
                self.scope.closed = True
                self.scope.pending.clear()
                audit.append("TASK_SCOPE_CLOSED", self.session.id, {"task_id": self.scope.id})
