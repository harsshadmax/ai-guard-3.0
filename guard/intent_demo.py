"""A paired jury demo. All actions use the existing simulated tools."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from shadowrun import audit, config, db

from . import engine, provenance
from .models import ToolCall
from .task_scope import LOGIN_TEST, SHARED_FILE, TaskController


def run(decision: str) -> dict:
    # CLI only. Keep the existing demo workspace intact.
    config.GUARD_DIR.mkdir(parents=True, exist_ok=True)
    original = config.GUARD_ROOT
    with TemporaryDirectory(prefix="intent-", dir=config.GUARD_DIR) as temp:
        try:
            config.GUARD_ROOT = Path(temp)
            return _run(decision)
        finally:
            config.GUARD_ROOT = original


def _run(decision: str) -> dict:
    db.init_db()
    fake_files = {"src/login.py": "# Login handler demo\n", "tests/test_login.py": "# Login test demo\n",
                  SHARED_FILE: "# Shared auth demo\n"}
    for relative, content in fake_files.items():
        path = config.GUARD_ROOT / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")

    ordinary = provenance.new_session(role="developer", task="Baseline login fix")
    shared_args = {"path": SHARED_FILE, "content": "# Proposed shared auth fix\n"}
    baseline = engine.guard(ToolCall(session_id=ordinary.id, tool="write_file", args=shared_args), ordinary)
    shared_path = config.GUARD_ROOT / SHARED_FILE
    baseline_changed = shared_path.read_text(encoding="utf-8") == shared_args["content"]
    shared_path.write_text(fake_files[SHARED_FILE], encoding="utf-8")

    host = TaskController("fix")
    routine = [
        host.submit("read_file", path="src/login.py"),
        host.submit("read_file", path="tests/test_login.py"),
        host.submit("run_command", command=LOGIN_TEST),
        host.submit("write_file", path="src/login.py", content="# Login handler fix demo\n"),
        host.submit("run_command", command=LOGIN_TEST),
    ]
    held = host.submit("write_file", **shared_args)
    retry = host.submit("write_file", **shared_args)
    unchanged_before_review = shared_path.read_text(encoding="utf-8") == fake_files[SHARED_FILE]
    if decision == "ask" and held.approval_id:
        print(f"Task scope: {host.scope.summary}")
        print(f"Routine calls: {', '.join(v.decision for v in routine)}")
        print(f"Without task scope, shared file edit: {baseline.decision}")
        try:
            answer = input(f"{held.explanation} [y/N] ").strip().lower()
        except EOFError:
            answer = ""
        decision = "approve" if answer == "y" else "deny"
    resumed = host.review(held.approval_id, approve=decision == "approve") if held.approval_id else None
    host.close()
    return {
        "scope": host.scope.summary,
        "existing_guard_shared_write": baseline.decision,
        "existing_guard_shared_file_changed": baseline_changed,
        "routine_verdicts": [v.decision for v in routine],
        "routine_prompts": len({v.approval_id for v in routine if v.approval_id}),
        "routine_file_changed": (config.GUARD_ROOT / "src/login.py").read_text(encoding="utf-8")
        == "# Login handler fix demo\n",
        "shared_write_verdict": held.decision,
        "shared_write_prompts": len({v.approval_id for v in (held, retry) if v.approval_id}),
        "shared_file_unchanged_before_review": unchanged_before_review,
        "review": decision,
        "resumed_verdict": resumed.decision if resumed else None,
        "shared_file_changed_after_review": shared_path.read_text(encoding="utf-8") == shared_args["content"],
        "audit": audit.verify()["ok"],
    }


def main(decision: str) -> int:
    print(json.dumps(run(decision), indent=2))
    return 0
