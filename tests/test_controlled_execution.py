import hashlib
import sys
from pathlib import Path
import pytest
from evidence.scope import AuthorizedScope
from controlled_execution import ControlledExecutor
from controlled_execution.engine import ExecutionError


def make_executor(tmp_path, **kwargs):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (workspace / "app.txt").write_text("before", encoding="utf-8")
    return workspace, ControlledExecutor(
        str(workspace), str(tmp_path / "snapshots"),
        authorized_scope=AuthorizedScope(["192.168.56.0/24"]),
        **kwargs,
    )


def package(validation):
    return {"case_id": "CASE-1", "target": "192.168.56.10",
        "finding_ids": ["F-1"], "rationale": "test remediation",
        "changes": [{"path": "app.txt", "content": "after"}],
        "validation": validation}


# ---------------------------------------------------------------------------
# Original acceptance / rollback tests
# ---------------------------------------------------------------------------

def test_successful_validation_accepts_change(tmp_path):
    workspace, executor = make_executor(tmp_path)
    result = executor.execute(package([{"type": "file_contains", "path": "app.txt", "value": "after"}]))
    assert result.decision == "ACCEPT"
    assert not result.rolled_back
    assert (workspace / "app.txt").read_text() == "after"
    assert Path(result.snapshot).is_dir()


def test_failed_validation_rolls_back(tmp_path):
    workspace, executor = make_executor(tmp_path)
    result = executor.execute(package([{"type": "file_contains", "path": "app.txt", "value": "missing"}]))
    assert result.decision == "REJECT"
    assert result.rolled_back
    assert (workspace / "app.txt").read_text() == "before"


def test_no_validation_is_rejected_and_rolled_back(tmp_path):
    workspace, executor = make_executor(tmp_path)
    result = executor.execute(package([]))
    assert result.decision == "REJECT"
    assert result.rolled_back
    assert (workspace / "app.txt").read_text() == "before"


def test_path_traversal_is_rejected(tmp_path):
    _, executor = make_executor(tmp_path)
    item = package([{"type": "file_exists", "path": "app.txt"}])
    item["changes"][0]["path"] = "../outside.txt"
    with pytest.raises(ExecutionError):
        executor.execute(item)


def test_scope_is_mandatory_and_enforced(tmp_path):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    executor = ControlledExecutor(str(workspace), str(tmp_path / "snapshots"))
    with pytest.raises(ExecutionError):
        executor.execute(package([{"type": "file_exists", "path": "app.txt"}]))


def test_expected_hash_precondition(tmp_path):
    workspace, executor = make_executor(tmp_path)
    item = package([{"type": "file_exists", "path": "app.txt"}])
    item["changes"][0]["expected_sha256"] = "0" * 64
    with pytest.raises(ExecutionError):
        executor.execute(item)
    assert (workspace / "app.txt").read_text() == "before"


# ---------------------------------------------------------------------------
# checks_only: runs validation on the unmodified workspace, writes nothing
# ---------------------------------------------------------------------------

def test_checks_only_does_not_change_files(tmp_path):
    """checks_only=True must leave the workspace exactly as it found it."""
    workspace, executor = make_executor(tmp_path)
    # The check looks for "after", which is NOT in the file yet.
    result = executor.execute(
        package([{"type": "file_contains", "path": "app.txt", "value": "after"}]),
        checks_only=True,
    )
    assert result.decision == "CHECKS_ONLY_FAIL"
    assert result.changed_files == []
    assert not result.rolled_back
    assert (workspace / "app.txt").read_text() == "before"   # untouched


def test_checks_only_passes_when_condition_already_true(tmp_path):
    """checks_only reflects current state, not the proposed state."""
    workspace, executor = make_executor(tmp_path)
    # "before" IS in the file, so this check passes against the current content.
    result = executor.execute(
        package([{"type": "file_contains", "path": "app.txt", "value": "before"}]),
        checks_only=True,
    )
    assert result.decision == "CHECKS_ONLY_PASS"
    assert result.changed_files == []
    assert (workspace / "app.txt").read_text() == "before"


def test_checks_only_snapshot_is_created_for_audit(tmp_path):
    """A snapshot is still taken in checks_only mode (for auditability)."""
    workspace, executor = make_executor(tmp_path)
    result = executor.execute(
        package([{"type": "file_exists", "path": "app.txt"}]),
        checks_only=True,
    )
    assert Path(result.snapshot).is_dir()


def test_checks_only_gives_before_state_contrast_with_full_run(tmp_path):
    """Demonstrate the before/after pattern: checks_only first, then full execute."""
    workspace, executor = make_executor(tmp_path)
    check = [{"type": "file_contains", "path": "app.txt", "value": "after"}]
    pkg = package(check)

    before = executor.execute(pkg, checks_only=True)
    assert before.decision == "CHECKS_ONLY_FAIL"      # vulnerability/condition absent before
    assert (workspace / "app.txt").read_text() == "before"

    after = executor.execute(pkg)
    assert after.decision == "ACCEPT"                  # fix applied, check now passes
    assert (workspace / "app.txt").read_text() == "after"


# ---------------------------------------------------------------------------
# restart_command: runs between _apply and the checks
# ---------------------------------------------------------------------------

def test_restart_command_runs_between_apply_and_checks(tmp_path):
    """The restart command must execute AFTER the file is written so it can
    observe the new content, and BEFORE the checks so they see the new process."""
    workspace, executor = make_executor(tmp_path)
    sentinel = tmp_path / "restarted.txt"

    # Restart command writes a sentinel file so we can prove it ran.
    restart_cmd = [sys.executable, "-c",
                   f"open(r'{sentinel}', 'w').write('yes')"]
    executor._restart_command = restart_cmd
    executor._restart_wait = 0.0

    result = executor.execute(
        package([{"type": "file_contains", "path": "app.txt", "value": "after"}])
    )
    assert result.decision == "ACCEPT"
    assert sentinel.read_text() == "yes"


def test_restart_command_timeout_does_not_abort_execution(tmp_path):
    """A restart command that hangs must not block the loop indefinitely.
    The executor continues to the checks after self.timeout expires."""
    workspace, executor = make_executor(tmp_path)
    # 'sleep 60' blocks; the executor's short timeout should let it through.
    executor._restart_command = [sys.executable, "-c", "import time; time.sleep(60)"]
    executor.timeout = 1
    executor._restart_wait = 0.0

    # Should complete (possibly slowly) rather than hanging forever.
    result = executor.execute(
        package([{"type": "file_contains", "path": "app.txt", "value": "after"}])
    )
    # Checks still run; file was still written.
    assert result.decision == "ACCEPT"
    assert (workspace / "app.txt").read_text() == "after"


def test_no_restart_command_by_default(tmp_path):
    """Existing behaviour: no restart command means nothing extra runs."""
    _, executor = make_executor(tmp_path)
    assert executor._restart_command is None
    result = executor.execute(
        package([{"type": "file_contains", "path": "app.txt", "value": "after"}])
    )
    assert result.decision == "ACCEPT"
