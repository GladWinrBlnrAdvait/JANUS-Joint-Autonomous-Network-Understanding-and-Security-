"""SAST entry point. The Semgrep implementation lives in semgrep_adapter.py."""

from analyzers.software.semgrep_adapter import (  # noqa: F401
    SemgrepError, run_semgrep, semgrep_to_evidence,
)

__all__ = ["SemgrepError", "run_semgrep", "semgrep_to_evidence"]