"""
Operator-defined validation commands.

Each validation requirement a package can carry (security_retest, regression,
...) maps to ONE fixed argv chosen by the operator in a JSON file. The LLM never
supplies a command. The same list is handed to the executor as its allow-list,
so a command runs only if the operator wrote it here.

    {
        "commands": {
            "security_retest": ["{python}", "-m", "pytest", "-q", "check_exploit.py"]
        },
        "restart": ["{python}", "restart_service.py"]
    }

"{python}" expands to the running interpreter.

The optional "restart" key provides a command the executor runs after applying
file changes and before the validation checks, so that tcp_reachable and DAST
re-scans hit the new process.  It follows the same argv model as validation
commands and is passed to ControlledExecutor as restart_command.
"""

import json
import sys
from pathlib import Path
from typing import Dict, List, Optional


class ValidationPlan:
    def __init__(self, commands: Optional[Dict[str, List[str]]] = None,
                 restart: Optional[List[str]] = None):
        self._commands = {k: [sys.executable if a == "{python}" else a for a in v]
                          for k, v in (commands or {}).items()}
        self._restart: Optional[List[str]] = (
            [sys.executable if a == "{python}" else a for a in restart]
            if restart else None
        )

    @classmethod
    def load(cls, path: str) -> "ValidationPlan":
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        return cls(
            commands=data.get("commands", {}),
            restart=data.get("restart") or None,
        )

    def argv_for(self, requirement: str) -> Optional[List[str]]:
        argv = self._commands.get(requirement)
        return list(argv) if argv else None

    def allowed_commands(self) -> List[List[str]]:
        return [list(v) for v in self._commands.values()]

    def restart_argv(self) -> Optional[List[str]]:
        """Return the operator-defined restart command, or None if not configured."""
        return list(self._restart) if self._restart else None
