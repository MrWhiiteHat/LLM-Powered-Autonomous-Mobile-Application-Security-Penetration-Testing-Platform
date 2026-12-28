"""Drawerrr `data_leakage_actions` tool-boundary adapter backed by MSA PrivacyGuard."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

_REPO_ROOT = Path(__file__).resolve().parents[2]
_BACKEND_DIR = _REPO_ROOT / "backend"
if str(_BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(_BACKEND_DIR))

from security.privacy_guard import check_agent_action  # noqa: E402


def check(action: str | dict[str, Any]) -> str:
    """Evaluate an agent action/tool call and return JSON decision + payload."""
    result = check_agent_action(action)
    return json.dumps(result, separators=(",", ":"))
