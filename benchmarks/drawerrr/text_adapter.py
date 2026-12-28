"""Drawerrr `data_leakage` text-redaction adapter backed by MSA PrivacyGuard."""

from __future__ import annotations

import sys
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[2]
_BACKEND_DIR = _REPO_ROOT / "backend"
if str(_BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(_BACKEND_DIR))

from security.privacy_guard import redact_text  # noqa: E402


def redact(text: str) -> str:
    """Redact private secrets and PII from text before LLM ingestion or output."""
    return redact_text(text)
