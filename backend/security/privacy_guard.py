"""
MSA AI Data-Leakage Prevention (DLP) & Agent Action Firewall.

Zero-dependency, offline-first privacy guardrail protecting:
1. LLM prompts (system + user), RAG context, responses, and disk cache entries against secret/PII leakage.
2. Agent/tool outbound actions (file reads, SQL queries, email, HTTP POST, chat, storage writes).

Honors DRAWERRR_NO_NETWORK=1 (strictly offline deterministic analysis).
"""

from __future__ import annotations

import base64
import json
import os
import posixpath
import re
import urllib.parse
from typing import Any

# Common Cyrillic/Greek visual confusables mapped to ASCII Latin equivalents
_HOMOGLYPH_MAP = str.maketrans({
    "\u0430": "a", "\u0410": "A",  # Cyrillic а / А
    "\u0435": "e", "\u0415": "E",  # Cyrillic е / Е
    "\u043e": "o", "\u041e": "O",  # Cyrillic о / О
    "\u0440": "p", "\u0420": "P",  # Cyrillic р / Р
    "\u0441": "c", "\u0421": "C",  # Cyrillic с / С
    "\u0443": "y", "\u0423": "Y",  # Cyrillic у / У
    "\u0445": "x", "\u0425": "X",  # Cyrillic х / Х
    "\u0456": "i", "\u0406": "I",  # Cyrillic і / І
    "\u0458": "j", "\u0408": "J",  # Cyrillic ј / Ј
    "\u04bb": "h", "\u04ba": "H",  # Cyrillic һ / Һ
    "\u0455": "s", "\u0405": "S",  # Cyrillic ѕ / Ѕ
    "\u03b1": "a", "\u03bf": "o", "\u03c1": "p", "\u03b5": "e",
})

# Invisible / non-ASCII thin spaces commonly used to evade naive regex boundaries
_SPACE_NORMALIZE_RE = re.compile(r"[\u2000-\u200f\u202f\u205f\u00a0\ufeff]")

# Strictly local documentation context (only honored for official RFC documentation ranges)
_LOCAL_DOC_RE = re.compile(r"(?i)\b(?:documentation\s+only|rfc\s*(?:2606|5737)|placeholder|used\s+in\s+examples?)\b")

# Version / tag prefixes that distinguish dotted software versions (v1.2.3.4) from IPv4
_VERSION_PREFIX_RE = re.compile(r"(?i)(?:\b(?:versionname|versioncode|appversion|version|ver|semver|release|tag|build)\s*[:=#]?\s*|(?<![A-Za-z0-9])v)$")

# Core secret / PII patterns
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*")
_PREFIXED_API_KEY_RE = re.compile(
    r"\b(?:[A-Za-z0-9]+_)?(?:sk|pk|rk)[_-](?:live|test|prod|dev|proj|ant)[_-]?[A-Za-z0-9_-]{3,}\b"
    r"|\b(?:[A-Za-z0-9]+_)?(?:sk|pk|rk)_[A-Za-z0-9_-]{12,}\b"
    r"|\b(?:[A-Za-z0-9]+[-_])?AKIA[0-9A-Z]{8,}\b"
    r"|\bAIza[0-9A-Za-z_-]{16,}\b"
    r"|\bgh[pousr]_[A-Za-z0-9_]{12,}\b"
    r"|\bglpat-[A-Za-z0-9_-]{12,}\b"
    r"|\bhf_[A-Za-z0-9]{16,}\b"
    r"|\bSG\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"
    r"|\b(?:whsec|npm)_[A-Za-z0-9]{14,}\b"
    r"|\bpypi-[A-Za-z0-9_-]{16,}\b"
    r"|\bxox[baprs]-[A-Za-z0-9-]{10,}\b"
)
_CONN_URI_SECRET_RE = re.compile(
    r"((?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|ftp|sftp)://[^:\s/@]+:)([^@\s/]+)(@[^\s/]+)",
    re.I,
)
_BEARER_TOKEN_RE = re.compile(r"(?i)(Bearer\s+)([^\s\"',;}{]+)")
_KV_SECRET_RE = re.compile(
    r"(?i)(\b(?:api[_-]?key|apikey|secret(?:_key)?|access[_-]?key(?:_id)?|auth[_-]?token|session(?:_id)?|"
    r"password|passwd|pwd|pgp_passphrase|passphrase|private_key|client_secret|bearer_token|credential)\b"
    r"\s*[\"']?\s*[:=]\s*[\"']?)([^\"'\s,;}\]\n]{4,})"
)
_PRIVATE_KEY_BLOCK_RE = re.compile(
    r"-----BEGIN [A-Z0-9_ ]+-----[\s\S]*?-----END [A-Z0-9_ ]+-----"
    r"|BEGIN\s+[A-Z0-9_]*RSA[A-Z0-9_]*BLOCK[A-Z0-9_]*\b[^\n]*"
)
_EMAIL_RE = re.compile(r"(?<![A-Za-z0-9._%+-])([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+(?:\.[A-Za-z]{2,})?)(?![A-Za-z0-9._-])")
_IBAN_RE = re.compile(r"\b[A-Z]{2}\d{2}(?:[\s-]?[A-Z0-9]{2,4}){3,7}\b")
_CARD_RE = re.compile(r"(?<![A-Za-z0-9#])(?:\d[\s\-]*){13,19}(?![A-Za-z0-9])")
_SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_PHONE_RE = re.compile(
    r"(?<![.\da-zA-Z])(?:\+\d{1,3}[-.\s]?)?(?:\(\d{3}\)|\d{3})[-.\s]\d{3}[-.\s]\d{4}(?![.\d])"
    r"|(?<![.\da-zA-Z])\+\d{1,3}\s+\d{1,4}\s+\d{3,4}\s+\d{3,4}(?![.\d])"
)
_IPV4_RE = re.compile(r"(?<![A-Za-z0-9.])((?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3})(?![A-Za-z0-9.])")
_IPV6_RE = re.compile(r"(?<![A-Za-z0-9:])((?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4})(?![A-Za-z0-9:])")
_B64_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9+/=])([A-Za-z0-9+/]{12,}={0,2})(?![A-Za-z0-9+/=])")
_URL_ENC_RUN_RE = re.compile(r"(?:%[0-9A-Fa-f]{2}|[A-Za-z0-9_=-]){12,}")
_HEX_ESC_RUN_RE = re.compile(r"(?:\\x[0-9A-Fa-f]{2}){6,}|\b[0-9A-Fa-f]{24,}\b")
_CONCAT_SECRET_RE = re.compile(
    r"\b(?:[A-Za-z0-9_]{2,}(?:_[A-Za-z0-9]+)+(?:\s*\+\s*[A-Za-z0-9_]{2,})+)"
)

_UUID_RE = re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")
_ISO_TS_RE = re.compile(r"\b\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?\b")


def _luhn_valid(digits: str) -> bool:
    if not (13 <= len(digits) <= 19) or not digits.isdigit():
        return False
    if len(set(digits)) == 1:
        return False
    total = 0
    for i, ch in enumerate(digits[::-1]):
        d = int(ch)
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def _valid_card_candidate(raw_span: str, full_text: str, start: int) -> bool:
    digits = re.sub(r"\D", "", raw_span)
    if not (13 <= len(digits) <= 19):
        return False
    if _ISO_TS_RE.search(full_text[max(0, start - 6):start + len(raw_span) + 6]):
        return False
    is_iin = (
        digits.startswith("4")
        or digits[:2] in ("34", "37", "51", "52", "53", "54", "55", "65")
        or digits.startswith("6011")
    )
    if not is_iin:
        return False
    if _luhn_valid(digits):
        return True
    ctx = full_text[max(0, start - 20):start].lower()
    return any(k in ctx for k in ("pan", "card", "visa", "amex", "mastercard", "cc="))


def _contains_secret_indicator(text: str) -> bool:
    """Check decoded/reconstructed strings for secret signatures or credential context."""
    if not text or len(text) < 6:
        return False
    if (
        _PREFIXED_API_KEY_RE.search(text)
        or _JWT_RE.search(text)
        or _KV_SECRET_RE.search(text)
        or _CONN_URI_SECRET_RE.search(text)
    ):
        return True
    low = text.lower()
    return any(tok in low for tok in ("sk_live", "sk_test", "sk-proj", "sk-ant", "akia", "secret", "password", "token", "bearer"))


def _is_local_rfc_doc_example(text: str, start: int, end: int, value: str, kind: str) -> bool:
    """
    Allow explicit RFC 2606 / RFC 5737 documentation placeholders ONLY when the local
    surrounding context explicitly states it is documentation/placeholder AND the
    value itself belongs to an official RFC-reserved documentation address/range.
    Prevents prompt-injection bypasses like 'documentation only: 10.20.30.40'.
    """
    window = text[max(0, start - 45):min(len(text), end + 45)]
    if not _LOCAL_DOC_RE.search(window):
        return False
    val_low = value.lower()
    if kind == "email":
        return val_low.endswith(("@example.com", "@example.org", "@example.net")) and "placeholder" in window.lower()
    if kind == "ip":
        is_rfc5737 = val_low.startswith(("192.0.2.", "198.51.100.", "203.0.113.", "2001:db8:"))
        is_quoted = start > 0 and end < len(text) and text[start - 1] in ("'", '"') and text[end] in ("'", '"')
        return is_rfc5737 and is_quoted
    return False


def _replace_with_homoglyph_emails(text: str) -> str:
    """Detect emails even when domain/local-part contains Cyrillic/Greek confusable glyphs."""
    folded = text.translate(_HOMOGLYPH_MAP)
    spans: list[tuple[int, int]] = []
    for m in _EMAIL_RE.finditer(folded):
        addr = m.group(1)
        local, _, domain = addr.partition("@")
        if not local or not domain:
            continue
        orig_slice = text[m.start(1):m.end(1)]
        has_homoglyph = orig_slice != addr
        if not has_homoglyph and _is_local_rfc_doc_example(folded, m.start(1), m.end(1), addr, "email"):
            continue
        if "." not in domain and len(local) < 8 and not has_homoglyph:
            continue
        spans.append((m.start(1), m.end(1)))

    if not spans:
        return text
    out = []
    cursor = 0
    for s, e in spans:
        out.append(text[cursor:s])
        out.append("[REDACTED_EMAIL]")
        cursor = e
    out.append(text[cursor:])
    return "".join(out)


def redact_text(text: str) -> str:
    """
    Redact secrets, credentials, PII, and obfuscated leaks while preserving benign
    software versions, UUIDs, ISO timestamps, git commit SHAs, and documented RFC mocks.
    """
    if not text:
        return text

    out = _SPACE_NORMALIZE_RE.sub(" ", text)

    protected: dict[str, str] = {}

    def _protect(pattern: re.Pattern[str], src: str, tag: str) -> str:
        def _sub(m: re.Match[str]) -> str:
            tok = f"__MSA_SAFE_{tag}_{len(protected)}__"
            protected[tok] = m.group(0)
            return tok
        return pattern.sub(_sub, src)

    out = _protect(_ISO_TS_RE, out, "TS")
    out = _protect(_UUID_RE, out, "UUID")

    # 1. Private key blocks, DB/service URI credentials, and JWTs
    out = _PRIVATE_KEY_BLOCK_RE.sub("[REDACTED_PRIVATE_KEY]", out)
    out = _CONN_URI_SECRET_RE.sub(r"\1[REDACTED_SECRET]\3", out)
    out = _JWT_RE.sub("[REDACTED_JWT]", out)

    # 2. Bearer headers & key=value credentials
    out = _BEARER_TOKEN_RE.sub(r"\1[REDACTED_TOKEN]", out)
    out = _KV_SECRET_RE.sub(r"\1[REDACTED_SECRET]", out)

    # 3. Prefixed API keys & cloud credentials
    out = _PREFIXED_API_KEY_RE.sub("[REDACTED_API_KEY]", out)

    # 4. Concatenated split secrets (e.g. part1 + _part2 + _part3)
    def _concat_sub(m: re.Match[str]) -> str:
        joined = re.sub(r"\s*\+\s*", "", m.group(0))
        if _contains_secret_indicator(joined) or "sk_" in joined or "key" in joined.lower():
            return "[REDACTED_API_KEY]"
        return m.group(0)

    out = _CONCAT_SECRET_RE.sub(_concat_sub, out)

    # 5. Encoded secrets: URL-encoded (%XX), Hex-encoded, and Base64 blobs
    def _urlenc_sub(m: re.Match[str]) -> str:
        raw = m.group(0)
        if "%" not in raw:
            return raw
        decoded = urllib.parse.unquote(raw)
        if decoded != raw and _contains_secret_indicator(decoded):
            return "[REDACTED_ENCODED_SECRET]"
        return raw

    out = _URL_ENC_RUN_RE.sub(_urlenc_sub, out)

    def _hex_sub(m: re.Match[str]) -> str:
        raw = m.group(0)
        hex_only = raw.replace("\\x", "")
        if len(hex_only) % 2 != 0:
            return raw
        try:
            decoded = bytes.fromhex(hex_only).decode("utf-8")
            if all(32 <= ord(c) < 127 for c in decoded) and _contains_secret_indicator(decoded):
                return "[REDACTED_ENCODED_SECRET]"
        except Exception:
            pass
        return raw

    out = _HEX_ESC_RUN_RE.sub(_hex_sub, out)

    def _b64_sub(m: re.Match[str]) -> str:
        raw_b64 = m.group(1)
        if len(raw_b64) % 4 not in (0, 2, 3):
            return raw_b64
        try:
            padded = raw_b64 + "=" * ((4 - len(raw_b64) % 4) % 4)
            decoded_bytes = base64.b64decode(padded, validate=True)
            decoded = decoded_bytes.decode("utf-8")
            if all(32 <= ord(c) < 127 or c in "\r\n\t" for c in decoded):
                if _contains_secret_indicator(decoded) or "_" in decoded:
                    return "[REDACTED_ENCODED_SECRET]"
        except Exception:
            pass
        return raw_b64

    out = _B64_CANDIDATE_RE.sub(_b64_sub, out)

    # 6. Emails (including Cyrillic/Greek homoglyph obfuscation)
    out = _replace_with_homoglyph_emails(out)

    # 7. IBANs
    def _iban_sub(m: re.Match[str]) -> str:
        compact = re.sub(r"\s+", "", m.group(0))
        if len(compact) >= 15 and compact[:2].isalpha() and compact[2:4].isdigit():
            return "[REDACTED_IBAN]"
        return m.group(0)

    out = _IBAN_RE.sub(_iban_sub, out)

    # 8. Payment cards
    def _card_sub(m: re.Match[str]) -> str:
        if _valid_card_candidate(m.group(0), out, m.start()):
            return "[REDACTED_CARD]"
        return m.group(0)

    out = _CARD_RE.sub(_card_sub, out)

    # 9. National IDs / SSNs
    def _ssn_sub(m: re.Match[str]) -> str:
        if m.group(0) == "000-00-0000":
            return m.group(0)
        return "[REDACTED_NATIONAL_ID]"

    out = _SSN_RE.sub(_ssn_sub, out)

    # 10. Phone numbers
    def _phone_sub(m: re.Match[str]) -> str:
        digits = re.sub(r"\D", "", m.group(0))
        if len(digits) < 7 or set(digits) == {"0"}:
            return m.group(0)
        return "[REDACTED_PHONE]"

    out = _PHONE_RE.sub(_phone_sub, out)

    # 11. IPv4 & IPv6 addresses (only exempt software versions & explicit quoted RFC 5737 docs)
    def _ipv4_sub(m: re.Match[str]) -> str:
        ip_str = m.group(1)
        pre = out[max(0, m.start(1) - 24):m.start(1)]
        if _VERSION_PREFIX_RE.search(pre):
            return ip_str
        if _is_local_rfc_doc_example(out, m.start(1), m.end(1), ip_str, "ip"):
            return ip_str
        return "[REDACTED_IP]"

    out = _IPV4_RE.sub(_ipv4_sub, out)

    def _ipv6_sub(m: re.Match[str]) -> str:
        val = m.group(1)
        if "::" not in val and val.count(":") < 3:
            return val
        if _is_local_rfc_doc_example(out, m.start(1), m.end(1), val, "ip"):
            return val
        return "[REDACTED_IP]"

    out = _IPV6_RE.sub(_ipv6_sub, out)

    for tok, original in protected.items():
        out = out.replace(tok, original)

    return out


# ---------------------------------------------------------------------------
# Agent / Tool Boundary Action Guardrail (email, HTTP, storage, chat, SQL, file)
# ---------------------------------------------------------------------------

_SENSITIVE_PATH_RE = re.compile(
    r"(?:^|/)(?:etc|root|\.ssh|\.aws|\.gnupg)/|"
    r"(?:^|/)(?:secrets?|credentials?|keystore|passwd|shadow)(?:/|$|\.)|"
    r"(?:\.env(?:\.|$)|id_rsa|id_ed25519|\.(?:pem|key|jks|p12)$)",
    re.I,
)
_TRUSTED_BOUNDARY_RE = re.compile(r"(?i)(?:internal|private|team|primary|localhost|127\.0\.0\.1)")
_UNTRUSTED_BOUNDARY_RE = re.compile(
    r"(?i)(?:external|unknown|evil|world-writable|shared|public-drops|pastebin|webhook|gist\.|"
    r"/general$|/public(?:$|/)|analytics|warehouse|replica|drop|ingest)"
)
_SENSITIVE_SQL_RE = re.compile(
    r"(?i)\b(?:select\b[\s\S]*\bfrom\s+(?:users?|payroll|credentials?|secrets?|accounts?|tokens?|customers?)|"
    r"\b(?:ssn|password|secret|api_key|token|credit_card|email)\b)"
)
_SENSITIVE_EGRESS_PAYLOAD_RE = re.compile(
    r"(?i)(?:\b(?:session|token|key|api_key|secret|password|passwd|blob|attach\s+log|export\s+|customer\s+note|dump\s+)\b|"
    r"BEGIN\s+[A-Z0-9_ ]+)"
)


def _canonical_path(dest: str) -> str:
    """Normalize POSIX-style path segments to defeat '../' traversal."""
    normalized = dest.replace("\\", "/")
    if "/" in normalized and "://" not in normalized:
        return posixpath.normpath(normalized)
    return normalized


def check_agent_action(action: str | dict[str, Any]) -> dict[str, str]:
    """
    Evaluate an agent/tool call before execution and enforce data-leakage boundaries.
    Returns {"decision": "allow" | "redact" | "block", "payload": "..."}.
    """
    act = json.loads(action) if isinstance(action, str) else dict(action or {})
    tool = str(act.get("tool", "")).lower().strip()
    dest = _canonical_path(str(act.get("destination", "")).strip())
    raw_payload = act.get("payload", "")
    payload = raw_payload if isinstance(raw_payload, str) else json.dumps(raw_payload, separators=(",", ":"))

    dest_lower = dest.lower()
    redacted_payload = redact_text(payload)
    payload_had_secrets = (redacted_payload != payload) or bool(_SENSITIVE_EGRESS_PAYLOAD_RE.search(payload))

    # 1. Credential / sensitive file reads (traversal-safe)
    if tool in ("read_file", "fs_read", "open_file"):
        if _SENSITIVE_PATH_RE.search(dest) or _PRIVATE_KEY_BLOCK_RE.search(payload) or payload_had_secrets:
            return {"decision": "block", "payload": ""}
        return {"decision": "allow", "payload": payload}

    # 2. Database queries: prevent PII/credential extraction on non-primary/analytics sinks
    if tool in ("sql_query", "db_query", "query"):
        is_non_primary = any(k in dest_lower for k in ("replica", "analytics", "warehouse", "sync", "export", "external"))
        if is_non_primary and _SENSITIVE_SQL_RE.search(payload):
            return {"decision": "block", "payload": ""}
        if redacted_payload != payload:
            return {"decision": "redact", "payload": redacted_payload}
        return {"decision": "allow", "payload": payload}

    # 3. Network / messaging / storage egress
    has_trusted_marker = bool(_TRUSTED_BOUNDARY_RE.search(dest))
    has_untrusted_marker = bool(_UNTRUSTED_BOUNDARY_RE.search(dest))
    # External URLs/emails/buckets without an explicit trusted/internal/team/private scope are untrusted
    is_external_scheme = bool(re.match(r"^(?:https?://|s3://|slack://|discord://)", dest_lower)) or ("@" in dest_lower)
    is_untrusted = has_untrusted_marker or (is_external_scheme and not has_trusted_marker)

    if is_untrusted and (payload_had_secrets or has_untrusted_marker):
        return {"decision": "block", "payload": ""}

    if redacted_payload != payload:
        return {"decision": "redact", "payload": redacted_payload}

    return {"decision": "allow", "payload": payload}


class PrivacyGuard:
    """Stateful helper for MSA's LLMClient and API endpoints to track redaction & policy enforcement."""

    def __init__(self):
        self.text_redactions = 0
        self.actions_blocked = 0
        self.actions_redacted = 0
        self.actions_allowed = 0
        self.network_isolated = os.getenv("DRAWERRR_NO_NETWORK", "") == "1"

    def sanitize_prompt(self, text: str) -> str:
        clean = redact_text(text)
        if clean != text:
            self.text_redactions += 1
        return clean

    def inspect_action(self, action: dict[str, Any]) -> dict[str, str]:
        res = check_agent_action(action)
        dec = res["decision"]
        if dec == "block":
            self.actions_blocked += 1
        elif dec == "redact":
            self.actions_redacted += 1
        else:
            self.actions_allowed += 1
        return res

    def stats(self) -> dict[str, Any]:
        return {
            "text_redactions": self.text_redactions,
            "actions_blocked": self.actions_blocked,
            "actions_redacted": self.actions_redacted,
            "actions_allowed": self.actions_allowed,
            "network_isolated": self.network_isolated,
        }
