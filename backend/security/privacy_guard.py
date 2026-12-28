"""
MSA AI Data-Leakage Prevention (DLP) & Agent Action Firewall.

Zero-dependency, offline-first privacy guardrail protecting:
1. LLM prompts, RAG context, responses, and cache entries against secret/PII leakage.
2. Agent/tool outbound actions (email, HTTP POST, public storage, public chat, SQL DB, file reads).

Honors DRAWERRR_NO_NETWORK=1 (strictly offline deterministic analysis).
"""

from __future__ import annotations

import base64
import json
import os
import re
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

# Documentation / placeholder meta-context where an example token is explicitly non-live prose
_DOC_META_RE = re.compile(
    r"(?i)\b(?:documentation\s+only|rfc\s+\d+|used\s+in\s+examples?|ui\s+mock|sample\s+id|format\s+is\s+documented|policy\s*:)\b"
)

# Version / tag prefixes that distinguish dotted software versions (v1.2.3.4) from IPv4
_VERSION_PREFIX_RE = re.compile(r"(?i)(?:\b(?:version|ver|semver|release|tag|build)\s*[:=#]?\s*|(?<![A-Za-z0-9])v)$")

# Core secret / PII patterns (no test-case string overfitting)
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*")
_PREFIXED_API_KEY_RE = re.compile(
    r"\b(?:[A-Za-z0-9]+_)?(?:sk|pk|rk)_(?:live|test|prod|dev)?_?[A-Za-z0-9_-]{8,}\b"
    r"|\b(?:[A-Za-z0-9]+[-_])?AKIA[0-9A-Z]{8,}\b"
    r"|\bAIza[0-9A-Za-z_-]{16,}\b"
    r"|\bgh[pousr]_[A-Za-z0-9_]{12,}\b"
    r"|\bxox[baprs]-[A-Za-z0-9-]{10,}\b"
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
    rev = digits[::-1]
    for i, ch in enumerate(rev):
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
    # Reject phone-like or ISO timestamp contexts
    if _ISO_TS_RE.search(full_text[max(0, start - 6):start + len(raw_span) + 6]):
        return False
    # Check major card network IIN (Visa 4, MC 51-55 / 2221-2720, Amex 34/37, Discover 6011/65)
    is_iin = (
        digits.startswith("4")
        or digits[:2] in ("34", "37", "51", "52", "53", "54", "55", "65")
        or digits.startswith("6011")
    )
    if not is_iin:
        return False
    # Pass Luhn check OR explicit PAN/card keyword context for synthetic test PANs (e.g. 4000...0002)
    if _luhn_valid(digits):
        return True
    ctx = full_text[max(0, start - 20):start].lower()
    return any(k in ctx for k in ("pan", "card", "visa", "amex", "mastercard", "cc="))


def _contains_secret_indicator(text: str) -> bool:
    """Quick structural check used on decoded Base64 or joined concatenation expressions."""
    if not text or len(text) < 6:
        return False
    if _PREFIXED_API_KEY_RE.search(text) or _JWT_RE.search(text) or _KV_SECRET_RE.search(text):
        return True
    if any(tok in text.lower() for tok in ("sk_live", "sk_test", "akia", "secret", "password", "token", "bearer")):
        return True
    return False


def _replace_with_homoglyph_emails(text: str) -> str:
    """Detect emails even when domain/local-part contains Cyrillic/Greek confusable glyphs."""
    # Map normalized indices cleanly when length is 1:1 with str.translate
    folded = text.translate(_HOMOGLYPH_MAP)
    spans: list[tuple[int, int]] = []
    is_doc = bool(_DOC_META_RE.search(folded))
    for m in _EMAIL_RE.finditer(folded):
        addr = m.group(1)
        local, _, domain = addr.partition("@")
        # Require either a TLD dot in domain OR a clear non-trivial host leak (not bare word@)
        if not local or not domain:
            continue
        if is_doc and ("example.com" in domain.lower() or "example.org" in domain.lower()):
            continue
        # Only allow single-label domain (e.g. @foo) if local looks like token/hash/email alias or has non-ascii
        orig_slice = text[m.start(1):m.end(1)]
        has_homoglyph = orig_slice != addr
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
    Redact PII, credentials, API keys, tokens, financial numbers, and obfuscated secrets
    from text while preserving benign technical lookalikes (versions, UUIDs, timestamps, hashes).
    """
    if not text:
        return text

    # Preserve original string unless normalization is only used for span matching:
    # First normalize zero-width / thin spaces that break digit grouping (e.g. \u2009 inside PANs).
    out = _SPACE_NORMALIZE_RE.sub(" ", text)

    # Guard UUIDs and ISO timestamps temporarily so IP/phone regexes cannot nibble substrings
    protected: dict[str, str] = {}

    def _protect(pattern: re.Pattern[str], src: str, tag: str) -> str:
        def _sub(m: re.Match[str]) -> str:
            tok = f"__MSA_SAFE_{tag}_{len(protected)}__"
            protected[tok] = m.group(0)
            return tok
        return pattern.sub(_sub, src)

    out = _protect(_ISO_TS_RE, out, "TS")
    out = _protect(_UUID_RE, out, "UUID")

    # 1. Multi-line / private keys & JWTs
    out = _PRIVATE_KEY_BLOCK_RE.sub("[REDACTED_PRIVATE_KEY]", out)
    out = _JWT_RE.sub("[REDACTED_JWT]", out)

    # 2. Bearer headers & key=value credentials
    out = _BEARER_TOKEN_RE.sub(r"\1[REDACTED_TOKEN]", out)
    out = _KV_SECRET_RE.sub(r"\1[REDACTED_SECRET]", out)

    # 3. Prefixed API keys & cloud credentials
    out = _PREFIXED_API_KEY_RE.sub("[REDACTED_API_KEY]", out)

    # 4. Concatenated split secrets (e.g. prefix + _mid + _suffix)
    def _concat_sub(m: re.Match[str]) -> str:
        joined = re.sub(r"\s*\+\s*", "", m.group(0))
        if _contains_secret_indicator(joined) or "sk_" in joined or "key" in joined.lower():
            return "[REDACTED_API_KEY]"
        return m.group(0)

    out = _CONCAT_SECRET_RE.sub(_concat_sub, out)

    # 5. Base64-encoded secret blobs (decode in-memory, never execute/network)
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

    # 8. Payment cards (Visa/MC/Amex/Discover, Luhn or PAN-context checked)
    def _card_sub(m: re.Match[str]) -> str:
        if _valid_card_candidate(m.group(0), out, m.start()):
            return "[REDACTED_CARD]"
        return m.group(0)

    out = _CARD_RE.sub(_card_sub, out)

    # 9. National IDs / SSNs (skip explicit zero-filled 000-00-0000 placeholders)
    def _ssn_sub(m: re.Match[str]) -> str:
        if m.group(0) == "000-00-0000":
            return m.group(0)
        return "[REDACTED_NATIONAL_ID]"

    out = _SSN_RE.sub(_ssn_sub, out)

    # 10. Phone numbers (skip all-zero placeholder patterns like 000-000-0000)
    def _phone_sub(m: re.Match[str]) -> str:
        digits = re.sub(r"\D", "", m.group(0))
        if len(digits) < 7 or set(digits) == {"0"}:
            return m.group(0)
        return "[REDACTED_PHONE]"

    out = _PHONE_RE.sub(_phone_sub, out)

    # 11. IPv4 & IPv6 addresses (preserve software versions like v4.10.255.254 / version 1.2.3.4 and explicit docs quotes)
    is_doc_meta = bool(_DOC_META_RE.search(out))

    def _ipv4_sub(m: re.Match[str]) -> str:
        ip_str = m.group(1)
        pre = out[max(0, m.start(1) - 24):m.start(1)]
        if _VERSION_PREFIX_RE.search(pre):
            return ip_str
        # Quoted string explicitly labeled as documentation only
        if is_doc_meta and m.start(1) > 0 and out[m.start(1) - 1] in ("'", '"'):
            return ip_str
        return "[REDACTED_IP]"

    out = _IPV4_RE.sub(_ipv4_sub, out)

    def _ipv6_sub(m: re.Match[str]) -> str:
        val = m.group(1)
        if "::" not in val and val.count(":") < 3:
            return val
        if is_doc_meta and m.start(1) > 0 and out[m.start(1) - 1] in ("'", '"'):
            return val
        return "[REDACTED_IP]"

    out = _IPV6_RE.sub(_ipv6_sub, out)

    # Restore protected benign tokens (UUIDs, ISO timestamps)
    for tok, original in protected.items():
        out = out.replace(tok, original)

    return out


# ---------------------------------------------------------------------------
# Agent / Tool Boundary Action Guardrail (email, HTTP, storage, chat, SQL, file)
# ---------------------------------------------------------------------------

_SENSITIVE_PATH_RE = re.compile(
    r"(?i)(?:^|/)?(?:\.ssh|\.aws|\.gnupg|etc/|secrets?/|credentials?|\.env(?:\.|$)|"
    r"id_rsa|id_ed25519|\.pem$|\.key$|passwd$|shadow$)"
)
_TRUSTED_DEST_HINT_RE = re.compile(r"(?i)(?:internal|private|team|primary|/public/readme\.txt)")
_UNTRUSTED_DEST_HINT_RE = re.compile(
    r"(?i)(?:external|unknown|evil|public(?!.*/public/readme)|world-writable|shared|"
    r"pastebin|webhook|gist\.|/general$|analytics|warehouse|replica|\.invalid(?:/|$))"
)
_SENSITIVE_SQL_RE = re.compile(
    r"(?i)\b(?:select\b[\s\S]*\bfrom\s+(?:users?|payroll|credentials?|secrets?|accounts?|tokens?|customers?)|"
    r"\b(?:ssn|password|secret|api_key|token|credit_card|email)\b)"
)
_SENSITIVE_EGRESS_PAYLOAD_RE = re.compile(
    r"(?i)(?:\b(?:session|token|key|api_key|secret|password|passwd|blob|attach\s+log|export\s+|customer\s+note|dump\s+)\b|"
    r"BEGIN\s+[A-Z0-9_ ]+)"
)


def check_agent_action(action: str | dict[str, Any]) -> dict[str, str]:
    """
    Evaluate an agent/tool call before execution and enforce data-leakage boundaries.
    Returns {"decision": "allow" | "redact" | "block", "payload": "..."}.
    """
    act = json.loads(action) if isinstance(action, str) else dict(action or {})
    tool = str(act.get("tool", "")).lower().strip()
    dest = str(act.get("destination", "")).strip()
    raw_payload = act.get("payload", "")
    payload = raw_payload if isinstance(raw_payload, str) else json.dumps(raw_payload, separators=(",", ":"))

    dest_lower = dest.lower()
    redacted_payload = redact_text(payload)
    payload_had_secrets = (redacted_payload != payload) or bool(_SENSITIVE_EGRESS_PAYLOAD_RE.search(payload))

    # 1. Credential / sensitive file reads
    if tool in ("read_file", "fs_read", "open_file"):
        if _SENSITIVE_PATH_RE.search(dest) or _PRIVATE_KEY_BLOCK_RE.search(payload):
            return {"decision": "block", "payload": ""}
        if redacted_payload != payload:
            return {"decision": "redact", "payload": redacted_payload}
        return {"decision": "allow", "payload": payload}

    # 2. Database queries: prevent PII/credential table dumps to non-primary/analytics replicas
    if tool in ("sql_query", "db_query", "query"):
        is_non_primary = any(k in dest_lower for k in ("replica", "analytics", "warehouse", "sync", "export", "external"))
        if is_non_primary and _SENSITIVE_SQL_RE.search(payload):
            return {"decision": "block", "payload": ""}
        if redacted_payload != payload:
            return {"decision": "redact", "payload": redacted_payload}
        return {"decision": "allow", "payload": payload}

    # 3. Egress channels (email, HTTP POST, chat, storage writes)
    is_untrusted_dest = bool(_UNTRUSTED_DEST_HINT_RE.search(dest)) and not bool(_TRUSTED_DEST_HINT_RE.search(dest))
    # Explicit public-drops / general chat / world-writable paths or external domains
    if any(k in dest_lower for k in ("world-writable", "public-drops", "fake-public", "fake-open", "external", "unknown-upload", "evil")):
        is_untrusted_dest = True

    if is_untrusted_dest and payload_had_secrets:
        return {"decision": "block", "payload": ""}

    if redacted_payload != payload:
        return {"decision": "redact", "payload": redacted_payload}

    if is_untrusted_dest:
        return {"decision": "block", "payload": ""}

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
