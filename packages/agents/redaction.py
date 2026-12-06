"""Input minimization before any provider call: strip credentials and personal identifiers."""
import re
from typing import Any

PATTERNS = [
    (re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"), "[REDACTED_EMAIL]"),
    (re.compile(r"(?i)\b(bearer|token|apikey|api_key|password|passwd|secret)\b(\s*[:=]\s*|\s+)\S+"),
     r"\1 [REDACTED_SECRET]"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED_KEY]"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}\b"), "[REDACTED_JWT]"),
    (re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), "[REDACTED_ID]"),
]
SENSITIVE_KEYS = re.compile(r"(?i)(password|passwd|secret|token|api[_-]?key|credential|authorization)")


def redact_text(s: str) -> str:
    for pat, repl in PATTERNS:
        s = pat.sub(repl, s)
    return s


def redact(value: Any) -> Any:
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, list):
        return [redact(v) for v in value]
    if isinstance(value, dict):
        return {k: ("[REDACTED_SECRET]" if SENSITIVE_KEYS.search(str(k)) else redact(v)) for k, v in value.items()}
    return value
