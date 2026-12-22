"""What PostgreSQL cannot hold, found before it is sent there.

A text or jsonb value cannot contain NUL, and a string with half a surrogate pair cannot be encoded as UTF-8; jsonb has
no NaN or infinity. A caller's document can carry all of these in valid JSON. Contracts refuse them (`problem`), and a
record that is kept although it was rejected, in quarantine, is stored with them replaced (`scrub`)."""
import math
from typing import Any

REPLACEMENT = "\ufffd"


def _bad_text(s: str) -> bool:
    if s.isascii():
        return "\x00" in s
    return "\x00" in s or any("\ud800" <= ch <= "\udfff" for ch in s)


def problem(value: Any) -> str | None:
    """Why this value could not be stored, or None. Walks lists and dicts without recursion."""
    stack = [value]
    while stack:
        v = stack.pop()
        if isinstance(v, str):
            if _bad_text(v):
                return "text contains a character that cannot be stored (NUL or half of a surrogate pair)"
        elif isinstance(v, float):
            if not math.isfinite(v):
                return "a number is not finite"
        elif isinstance(v, dict):
            for k, item in v.items():
                if isinstance(k, str) and _bad_text(k):
                    return "a field name contains a character that cannot be stored"
                stack.append(item)
        elif isinstance(v, (list, tuple)):
            stack.extend(v)
    return None


def text(s: str) -> str:
    """The string with NUL and halves of surrogate pairs replaced."""
    if not _bad_text(s):
        return s
    return "".join(REPLACEMENT if ch == "\x00" or "\ud800" <= ch <= "\udfff" else ch for ch in s)


def scrub(value: Any, depth: int = 0) -> Any:
    """A copy that can be stored: bad characters replaced, non-finite numbers and anything nested too deep set to None."""
    if isinstance(value, str):
        return text(value)
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if depth > 64:
        return None
    if isinstance(value, dict):
        return {(text(k) if isinstance(k, str) else str(k)): scrub(v, depth + 1) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [scrub(v, depth + 1) for v in value]
    return value
