"""Shared reading of operator-supplied JSON documents in this platform's own neutral formats.

Nothing here fetches anything. A document is refused whole on the first entry that cannot be read: a file is never
cut, and no field outside the caller's allow-list is looked at.
"""
import hashlib
import json
from datetime import datetime
from typing import Any

from packages.core import storable


class DocumentError(Exception):
    def __init__(self, code: str, message: str, status: int = 422):
        self.code, self.message, self.status = code, message, status


def load(content: str, fmt: str, list_field: str, limit: int) -> tuple[str, dict[str, Any], list[Any]]:
    """(sha256 of the text, the document, its list)."""
    digest = hashlib.sha256(content.encode("utf-8", "surrogatepass")).hexdigest()
    try:
        doc = json.loads(content)
    except (ValueError, RecursionError):
        raise DocumentError("invalid_document", "The file is not JSON.") from None
    if not isinstance(doc, dict) or doc.get("format") != fmt or not isinstance(doc.get(list_field), list):
        raise DocumentError("invalid_document", f"Not a document in the format {fmt} with a list '{list_field}'.")
    if len(doc[list_field]) > limit:
        raise DocumentError("too_many_entries", f"More than {limit} entries; the file is refused, not cut.")
    return digest, doc, doc[list_field]


def text(obj: Any, field: str, where: str, maximum: int, required: bool = True) -> str | None:
    v = obj.get(field) if isinstance(obj, dict) else None
    if v is None and not required:
        return None
    if not isinstance(v, str) or not 1 <= len(v) <= maximum or storable.problem(v):
        raise DocumentError("invalid_entry", f"{where} has no usable '{field}' (text of 1 to {maximum} characters).")
    return v


def choice(obj: Any, field: str, where: str, allowed: tuple[str, ...]) -> str:
    v = obj.get(field) if isinstance(obj, dict) else None
    if not isinstance(v, str) or v not in allowed:
        raise DocumentError("invalid_entry", f"{where}: '{field}' must be one of {', '.join(allowed)}.")
    return v


def flag(obj: Any, field: str, where: str, required: bool = False) -> bool | None:
    v = obj.get(field) if isinstance(obj, dict) else None
    if v is None and not required:
        return None
    if not isinstance(v, bool):
        raise DocumentError("invalid_entry", f"{where}: '{field}' must be true or false.")
    return v


def moment(obj: Any, field: str, where: str, required: bool = True) -> datetime | None:
    v = obj.get(field) if isinstance(obj, dict) else None
    if v is None and not required:
        return None
    try:
        at = datetime.fromisoformat(v.replace("Z", "+00:00")) if isinstance(v, str) and len(v) <= 40 else None
    except ValueError:
        at = None
    if at is None or at.tzinfo is None or not 2000 <= at.year <= 2100:
        raise DocumentError("invalid_entry", f"{where}: '{field}' must be a date and time with a time zone.")
    return at


def sha256(obj: Any, field: str, where: str) -> str:
    v = obj.get(field) if isinstance(obj, dict) else None
    if not isinstance(v, str) or len(v) != 64 or any(c not in "0123456789abcdef" for c in v):
        raise DocumentError("invalid_entry", f"{where}: '{field}' must be a SHA-256 digest in lower-case hexadecimal.")
    return v
