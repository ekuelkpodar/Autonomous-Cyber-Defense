import hashlib
from typing import Any

from packages.core.db import jdump


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_json(value: Any) -> str:
    return sha256_bytes(jdump(value).encode())
