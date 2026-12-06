"""Allowlisted HTTPS fetch for public feeds. No arbitrary URLs, no redirects, bounded size."""
from urllib.parse import urlparse

import httpx

MAX_BYTES = 20_000_000


class FetchRefused(Exception):
    pass


def fetch_json_bytes(url: str, allowed_hosts: tuple[str, ...], timeout: float = 30.0) -> bytes:
    parsed = urlparse(url)
    if parsed.scheme != "https" or parsed.hostname not in allowed_hosts or parsed.port not in (None, 443):
        raise FetchRefused(f"URL not permitted by connector allowlist: {parsed.hostname}")
    with httpx.Client(follow_redirects=False, timeout=timeout) as client:
        with client.stream("GET", url, headers={"Accept": "application/json",
                                                "User-Agent": "acip-feed-client"}) as resp:
            if resp.status_code != 200:
                raise FetchRefused(f"unexpected status {resp.status_code}")
            ctype = resp.headers.get("content-type", "")
            if "json" not in ctype:
                raise FetchRefused(f"unexpected content type {ctype!r}")
            buf = bytearray()
            for chunk in resp.iter_bytes():
                buf.extend(chunk)
                if len(buf) > MAX_BYTES:
                    raise FetchRefused("response exceeds size limit")
            return bytes(buf)
