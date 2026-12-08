"""Version ordering for the package ecosystems whose rules are published and unambiguous.

The matcher's own comparison (dotted numbers) cannot order ``2.0.0-rc1``, ``1.0.post1`` or
``1:2.3-4+deb13u1``. Each scheme here turns a version string into a sort key, or None when the
string is not a version of that scheme; None always means "undecidable", never a guess.

* ``semver``: Semantic Versioning 2.0.0 precedence (a pre-release sorts before its release, build
  metadata is ignored). A leading ``v`` and one or two missing components are tolerated.
* ``pep440``: Python's version scheme, through the ``packaging`` library.
* ``debian``: the dpkg algorithm (epoch, upstream version, revision; ``~`` sorts before everything).

Not covered, and therefore still undecidable: RPM, Maven, RubyGems, NuGet and Alpine ordering.
"""
import re
from collections.abc import Callable
from functools import cmp_to_key
from typing import Any

from packaging.version import InvalidVersion, Version

_SEMVER = re.compile(r"v?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:-([0-9A-Za-z.\-]+))?(?:\+[0-9A-Za-z.\-]+)?")
_DEB = re.compile(r"(?:(\d+):)?([0-9][A-Za-z0-9.+~\-]*?)(?:-([A-Za-z0-9.+~]+))?")
MAX_LEN = 100


def semver_key(v: str) -> Any:
    m = _SEMVER.fullmatch(v.strip()) if v and len(v) <= MAX_LEN else None
    if not m:
        return None
    core = tuple(int(x or 0) for x in m.group(1, 2, 3))
    if m.group(4) is None:
        return (core, 1, ())                     # a release sorts after all of its pre-releases
    ids = m.group(4).split(".")
    if any(not i for i in ids):
        return None
    # Numeric identifiers sort numerically and before alphanumeric ones; a shorter list sorts first.
    return (core, 0, tuple((0, int(i), "") if i.isdigit() else (1, 0, i) for i in ids))


def pep440_key(v: str) -> Any:
    try:
        return Version(v.strip()) if v and len(v) <= MAX_LEN else None
    except InvalidVersion:
        return None


def _deb_order(ch: str) -> int:
    if ch == "~":
        return -1
    if ch.isalpha():
        return ord(ch)
    return ord(ch) + 256


def _deb_cmp_part(a: str, b: str) -> int:
    i = j = 0
    while i < len(a) or j < len(b):
        # Non-digit prefix, compared character by character with the dpkg ordering.
        while (i < len(a) and not a[i].isdigit()) or (j < len(b) and not b[j].isdigit()):
            x = _deb_order(a[i]) if i < len(a) and not a[i].isdigit() else 0
            y = _deb_order(b[j]) if j < len(b) and not b[j].isdigit() else 0
            if x != y:
                return -1 if x < y else 1
            i += i < len(a) and not a[i].isdigit()
            j += j < len(b) and not b[j].isdigit()
        si, sj = i, j
        while i < len(a) and a[i].isdigit():
            i += 1
        while j < len(b) and b[j].isdigit():
            j += 1
        x, y = int(a[si:i] or 0), int(b[sj:j] or 0)
        if x != y:
            return -1 if x < y else 1
    return 0


class _Deb:
    __slots__ = ("epoch", "upstream", "revision")

    def __init__(self, epoch: int, upstream: str, revision: str):
        self.epoch, self.upstream, self.revision = epoch, upstream, revision

    def _cmp(self, other: "_Deb") -> int:
        if self.epoch != other.epoch:
            return -1 if self.epoch < other.epoch else 1
        return _deb_cmp_part(self.upstream, other.upstream) or _deb_cmp_part(self.revision, other.revision)


_deb_sort = cmp_to_key(lambda a, b: a._cmp(b))


def debian_key(v: str) -> Any:
    m = _DEB.fullmatch(v.strip()) if v and len(v) <= MAX_LEN else None
    if not m:
        return None
    return _deb_sort(_Deb(int(m.group(1) or 0), m.group(2), m.group(3) or ""))


SCHEMES: dict[str, Callable[[str], Any]] = {"semver": semver_key, "pep440": pep440_key, "debian": debian_key}
# Package URL type -> scheme, where the ecosystem's ordering is one of the above.
PURL_SCHEME = {"npm": "semver", "cargo": "semver", "golang": "semver", "hex": "semver", "pub": "semver",
               "pypi": "pep440", "deb": "debian"}


def scheme_for(purl: str | None, range_type: str | None) -> str | None:
    """Which scheme orders the versions of an advisory entry: the ecosystem's own when known,
    otherwise Semantic Versioning when the advisory declares its range to be SEMVER."""
    ptype = purl[4:].split("/", 1)[0] if purl and purl.startswith("pkg:") else None
    return PURL_SCHEME.get(ptype or "") or ("semver" if range_type == "SEMVER" else None)
