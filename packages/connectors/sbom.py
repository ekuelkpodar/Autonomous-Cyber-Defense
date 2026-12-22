"""CycloneDX and SPDX JSON parsing for SBOM import.

An SBOM is tenant-supplied, untrusted data. Nothing in it is fetched, executed or resolved against
the network. Only what the matcher can use is kept: name, version, package URL, CPE and the hashes
the document states. A vendor or product is taken from a CPE when the document carries one and is
never guessed from a package URL.

Hashes: the platform never holds the packaged artifact, so a component hash is checked for form and
compared with other statements about the same package, never confirmed against the artifact itself.
The one hash that can be verified here is the document's own: ``file_sha256`` of the uploaded bytes
against a digest the uploader obtained elsewhere.
"""
import hashlib
import re
from typing import Any
from urllib.parse import unquote

from packages.connectors.cpe import parse_cpe23

PARSER_VERSION = "cyclonedx-json-1.1"
SPDX_PARSER_VERSION = "spdx-json-1.0"
SPEC_VERSIONS = ("1.4", "1.5", "1.6")
SPDX_VERSIONS = ("SPDX-2.2", "SPDX-2.3")
# Algorithm (CycloneDX spelling) -> number of hex characters.
HASH_HEX = {"MD5": 32, "SHA-1": 40, "SHA-256": 64, "SHA-384": 96, "SHA-512": 128, "SHA3-256": 64, "SHA3-384": 96,
            "SHA3-512": 128, "BLAKE2b-256": 64, "BLAKE2b-384": 96, "BLAKE2b-512": 128, "BLAKE3": 64}
_SPDX_ALG = {"MD5": "MD5", "SHA1": "SHA-1", "SHA256": "SHA-256", "SHA384": "SHA-384", "SHA512": "SHA-512",
             "SHA3-256": "SHA3-256", "SHA3-384": "SHA3-384", "SHA3-512": "SHA3-512", "BLAKE2B-256": "BLAKE2b-256",
             "BLAKE2B-384": "BLAKE2b-384", "BLAKE2B-512": "BLAKE2b-512", "BLAKE3": "BLAKE3"}
_SPDX_ALG_NOT_KEPT = {"SHA224", "MD2", "MD4", "MD6", "ADLER32"}     # valid in SPDX, not recorded here
MAX_HASHES = 20
_HEX = re.compile(r"^[0-9a-f]+$")
MAX_COMPONENTS = 20000
MAX_DEPTH = 10
_TYPE = re.compile(r"^[a-z][a-z0-9.+-]*$")


class SbomError(ValueError):
    """The document as a whole is not a usable CycloneDX JSON SBOM."""


def parse_purl(purl: str) -> dict[str, Any]:
    """Parse ``pkg:type/namespace/name@version?qualifiers#subpath``. Raises ValueError if malformed."""
    if not isinstance(purl, str) or len(purl) > 1000 or not purl.startswith("pkg:"):
        raise ValueError("a package URL starts with 'pkg:'")
    rest = purl[4:].lstrip("/")
    rest, _, subpath = rest.partition("#")
    rest, _, query = rest.partition("?")
    ptype, sep, path = rest.partition("/")
    ptype = ptype.lower()
    if not sep or not _TYPE.match(ptype):
        raise ValueError("package URL has no valid type")
    # The version follows the last "@", unless that "@" opens a path segment: "@angular/core" is an npm scope, not a
    # package without a name followed by a version.
    cut = path.rfind("@")
    path, at, version = (path[:cut], "@", path[cut + 1:]) if cut > 0 and path[cut - 1] != "/" else (path, "", "")
    segments = [unquote(s) for s in path.strip("/").split("/")]
    if not segments or any(not s for s in segments):
        raise ValueError("package URL has no name")
    if at and not version:
        raise ValueError("package URL has an empty version")
    qualifiers = {}
    for pair in filter(None, query.split("&")):
        k, eq, v = pair.partition("=")
        if not eq or not k:
            raise ValueError("package URL has a malformed qualifier")
        qualifiers[k.lower()] = unquote(v)
    return {"type": ptype, "namespace": "/".join(segments[:-1]) or None, "name": segments[-1],
            "version": unquote(version) or None, "qualifiers": qualifiers, "subpath": unquote(subpath) or None}


def purl_base(purl: str | None) -> str | None:
    """``pkg:type/namespace/name`` without version, qualifiers or subpath, as the matcher compares
    it; None when there is no usable package URL. Everything is lower-cased (and PyPI names get
    ``_`` and ``.`` folded to ``-``, as that index does). Lower-casing is exact for npm, PyPI,
    NuGet and most others; for the few case-sensitive types it can equate two names that differ
    only in case, which is why this is a comparison key and never shown as the package's name."""
    if not purl:
        return None
    try:
        p = parse_purl(purl)
    except ValueError:
        return None
    name = p["name"].lower()
    if p["type"] == "pypi":
        name = re.sub(r"[-_.]+", "-", name)
    return "pkg:" + "/".join(x for x in (p["type"], (p["namespace"] or "").lower(), name) if x)


def file_sha256(raw: bytes) -> str:
    """SHA-256 of the document exactly as it was uploaded."""
    return hashlib.sha256(raw).hexdigest()


def _hashes(raw: Any) -> dict[str, str]:
    """``[{"alg", "content"}]`` -> {algorithm: lower-case hex}. Raises ValueError when a hash is not
    a hash: an unknown algorithm, a value that is not hex of that algorithm's length, or one
    algorithm given two different values."""
    if raw is None:
        return {}
    if not isinstance(raw, list) or len(raw) > MAX_HASHES:
        raise ValueError(f"hashes must be a list of at most {MAX_HASHES} entries")
    out: dict[str, str] = {}
    for h in raw:
        if not isinstance(h, dict) or not isinstance(h.get("alg"), str) or not isinstance(h.get("content"), str):
            raise ValueError("a hash needs an algorithm and a value")
        alg, value = h["alg"], h["content"].strip().lower()
        if alg not in HASH_HEX:
            raise ValueError("hash algorithm is not recognised")
        if len(value) != HASH_HEX[alg] or not _HEX.match(value):
            raise ValueError(f"{alg} hash is not {HASH_HEX[alg]} hexadecimal characters")
        if out.setdefault(alg, value) != value:
            raise ValueError(f"two different {alg} hashes for one component")
    return out


def _conflict(a: dict[str, str], b: dict[str, str]) -> str | None:
    """The first algorithm for which two statements about one package disagree."""
    return next((alg for alg in sorted(a) if alg in b and a[alg] != b[alg]), None)


def _flatten(components: Any, depth: int = 0) -> list[Any]:
    if not isinstance(components, list):
        raise SbomError("'components' must be a list")
    if depth > MAX_DEPTH:
        raise SbomError(f"components are nested deeper than {MAX_DEPTH} levels")
    out: list[Any] = []
    for c in components:
        out.append(c)
        if isinstance(c, dict) and c.get("components") is not None:
            out += _flatten(c["components"], depth + 1)
        if len(out) > MAX_COMPONENTS:
            raise SbomError(f"more than {MAX_COMPONENTS} components")
    return out


def parse_cyclonedx(doc: Any) -> dict[str, Any]:
    """Return {"meta", "components", "rejected"}. ``rejected`` holds (reason, raw) pairs for single
    components that cannot be used; the rest of the document is still imported."""
    if not isinstance(doc, dict) or doc.get("bomFormat") != "CycloneDX":
        raise SbomError("not a CycloneDX JSON document (bomFormat must be 'CycloneDX')")
    if doc.get("specVersion") not in SPEC_VERSIONS:
        raise SbomError(f"unsupported specVersion; supported: {', '.join(SPEC_VERSIONS)}")
    subject = (doc.get("metadata") or {}).get("component") or {}
    meta = {"spec_version": doc["specVersion"], "serial_number": str(doc.get("serialNumber") or "")[:200] or None,
            "bom_version": doc.get("version") if isinstance(doc.get("version"), int) else None,
            "timestamp": str((doc.get("metadata") or {}).get("timestamp") or "")[:40] or None,
            "subject": str(subject.get("name") or "")[:300] or None if isinstance(subject, dict) else None}
    accepted: dict[tuple[str, str | None], dict[str, Any]] = {}
    rejected: list[tuple[str, Any]] = []
    for raw in _flatten([] if doc.get("components") is None else doc["components"]):
        comp = {k: v for k, v in raw.items() if k != "components"} if isinstance(raw, dict) else raw
        try:
            c = _component(comp)
        except ValueError as e:
            rejected.append((str(e), comp))
            continue
        _keep(accepted, rejected, c, comp)
    return {"format": "cyclonedx", "parser_version": PARSER_VERSION, "meta": meta,
            "components": list(accepted.values()), "rejected": rejected}


def _keep(accepted: dict[tuple[str, str | None], dict[str, Any]], rejected: list[tuple[str, Any]],
          c: dict[str, Any], raw: Any) -> None:
    """The same package listed twice counts once, unless the two entries state different hashes."""
    first = accepted.setdefault((c["display_name"], c["version"]), c)
    if first is c:
        return
    alg = _conflict(first["hashes"], c["hashes"])
    if alg:
        rejected.append((f"listed twice with different {alg} hashes", raw))
    else:
        first["hashes"] = {**c["hashes"], **first["hashes"]}


def parse_spdx(doc: Any) -> dict[str, Any]:
    """SPDX 2.2 / 2.3 JSON, same result shape as ``parse_cyclonedx``. Packages are the components;
    files, snippets, licences and relationships other than DESCRIBES are not read. The package the
    document describes is the subject and is not listed as a component of itself."""
    if not isinstance(doc, dict) or not isinstance(doc.get("spdxVersion"), str):
        raise SbomError("not an SPDX JSON document (no spdxVersion)")
    if doc["spdxVersion"] not in SPDX_VERSIONS:
        raise SbomError(f"unsupported spdxVersion; supported: {', '.join(SPDX_VERSIONS)}")
    packages = [] if doc.get("packages") is None else doc["packages"]
    if not isinstance(packages, list):
        raise SbomError("'packages' must be a list")
    if len(packages) > MAX_COMPONENTS:
        raise SbomError(f"more than {MAX_COMPONENTS} components")
    described = {d for d in (doc.get("documentDescribes") or []) if isinstance(d, str)} \
        if isinstance(doc.get("documentDescribes"), list) else set()
    for rel in doc.get("relationships") if isinstance(doc.get("relationships"), list) else []:
        if isinstance(rel, dict) and rel.get("spdxElementId") == "SPDXRef-DOCUMENT" \
                and rel.get("relationshipType") == "DESCRIBES" and isinstance(rel.get("relatedSpdxElement"), str):
            described.add(rel["relatedSpdxElement"])
    created = (doc.get("creationInfo") or {}).get("created") if isinstance(doc.get("creationInfo"), dict) else None
    subject = next((p.get("name") for p in packages if isinstance(p, dict) and p.get("SPDXID") in described
                    and isinstance(p.get("name"), str)), None)
    meta = {"spec_version": doc["spdxVersion"], "serial_number": str(doc.get("documentNamespace") or "")[:200] or None,
            "bom_version": None, "timestamp": str(created or "")[:40] or None,
            "subject": str(subject or doc.get("name") or "")[:300] or None}
    accepted: dict[tuple[str, str | None], dict[str, Any]] = {}
    rejected: list[tuple[str, Any]] = []
    for raw in packages:
        if isinstance(raw, dict) and raw.get("SPDXID") in described:
            continue
        try:
            c = _component(_spdx_package(raw))
        except ValueError as e:
            rejected.append((str(e), raw))
            continue
        _keep(accepted, rejected, c, raw)
    return {"format": "spdx", "parser_version": SPDX_PARSER_VERSION, "meta": meta,
            "components": list(accepted.values()), "rejected": rejected}


def _spdx_package(raw: Any) -> Any:
    """Re-express one SPDX package in the field names ``_component`` reads."""
    if not isinstance(raw, dict):
        return raw
    refs = raw.get("externalRefs")
    if refs is not None and not isinstance(refs, list):
        raise ValueError("externalRefs must be a list")
    purls, cpes = set(), set()
    for ref in refs or []:
        if not isinstance(ref, dict) or not isinstance(ref.get("referenceLocator"), str):
            raise ValueError("an external reference needs a locator")
        if ref.get("referenceType") == "purl":
            purls.add(ref["referenceLocator"])
        elif ref.get("referenceType") == "cpe23Type":
            cpes.add(ref["referenceLocator"])
    if len(purls) > 1:
        raise ValueError("more than one package URL for one package")
    sums = raw.get("checksums")
    if sums is not None and not isinstance(sums, list):
        raise ValueError("checksums must be a list")
    hashes = []
    for s in sums or []:
        if not isinstance(s, dict) or not isinstance(s.get("algorithm"), str):
            raise ValueError("a hash needs an algorithm and a value")
        alg = s["algorithm"].upper().replace("_", "-")
        if alg.replace("-", "") in _SPDX_ALG_NOT_KEPT:
            continue
        hashes.append({"alg": _SPDX_ALG.get(alg, alg), "content": s.get("checksumValue")})
    purpose = raw.get("primaryPackagePurpose")
    # Tools often list several guessed CPEs for one package. One is a statement; several are not,
    # so none is used and the package is matched by its package URL instead.
    return {"name": raw.get("name"), "version": raw.get("versionInfo"), "purl": next(iter(purls), None),
            "cpe": next(iter(cpes)) if len(cpes) == 1 else None, "bom-ref": raw.get("SPDXID"),
            "type": purpose.lower() if isinstance(purpose, str) else None, "hashes": hashes or None}


def parse_sbom(doc: Any) -> dict[str, Any]:
    """Parse either supported format, chosen by the document's own marker."""
    if isinstance(doc, dict) and "spdxVersion" in doc and "bomFormat" not in doc:
        return parse_spdx(doc)
    if isinstance(doc, dict) and doc.get("bomFormat") == "CycloneDX":
        return parse_cyclonedx(doc)
    raise SbomError("not a CycloneDX or SPDX JSON document (expected bomFormat 'CycloneDX' or an spdxVersion)")


def _text(raw: dict[str, Any], key: str, limit: int) -> str | None:
    v = raw.get(key)
    if v is None:
        return None
    if not isinstance(v, str) or len(v) > limit:
        raise ValueError(f"{key} must be text of at most {limit} characters")
    return v.strip() or None


def _component(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise ValueError("component is not an object")
    name, version = _text(raw, "name", 300), _text(raw, "version", 200)
    if not name:
        raise ValueError("component has no name")
    purl, cpe = _text(raw, "purl", 1000), _text(raw, "cpe", 500)
    vendor = product = None
    if purl:
        p = parse_purl(purl)
        if p["version"] and version and p["version"] != version:
            raise ValueError("package URL version differs from the component version")
        version = version or p["version"]
    if cpe:
        parsed = parse_cpe23(cpe)
        if parsed is None:
            raise ValueError("cpe is not a CPE 2.3 name with a vendor and product")
        vendor, product = parsed["vendor"], parsed["product"]
        if version and parsed["version"] not in ("*", "-") and parsed["version"] != version.lower():
            raise ValueError("cpe version differs from the component version")
    group = _text(raw, "group", 300)
    return {"name": name, "version": version, "purl": purl, "cpe": cpe, "vendor": vendor, "product": product,
            "bom_ref": _text(raw, "bom-ref", 500), "type": _text(raw, "type", 50), "hashes": _hashes(raw.get("hashes")),
            "display_name": f"{group}/{name}" if group else name}
