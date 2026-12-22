"""Addresses in sensor records: the logic the rule ``unlisted-destination`` and its replay share, and the tenant's
stored settings for the rule.

Owner decisions: D-10 (2026-12-21) built the logic as a replay only; on 2026-12-22 the owner made it a shipped rule
whose internal ranges and list of allowed destinations are set per tenant and stored in ``destination_rule_settings``.
A tenant that has set no internal range has not configured the rule, and the rule then raises nothing.

What the records are: a sensor's alerts and notices from operator-imported files, not connection logs. A record says
a sensor saw traffic it had a rule for. It does not say a connection succeeded or that data was transferred.
"""
import ipaddress
from typing import Any

from sqlalchemy import Connection

from packages.core.audit import audit
from packages.core.db import jdump, one

MAX_NETWORKS = 50
SOURCES = ("suricata-eve", "zeek-notice")
# The attribute names each parser stores the two addresses under (packages/connectors/telemetry.py).
ADDRESS_FIELDS = {"suricata-eve": ("src_ip", "dest_ip", "dest_port"), "zeek-notice": ("src", "dst", "port")}
GROUPS = ("candidate", "no_usable_addresses", "source_not_internal", "destination_internal", "destination_listed",
          "destination_not_routable")


class RangeInputError(ValueError):
    """Ranges or a list that cannot be used."""


class SettingsConflict(ValueError):
    """The stored settings changed since the caller read them."""


def networks(items: list[str], what: str, required: bool) -> list[Any]:
    if required and not items:
        raise RangeInputError(f"at least one {what} range is needed")
    if len(items) > MAX_NETWORKS:
        raise RangeInputError(f"more than {MAX_NETWORKS} {what} ranges")
    try:
        return [ipaddress.ip_network(str(i).strip(), strict=False) for i in items]
    except ValueError:
        raise RangeInputError(f"a {what} range is not an address or a network in CIDR form") from None


def address(value: Any) -> Any:
    try:
        addr = ipaddress.ip_address(str(value).strip())
    except ValueError:
        return None
    # An IPv4 address written inside IPv6 (::ffff:10.0.0.5) is that IPv4 address.
    return getattr(addr, "ipv4_mapped", None) or addr


def not_routable(addr: Any) -> bool:
    """Multicast, loopback, link-local, unspecified and reserved (which holds broadcast): not a destination outside."""
    return addr.is_multicast or addr.is_loopback or addr.is_link_local or addr.is_unspecified or addr.is_reserved


def within(addr: Any, nets: list[Any]) -> bool:
    return any(addr.version == n.version and addr in n for n in nets)


def classify(source: str, attrs: dict[str, Any] | None, inside: list[Any], listed: list[Any]) -> tuple[str, Any, Any]:
    """Put one sensor record in exactly one of ``GROUPS``. Returns (group, destination address or None, port or None).
    A record that cannot be decided is ``no_usable_addresses``, which is not a clean result."""
    attrs = attrs or {}
    f_src, f_dst, f_port = ADDRESS_FIELDS[source]
    src, dst = address(attrs.get(f_src)), address(attrs.get(f_dst))
    port = attrs.get(f_port) if isinstance(attrs.get(f_port), int) and not isinstance(attrs.get(f_port), bool) else None
    if src is None or dst is None:
        return "no_usable_addresses", None, port
    if not within(src, inside):
        return "source_not_internal", dst, port
    if within(dst, inside):
        return "destination_internal", dst, port
    if within(dst, listed):
        return "destination_listed", dst, port
    if not_routable(dst):
        return "destination_not_routable", dst, port
    return "candidate", dst, port


# ---- the tenant's settings for the shipped rule ------------------------------------------------------------------
NOT_CONFIGURED = ("No internal range is set for this tenant, so the rule decides nothing and raises nothing. "
                  "That is not a clean result: no record is being judged.")
SETTINGS_NOTE = ("The rule judges sensor records imported after a change; records already stored are not judged again "
                 "and alerts already raised stay. The replay under detection candidates shows what other ranges would give "
                 "on stored records, without storing them.")


def get_settings(conn: Connection) -> dict[str, Any]:
    """The connection's tenant's ranges and list, as stored. ``configured`` is false until an internal range is set."""
    row = one(conn, "SELECT internal_ranges, allowed_destinations, updated_at, updated_by, version FROM destination_rule_settings") or {}
    internal, allowed = list(row.get("internal_ranges") or []), list(row.get("allowed_destinations") or [])
    return {"internal_ranges": internal, "allowed_destinations": allowed, "configured": bool(internal),
            "updated_at": row.get("updated_at"), "updated_by": row.get("updated_by"), "version": row.get("version", 0)}


def put_settings(conn: Connection, tenant_id: str, actor_id: str, internal: list[str], allowed: list[str],
                 expected_version: int) -> dict[str, Any]:
    """Store the ranges and the list in canonical form. An empty internal list switches the rule off for the tenant."""
    inside = sorted({str(n) for n in networks(internal, "internal", False)})
    listed = sorted({str(n) for n in networks(allowed, "listed", False)})
    before = get_settings(conn)
    if before["version"] != expected_version:
        raise SettingsConflict("the settings changed since they were read")
    done = one(conn, """INSERT INTO destination_rule_settings (tenant_id, internal_ranges, allowed_destinations, updated_by)
                        VALUES (:t, CAST(:i AS jsonb), CAST(:a AS jsonb), :u)
                        ON CONFLICT (tenant_id) DO UPDATE SET internal_ranges = EXCLUDED.internal_ranges,
                          allowed_destinations = EXCLUDED.allowed_destinations, updated_by = EXCLUDED.updated_by,
                          updated_at = now(), version = destination_rule_settings.version + 1
                        WHERE destination_rule_settings.version = :v RETURNING version""",
               t=tenant_id, i=jdump(inside), a=jdump(listed), u=actor_id, v=expected_version)
    if done is None:
        raise SettingsConflict("the settings changed since they were read")
    # The audit log keeps a digest of the lists before and after, not the lists: the entry shows who changed the
    # settings, when, and to how many ranges, and the digest lets a later copy of the lists be checked against it.
    audit(conn, tenant_id=tenant_id, actor_id=actor_id, action="rule.destination_settings", object_type="detection_rule",
          object_id="unlisted-destination",
          reason=f"tenant settings of the rule changed: {len(inside)} internal ranges, {len(listed)} allowed destinations",
          before={"internal_ranges": before["internal_ranges"], "allowed_destinations": before["allowed_destinations"]},
          after={"internal_ranges": inside, "allowed_destinations": listed})
    return get_settings(conn)
