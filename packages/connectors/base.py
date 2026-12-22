"""Connector contract. All MVP connectors are read-only."""
from dataclasses import dataclass, field
from typing import Any, Protocol


@dataclass(frozen=True)
class ConnectorSpec:
    source_id: str
    version: str
    title: str
    tenant_scope: str            # "shared-public" or "tenant"
    supported_event_classes: tuple[str, ...]
    required_permissions: tuple[str, ...]
    rate_limit: str
    checkpoint_type: str
    data_classification: str     # public | synthetic | tenant
    license: str
    integration_status: str      # planned | fixture-only | integrated read-only | validated
    mode: str                    # offline-snapshot | live | import
    freshness_slo_hours: int | None = None
    allowed_hosts: tuple[str, ...] = field(default_factory=tuple)


class Connector(Protocol):
    spec: ConnectorSpec

    def discover_schema(self) -> dict[str, Any]: ...
    def fetch(self, cursor: str | None, limit: int) -> tuple[list[dict[str, Any]], str | None]: ...
    def normalize(self, record: dict[str, Any]) -> dict[str, Any]: ...
    def health(self) -> dict[str, Any]: ...


class RecordRejected(ValueError):
    """Raised by normalize() for a malformed record; the record is quarantined, not dropped."""


class RecordWithdrawn(RecordRejected):
    """The source itself took the record back. It is still quarantined and counted as rejected, and what an earlier
    copy of it said about affected products is no longer used."""

    def __init__(self, reason: str, external_id: str, modified: Any = None) -> None:
        super().__init__(reason)
        self.external_id, self.modified = external_id, modified
