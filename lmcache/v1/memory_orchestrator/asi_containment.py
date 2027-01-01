# SPDX-License-Identifier: Apache-2.0
"""Fail-closed ASI (L7-L10) containment gate for the KV memory orchestrator.

Defines the operational envelope, deterministic audit telemetry record, and
containment gate contract enforcing monotonic epochs, stage ceilings, OOD drift
gating, tenant quarantine, global kill-switch lockdown, and deterministic
KV-chunk eviction planning.
"""

# Standard
from dataclasses import dataclass
import enum


class ContainmentDecision(str, enum.Enum):
    """Fail-closed containment decision emitted by ``KVContainmentGate``."""

    ALLOW = "ALLOW"
    HOLD = "HOLD"
    REVOKE = "REVOKE"
    QUARANTINED = "QUARANTINED"


@dataclass(frozen=True)
class KVOperationalEnvelope:
    """Immutable ASI operational envelope bounding KV-cache admission.

    Attributes:
        max_bytes: Maximum total KV bytes permitted across all admitted chunks.
        max_ttl_seconds: Maximum positive, finite lifetime (seconds) of a chunk
            before it is considered expired for eviction priority.
        min_epoch: Minimum non-negative epoch accepted by the gate.
        stage_ceiling: Maximum ASI governance stage level permitted.
        allowed_tenants: Non-empty immutable set of authorized tenant IDs.
        ood_drift_threshold: Non-negative, finite out-of-distribution drift
            threshold above which admissions trigger ``HOLD`` or ``REVOKE``.
    """

    max_bytes: int
    max_ttl_seconds: float
    min_epoch: int
    stage_ceiling: int
    allowed_tenants: frozenset[str]
    ood_drift_threshold: float

    def envelope_digest(self) -> str:
        """Return a deterministic SHA-256 hex digest of this operational envelope.

        Returns:
            64-character lowercase hexadecimal SHA-256 digest of the canonical
            JSON representation of all envelope fields.
        """
        raise NotImplementedError


@dataclass(frozen=True)
class ContainmentAuditRecord:
    """Deterministically serializable audit record for containment decisions.

    Attributes:
        decision: Fail-closed ``ContainmentDecision`` taken by the gate.
        reason: Machine-readable reason code and diagnostic context.
        tenant_id: Tenant identifier associated with the event (or ``"*"`` for
            global control-plane events).
        chunk_id: Chunk identifier associated with the event (or ``""`` for
            non-chunk control-plane events).
        epoch: Epoch observed or active at decision time.
        stage_level: Stage level evaluated at decision time.
        ood_drift_score: OOD drift score evaluated at decision time.
        size_bytes: Chunk byte size evaluated at decision time.
        timestamp: Caller-supplied timestamp at decision time.
        envelope_digest: SHA-256 digest of the governing
            ``KVOperationalEnvelope``.
    """

    decision: ContainmentDecision
    reason: str
    tenant_id: str
    chunk_id: str
    epoch: int
    stage_level: int
    ood_drift_score: float
    size_bytes: int
    timestamp: float
    envelope_digest: str

    def to_canonical_dict(self) -> dict[str, str | int | float]:
        """Return a JSON-safe, deterministically ordered dictionary view.

        Non-finite floating-point values (``NaN``, ``+inf``, ``-inf``) captured
        from adversarial inputs are normalized to explicit string tags so
        canonical JSON serialization never fails or emits non-standard tokens.

        Returns:
            Dictionary with deterministic keys and RFC 8259-compliant values.
        """
        raise NotImplementedError

    def to_canonical_json(self) -> str:
        """Serialize this audit record to deterministic compact JSON.

        Returns:
            Canonical UTF-8 JSON string with sorted keys, minimal separators,
            and ``allow_nan=False``.
        """
        raise NotImplementedError


class KVContainmentGate:
    """Fail-closed containment gate for KV-cache admission and eviction.

    All state transitions execute atomically under a single lock to prevent
    TOCTOU races between epoch, stage, quarantine, and kill-switch checks.

    Args:
        envelope: Immutable ``KVOperationalEnvelope`` defining the operational
            bounds for this gate.
    """

    def __init__(self, envelope: KVOperationalEnvelope) -> None:
        raise NotImplementedError

    @property
    def envelope(self) -> KVOperationalEnvelope:
        """Return the immutable operational envelope governing this gate."""
        raise NotImplementedError

    @property
    def current_epoch(self) -> int:
        """Return the current monotonic high-water mark epoch."""
        raise NotImplementedError

    @property
    def kill_switch_active(self) -> bool:
        """Return whether the global fail-closed kill-switch is engaged."""
        raise NotImplementedError

    @property
    def used_bytes(self) -> int:
        """Return the total bytes currently occupied by admitted chunks."""
        raise NotImplementedError

    @property
    def chunk_count(self) -> int:
        """Return the number of currently admitted chunks."""
        raise NotImplementedError

    @property
    def quarantined_tenants(self) -> frozenset[str]:
        """Return an immutable snapshot of currently quarantined tenant IDs."""
        raise NotImplementedError

    @property
    def audit_log(self) -> tuple[ContainmentAuditRecord, ...]:
        """Return an immutable snapshot of emitted containment audit records."""
        raise NotImplementedError

    def admit_chunk(
        self,
        tenant_id: str,
        chunk_id: str,
        size_bytes: int,
        epoch: int,
        stage_level: int,
        ood_drift_score: float,
        now_ts: float,
    ) -> ContainmentAuditRecord:
        """Evaluate and optionally admit a KV chunk under fail-closed rules.

        Rejects (without admitting) any request with malformed/non-finite/
        negative parameters, an active kill-switch, a quarantined or
        unauthorized tenant, an epoch downgrade (``epoch < current_epoch`` or
        ``epoch < envelope.min_epoch``), a stage above ``stage_ceiling``,
        OOD drift above ``ood_drift_threshold`` (``HOLD`` in the warning band,
        ``REVOKE`` at or above ``2 * ood_drift_threshold``), cross-tenant chunk
        collision, or capacity overflow.

        Args:
            tenant_id: Non-empty tenant identifier requesting admission.
            chunk_id: Non-empty unique chunk identifier.
            size_bytes: Positive integer size of the chunk in bytes.
            epoch: Epoch presented with the admission request.
            stage_level: Non-negative ASI stage level of the request.
            ood_drift_score: Non-negative, finite OOD drift score.
            now_ts: Non-negative, finite timestamp for TTL and access tracking.

        Returns:
            Deterministic ``ContainmentAuditRecord`` capturing the decision.
        """
        raise NotImplementedError

    def plan_deterministic_eviction(
        self, required_bytes: int, now_ts: float
    ) -> list[str]:
        """Plan deterministic chunk evictions to reclaim ``required_bytes``.

        Candidates are ordered strictly by ``(expired_first, last_access_ts,
        chunk_id)`` where expired chunks (``now_ts - admitted_ts >=
        envelope.max_ttl_seconds``) precede non-expired chunks, independent of
        hash or insertion order.

        Args:
            required_bytes: Non-negative integer number of bytes to reclaim.
            now_ts: Non-negative, finite timestamp used to evaluate expiration.

        Returns:
            Ordered list of chunk IDs whose cumulative sizes cover at least
            ``required_bytes`` (or all tracked chunks if total bytes are less
            than ``required_bytes``).

        Raises:
            ValueError: If ``required_bytes`` is negative/non-integer or
                ``now_ts`` is negative or non-finite.
        """
        raise NotImplementedError

    def trigger_kill_switch(self, reason: str, now_ts: float) -> ContainmentAuditRecord:
        """Engage the global fail-closed kill-switch immediately.

        Once engaged, all subsequent ``admit_chunk`` calls fail closed until
        ``reset_kill_switch`` is invoked with a strictly greater epoch.

        Args:
            reason: Non-empty reason explaining why the kill-switch was engaged.
            now_ts: Non-negative, finite timestamp of the trigger event.

        Returns:
            ``ContainmentAuditRecord`` with ``ContainmentDecision.REVOKE``.

        Raises:
            ValueError: If ``reason`` is empty/non-string or ``now_ts`` is
                negative or non-finite.
        """
        raise NotImplementedError

    def reset_kill_switch(
        self, new_epoch: int, reason: str, now_ts: float
    ) -> ContainmentAuditRecord:
        """Disengage an active kill-switch with a strictly monotonic epoch.

        If ``new_epoch <= current_epoch`` or any argument is invalid, the
        kill-switch remains engaged and ``ValueError`` is raised.

        Args:
            new_epoch: Integer strictly greater than ``current_epoch``.
            reason: Non-empty audit reason authorizing the reset.
            now_ts: Non-negative, finite timestamp of the reset event.

        Returns:
            ``ContainmentAuditRecord`` with ``ContainmentDecision.ALLOW``
            recording the epoch advancement and reset.

        Raises:
            ValueError: If ``new_epoch <= current_epoch``, ``reason`` is
                empty/non-string, or ``now_ts`` is negative or non-finite.
        """
        raise NotImplementedError

    def quarantine_tenant(
        self, tenant_id: str, reason: str, now_ts: float
    ) -> ContainmentAuditRecord:
        """Immediately quarantine a tenant and purge its admitted chunks.

        Subsequent ``admit_chunk`` requests for ``tenant_id`` fail closed with
        ``ContainmentDecision.QUARANTINED``.

        Args:
            tenant_id: Non-empty tenant identifier to quarantine.
            reason: Non-empty reason explaining the quarantine action.
            now_ts: Non-negative, finite timestamp of the quarantine event.

        Returns:
            ``ContainmentAuditRecord`` with ``ContainmentDecision.QUARANTINED``.

        Raises:
            ValueError: If ``tenant_id`` or ``reason`` is empty/non-string, or
                ``now_ts`` is negative or non-finite.
        """
        raise NotImplementedError

    def advance_epoch(self, new_epoch: int) -> None:
        """Advance the monotonic high-water mark epoch.

        Advancing the epoch never disengages an active kill-switch or clears
        tenant quarantines.

        Args:
            new_epoch: Integer strictly greater than ``current_epoch``.

        Raises:
            ValueError: If ``new_epoch`` is not an integer or is
                ``<= current_epoch``.
        """
        raise NotImplementedError
