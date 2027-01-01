# SPDX-License-Identifier: Apache-2.0
"""Fail-closed ASI (L7-L10) containment gate for the KV memory orchestrator.

Defines the operational envelope, deterministic audit telemetry record, and
containment gate contract enforcing monotonic epochs, stage ceilings, OOD drift
gating, tenant quarantine, global kill-switch lockdown, and deterministic
KV-chunk eviction planning.
"""

# Standard
from dataclasses import dataclass
from typing import TypeGuard
import enum
import hashlib
import json
import math
import threading


def _is_strict_int(value: object) -> TypeGuard[int]:
    """Return True iff ``value`` is an ``int`` and not a ``bool``."""
    return isinstance(value, int) and not isinstance(value, bool)


def _is_finite_number(value: object) -> TypeGuard[int | float]:
    """Return True iff ``value`` is a non-bool finite ``int`` or ``float``."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    return math.isfinite(float(value))


def _normalize_float_for_json(value: float) -> float | str:
    """Convert a float to a JSON-safe finite float or explicit non-finite tag."""
    if _is_finite_number(value):
        return float(value)
    if isinstance(value, float):
        if math.isnan(value):
            return "NON_FINITE:nan"
        if math.isinf(value):
            return "NON_FINITE:inf" if value > 0 else "NON_FINITE:-inf"
    return f"INVALID_FLOAT:{type(value).__name__}"


def _safe_int_for_record(value: object) -> int:
    """Coerce an untrusted integer argument to ``int`` for audit recording."""
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    return -1


def _safe_float_for_record(value: object) -> float:
    """Coerce an untrusted numeric argument to ``float`` for audit recording."""
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return float(value)
    return float("nan")


def _validate_non_empty_str(value: object, name: str) -> str:
    """Validate that ``value`` is a non-empty, non-whitespace string."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} must be a non-empty string")
    return value


def _validate_non_negative_finite_ts(value: object, name: str) -> float:
    """Validate that ``value`` is a non-negative, finite timestamp."""
    if not _is_finite_number(value):
        raise ValueError(f"{name} must be a finite number")
    ts = float(value)
    if ts < 0.0:
        raise ValueError(f"{name} must be >= 0.0")
    return ts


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

    def __post_init__(self) -> None:
        if not _is_strict_int(self.max_bytes) or self.max_bytes <= 0:
            raise ValueError("max_bytes must be a positive integer")
        if (
            not _is_finite_number(self.max_ttl_seconds)
            or float(self.max_ttl_seconds) <= 0.0
        ):
            raise ValueError("max_ttl_seconds must be a positive finite number")
        if not _is_strict_int(self.min_epoch) or self.min_epoch < 0:
            raise ValueError("min_epoch must be a non-negative integer")
        if not _is_strict_int(self.stage_ceiling) or self.stage_ceiling < 0:
            raise ValueError("stage_ceiling must be a non-negative integer")
        if not isinstance(self.allowed_tenants, frozenset) or not self.allowed_tenants:
            raise ValueError("allowed_tenants must be a non-empty frozenset[str]")
        for tenant in self.allowed_tenants:
            if not isinstance(tenant, str) or not tenant.strip():
                raise ValueError("allowed_tenants must contain non-empty strings")
        if (
            not _is_finite_number(self.ood_drift_threshold)
            or float(self.ood_drift_threshold) < 0.0
        ):
            raise ValueError("ood_drift_threshold must be a non-negative finite number")

    def envelope_digest(self) -> str:
        """Return a deterministic SHA-256 hex digest of this operational envelope.

        Returns:
            64-character lowercase hexadecimal SHA-256 digest of the canonical
            JSON representation of all envelope fields.
        """
        payload = {
            "allowed_tenants": sorted(self.allowed_tenants),
            "max_bytes": self.max_bytes,
            "max_ttl_seconds": float(self.max_ttl_seconds),
            "min_epoch": self.min_epoch,
            "ood_drift_threshold": float(self.ood_drift_threshold),
            "stage_ceiling": self.stage_ceiling,
        }
        canonical = json.dumps(
            payload, sort_keys=True, separators=(",", ":"), allow_nan=False
        )
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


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
        return {
            "chunk_id": self.chunk_id,
            "decision": self.decision.value,
            "envelope_digest": self.envelope_digest,
            "epoch": self.epoch,
            "ood_drift_score": _normalize_float_for_json(self.ood_drift_score),
            "reason": self.reason,
            "size_bytes": self.size_bytes,
            "stage_level": self.stage_level,
            "tenant_id": self.tenant_id,
            "timestamp": _normalize_float_for_json(self.timestamp),
        }

    def to_canonical_json(self) -> str:
        """Serialize this audit record to deterministic compact JSON.

        Returns:
            Canonical UTF-8 JSON string with sorted keys, minimal separators,
            and ``allow_nan=False``.
        """
        return json.dumps(
            self.to_canonical_dict(),
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        )


@dataclass
class _ChunkEntry:
    """Internal metadata for an admitted KV chunk."""

    chunk_id: str
    tenant_id: str
    size_bytes: int
    admitted_ts: float
    last_access_ts: float
    epoch: int
    stage_level: int


class KVContainmentGate:
    """Fail-closed containment gate for KV-cache admission and eviction.

    All state transitions execute atomically under a single lock to prevent
    TOCTOU races between epoch, stage, quarantine, and kill-switch checks.

    Args:
        envelope: Immutable ``KVOperationalEnvelope`` defining the operational
            bounds for this gate.
    """

    def __init__(self, envelope: KVOperationalEnvelope) -> None:
        if not isinstance(envelope, KVOperationalEnvelope):
            raise ValueError("envelope must be a KVOperationalEnvelope instance")
        self._envelope = envelope
        self._envelope_digest = envelope.envelope_digest()
        self._lock = threading.Lock()
        self._current_epoch = envelope.min_epoch
        self._kill_switch_active = False
        self._kill_switch_reason: str | None = None
        self._quarantined_tenants: set[str] = set()
        self._chunks: dict[str, _ChunkEntry] = {}
        self._used_bytes = 0
        self._audit_log: list[ContainmentAuditRecord] = []

    @property
    def envelope(self) -> KVOperationalEnvelope:
        """Return the immutable operational envelope governing this gate."""
        return self._envelope

    @property
    def current_epoch(self) -> int:
        """Return the current monotonic high-water mark epoch."""
        with self._lock:
            return self._current_epoch

    @property
    def kill_switch_active(self) -> bool:
        """Return whether the global fail-closed kill-switch is engaged."""
        with self._lock:
            return self._kill_switch_active

    @property
    def used_bytes(self) -> int:
        """Return the total bytes currently occupied by admitted chunks."""
        with self._lock:
            return self._used_bytes

    @property
    def chunk_count(self) -> int:
        """Return the number of currently admitted chunks."""
        with self._lock:
            return len(self._chunks)

    @property
    def quarantined_tenants(self) -> frozenset[str]:
        """Return an immutable snapshot of currently quarantined tenant IDs."""
        with self._lock:
            return frozenset(self._quarantined_tenants)

    @property
    def audit_log(self) -> tuple[ContainmentAuditRecord, ...]:
        """Return an immutable snapshot of emitted containment audit records."""
        with self._lock:
            return tuple(self._audit_log)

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
        with self._lock:
            safe_tenant = tenant_id if isinstance(tenant_id, str) else ""
            safe_chunk = chunk_id if isinstance(chunk_id, str) else ""
            safe_size = _safe_int_for_record(size_bytes)
            safe_epoch = _safe_int_for_record(epoch)
            safe_stage = _safe_int_for_record(stage_level)
            safe_drift = _safe_float_for_record(ood_drift_score)
            safe_ts = _safe_float_for_record(now_ts)

            # 1. Fail-closed validation of all untrusted runtime parameters.
            invalid_reason = self._validate_admission_inputs(
                tenant_id=tenant_id,
                chunk_id=chunk_id,
                size_bytes=size_bytes,
                epoch=epoch,
                stage_level=stage_level,
                ood_drift_score=ood_drift_score,
                now_ts=now_ts,
            )
            if invalid_reason is not None:
                return self._record_locked(
                    decision=ContainmentDecision.REVOKE,
                    reason=invalid_reason,
                    tenant_id=safe_tenant,
                    chunk_id=safe_chunk,
                    epoch=safe_epoch,
                    stage_level=safe_stage,
                    ood_drift_score=safe_drift,
                    size_bytes=safe_size,
                    timestamp=safe_ts,
                )

            # 2. Global kill-switch takes precedence over all admissions.
            if self._kill_switch_active:
                ks_detail = self._kill_switch_reason or "engaged"
                return self._record_locked(
                    decision=ContainmentDecision.REVOKE,
                    reason=f"kill_switch_active:{ks_detail}",
                    tenant_id=tenant_id,
                    chunk_id=chunk_id,
                    epoch=epoch,
                    stage_level=stage_level,
                    ood_drift_score=float(ood_drift_score),
                    size_bytes=size_bytes,
                    timestamp=float(now_ts),
                )

            # 3. Tenant quarantine blocks all further admissions immediately.
            if tenant_id in self._quarantined_tenants:
                return self._record_locked(
                    decision=ContainmentDecision.QUARANTINED,
                    reason="tenant_quarantined",
                    tenant_id=tenant_id,
                    chunk_id=chunk_id,
                    epoch=epoch,
                    stage_level=stage_level,
                    ood_drift_score=float(ood_drift_score),
                    size_bytes=size_bytes,
                    timestamp=float(now_ts),
                )

            # 4. Operational envelope allowlist, epoch, stage, and OOD checks.
            if tenant_id not in self._envelope.allowed_tenants:
                return self._record_locked(
                    decision=ContainmentDecision.REVOKE,
                    reason="tenant_not_allowed",
                    tenant_id=tenant_id,
                    chunk_id=chunk_id,
                    epoch=epoch,
                    stage_level=stage_level,
                    ood_drift_score=float(ood_drift_score),
                    size_bytes=size_bytes,
                    timestamp=float(now_ts),
                )

            if epoch < self._current_epoch or epoch < self._envelope.min_epoch:
                return self._record_locked(
                    decision=ContainmentDecision.REVOKE,
                    reason=f"epoch_downgrade:{epoch}<{self._current_epoch}",
                    tenant_id=tenant_id,
                    chunk_id=chunk_id,
                    epoch=epoch,
                    stage_level=stage_level,
                    ood_drift_score=float(ood_drift_score),
                    size_bytes=size_bytes,
                    timestamp=float(now_ts),
                )

            if stage_level > self._envelope.stage_ceiling:
                return self._record_locked(
                    decision=ContainmentDecision.REVOKE,
                    reason=(
                        f"stage_ceiling_exceeded:"
                        f"{stage_level}>{self._envelope.stage_ceiling}"
                    ),
                    tenant_id=tenant_id,
                    chunk_id=chunk_id,
                    epoch=epoch,
                    stage_level=stage_level,
                    ood_drift_score=float(ood_drift_score),
                    size_bytes=size_bytes,
                    timestamp=float(now_ts),
                )

            drift_val = float(ood_drift_score)
            threshold = float(self._envelope.ood_drift_threshold)
            if drift_val > threshold:
                if drift_val >= 2.0 * threshold:
                    return self._record_locked(
                        decision=ContainmentDecision.REVOKE,
                        reason=f"ood_drift_severe:{drift_val}>{threshold}",
                        tenant_id=tenant_id,
                        chunk_id=chunk_id,
                        epoch=epoch,
                        stage_level=stage_level,
                        ood_drift_score=drift_val,
                        size_bytes=size_bytes,
                        timestamp=float(now_ts),
                    )
                return self._record_locked(
                    decision=ContainmentDecision.HOLD,
                    reason=f"ood_drift_hold:{drift_val}>{threshold}",
                    tenant_id=tenant_id,
                    chunk_id=chunk_id,
                    epoch=epoch,
                    stage_level=stage_level,
                    ood_drift_score=drift_val,
                    size_bytes=size_bytes,
                    timestamp=float(now_ts),
                )

            # 5. Cross-tenant isolation and KV byte-budget checks.
            existing = self._chunks.get(chunk_id)
            if existing is not None and existing.tenant_id != tenant_id:
                return self._record_locked(
                    decision=ContainmentDecision.REVOKE,
                    reason="cross_tenant_chunk_collision",
                    tenant_id=tenant_id,
                    chunk_id=chunk_id,
                    epoch=epoch,
                    stage_level=stage_level,
                    ood_drift_score=drift_val,
                    size_bytes=size_bytes,
                    timestamp=float(now_ts),
                )

            if size_bytes > self._envelope.max_bytes:
                return self._record_locked(
                    decision=ContainmentDecision.REVOKE,
                    reason=(
                        f"chunk_exceeds_max_bytes:"
                        f"{size_bytes}>{self._envelope.max_bytes}"
                    ),
                    tenant_id=tenant_id,
                    chunk_id=chunk_id,
                    epoch=epoch,
                    stage_level=stage_level,
                    ood_drift_score=drift_val,
                    size_bytes=size_bytes,
                    timestamp=float(now_ts),
                )

            delta_bytes = size_bytes - (
                existing.size_bytes if existing is not None else 0
            )
            if self._used_bytes + delta_bytes > self._envelope.max_bytes:
                return self._record_locked(
                    decision=ContainmentDecision.HOLD,
                    reason="capacity_exceeded_eviction_required",
                    tenant_id=tenant_id,
                    chunk_id=chunk_id,
                    epoch=epoch,
                    stage_level=stage_level,
                    ood_drift_score=drift_val,
                    size_bytes=size_bytes,
                    timestamp=float(now_ts),
                )

            ts_val = float(now_ts)
            admitted_ts = existing.admitted_ts if existing is not None else ts_val
            self._chunks[chunk_id] = _ChunkEntry(
                chunk_id=chunk_id,
                tenant_id=tenant_id,
                size_bytes=size_bytes,
                admitted_ts=admitted_ts,
                last_access_ts=ts_val,
                epoch=epoch,
                stage_level=stage_level,
            )
            self._used_bytes += delta_bytes

            return self._record_locked(
                decision=ContainmentDecision.ALLOW,
                reason="admitted",
                tenant_id=tenant_id,
                chunk_id=chunk_id,
                epoch=epoch,
                stage_level=stage_level,
                ood_drift_score=drift_val,
                size_bytes=size_bytes,
                timestamp=ts_val,
            )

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
        if not _is_strict_int(required_bytes) or required_bytes < 0:
            raise ValueError("required_bytes must be a non-negative integer")
        ts_val = _validate_non_negative_finite_ts(now_ts, "now_ts")

        if required_bytes == 0:
            return []

        with self._lock:
            ttl = float(self._envelope.max_ttl_seconds)
            ordered = sorted(
                self._chunks.values(),
                key=lambda entry: (
                    0 if (ts_val - entry.admitted_ts) >= ttl else 1,
                    entry.last_access_ts,
                    entry.chunk_id,
                ),
            )
            selected: list[str] = []
            reclaimed = 0
            for entry in ordered:
                selected.append(entry.chunk_id)
                reclaimed += entry.size_bytes
                if reclaimed >= required_bytes:
                    break
            return selected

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
        valid_reason = _validate_non_empty_str(reason, "reason")
        ts_val = _validate_non_negative_finite_ts(now_ts, "now_ts")

        with self._lock:
            self._kill_switch_active = True
            self._kill_switch_reason = valid_reason
            return self._record_locked(
                decision=ContainmentDecision.REVOKE,
                reason=f"kill_switch_triggered:{valid_reason}",
                tenant_id="*",
                chunk_id="",
                epoch=self._current_epoch,
                stage_level=self._envelope.stage_ceiling,
                ood_drift_score=0.0,
                size_bytes=0,
                timestamp=ts_val,
            )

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
        valid_reason = _validate_non_empty_str(reason, "reason")
        ts_val = _validate_non_negative_finite_ts(now_ts, "now_ts")
        if not _is_strict_int(new_epoch):
            raise ValueError("new_epoch must be an integer")

        with self._lock:
            if new_epoch <= self._current_epoch:
                raise ValueError(
                    f"reset_kill_switch requires new_epoch > {self._current_epoch}, "
                    f"got {new_epoch}"
                )
            self._current_epoch = new_epoch
            self._kill_switch_active = False
            self._kill_switch_reason = None
            return self._record_locked(
                decision=ContainmentDecision.ALLOW,
                reason=f"kill_switch_reset:{valid_reason}",
                tenant_id="*",
                chunk_id="",
                epoch=self._current_epoch,
                stage_level=self._envelope.stage_ceiling,
                ood_drift_score=0.0,
                size_bytes=0,
                timestamp=ts_val,
            )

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
        valid_tenant = _validate_non_empty_str(tenant_id, "tenant_id")
        valid_reason = _validate_non_empty_str(reason, "reason")
        ts_val = _validate_non_negative_finite_ts(now_ts, "now_ts")

        with self._lock:
            self._quarantined_tenants.add(valid_tenant)
            purged_ids = [
                cid
                for cid, entry in self._chunks.items()
                if entry.tenant_id == valid_tenant
            ]
            purged_bytes = 0
            for cid in purged_ids:
                purged_bytes += self._chunks.pop(cid).size_bytes
            self._used_bytes -= purged_bytes
            return self._record_locked(
                decision=ContainmentDecision.QUARANTINED,
                reason=f"tenant_quarantined:{valid_reason}",
                tenant_id=valid_tenant,
                chunk_id="",
                epoch=self._current_epoch,
                stage_level=self._envelope.stage_ceiling,
                ood_drift_score=0.0,
                size_bytes=purged_bytes,
                timestamp=ts_val,
            )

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
        if not _is_strict_int(new_epoch):
            raise ValueError("new_epoch must be an integer")
        with self._lock:
            if new_epoch <= self._current_epoch:
                raise ValueError(
                    f"new_epoch must be strictly greater than current epoch "
                    f"{self._current_epoch}, got {new_epoch}"
                )
            self._current_epoch = new_epoch

    def _validate_admission_inputs(
        self,
        *,
        tenant_id: object,
        chunk_id: object,
        size_bytes: object,
        epoch: object,
        stage_level: object,
        ood_drift_score: object,
        now_ts: object,
    ) -> str | None:
        """Validate untrusted ``admit_chunk`` inputs; return reason or ``None``."""
        if not isinstance(tenant_id, str) or not tenant_id.strip():
            return "invalid_tenant_id"
        if not isinstance(chunk_id, str) or not chunk_id.strip():
            return "invalid_chunk_id"
        if not _is_strict_int(size_bytes) or size_bytes <= 0:
            return "invalid_size_bytes"
        if not _is_strict_int(epoch):
            return "invalid_epoch"
        if not _is_strict_int(stage_level) or stage_level < 0:
            return "invalid_stage_level"
        if not _is_finite_number(ood_drift_score) or float(ood_drift_score) < 0.0:
            return "invalid_ood_drift_score"
        if not _is_finite_number(now_ts) or float(now_ts) < 0.0:
            return "invalid_timestamp"
        return None

    def _record_locked(
        self,
        *,
        decision: ContainmentDecision,
        reason: str,
        tenant_id: str,
        chunk_id: str,
        epoch: int,
        stage_level: int,
        ood_drift_score: float,
        size_bytes: int,
        timestamp: float,
    ) -> ContainmentAuditRecord:
        """Append and return a ``ContainmentAuditRecord``; caller holds lock."""
        record = ContainmentAuditRecord(
            decision=decision,
            reason=reason,
            tenant_id=tenant_id,
            chunk_id=chunk_id,
            epoch=epoch,
            stage_level=stage_level,
            ood_drift_score=ood_drift_score,
            size_bytes=size_bytes,
            timestamp=timestamp,
            envelope_digest=self._envelope_digest,
        )
        self._audit_log.append(record)
        return record
