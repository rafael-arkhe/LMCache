# SPDX-License-Identifier: Apache-2.0

"""ACAL falsifiable observability and tau-discipline telemetry subscriber.

Provides a fail-closed ``EventSubscriber`` for the LMCache ``mp_observability``
``EventBus`` that tracks empirical KV-cache functional indicators (cache
hits/misses, lookup/store latency, eviction rate, failure events, and
out-of-distribution regime drift) alongside epistemic ``tau`` state transitions
(``NOT_DEMONSTRATED``, ``OBSERVED``, ``HOLD``).
"""

# Future
from __future__ import annotations

# Standard
from dataclasses import dataclass
from enum import Enum
from typing import Any
import json
import math
import threading
import time

# First Party
from lmcache.v1.mp_observability.event import Event, EventType
from lmcache.v1.mp_observability.event_bus import EventCallback, EventSubscriber

_MAX_PENDING_TIMESTAMPS = 4096


def _require_non_negative_finite_float(value: object, name: str) -> float:
    """Validate that *value* is a finite non-negative real number (not bool)."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be a finite non-negative number")
    result = float(value)
    if not math.isfinite(result) or result < 0.0:
        raise ValueError(f"{name} must be finite and >= 0.0, got {value!r}")
    return result


def _require_non_negative_int(value: object, name: str) -> int:
    """Validate that *value* is a non-negative integer (not bool)."""
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"{name} must be a non-negative int, got {value!r}")
    return value


def _require_non_empty_str(value: object, name: str) -> str:
    """Validate that *value* is a non-empty, non-whitespace string."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} must be a non-empty string")
    return value


def _require_bool(value: object, name: str) -> bool:
    """Validate that *value* is strictly a ``bool``."""
    if not isinstance(value, bool):
        raise ValueError(f"{name} must be a bool, got {type(value).__name__}")
    return value


def _extract_key_count(metadata: dict[str, Any]) -> int:
    """Extract a non-negative key count from event metadata."""
    keys = metadata.get("keys")
    if keys is not None:
        if not isinstance(keys, (list, tuple, set, frozenset)):
            raise ValueError("event metadata 'keys' must be a collection")
        return len(keys)
    count = metadata.get("count", 0)
    return _require_non_negative_int(count, "count")


class TauEpistemicState(str, Enum):
    """Epistemic ``tau`` label for falsifiable ACAL telemetry snapshots.

    Attributes:
        OBSERVED: Empirical telemetry has been recorded within the configured
            operational envelope (no OOD drift breach, no unverified
            rejections, and no cache failure events).
        HOLD: Empirical telemetry was recorded, but an OOD drift threshold
            breach, an unverified governance rejection, or a cache failure
            event requires holding claims fail-closed.
        NOT_DEMONSTRATED: No empirical telemetry samples have been recorded
            yet (default fail-closed state).
    """

    OBSERVED = "OBSERVED"
    HOLD = "HOLD"
    NOT_DEMONSTRATED = "NOT_DEMONSTRATED"


@dataclass(frozen=True)
class ASITelemetrySnapshot:
    """Immutable snapshot of empirical KV-cache and ASI governance telemetry.

    Attributes:
        tau_state: Current fail-closed epistemic ``tau`` label.
        sample_count: Total number of empirical telemetry samples observed.
        cache_hits: Cumulative KV-cache hit tokens observed.
        cache_misses: Cumulative KV-cache miss tokens observed.
        hit_rate: Empirical cache hit ratio in ``[0.0, 1.0]``.
        lookup_latency_mean_ms: Mean lookup latency in milliseconds.
        store_latency_mean_ms: Mean store latency in milliseconds.
        evicted_keys: Cumulative count of evicted L1/L2 cache keys.
        eviction_rate: Ratio of evicted keys to total stored+evicted keys in
            ``[0.0, 1.0]``.
        governance_signals: Total governance signals recorded.
        verified_signals: Count of verified governance signals.
        unverified_rejections: Count of unverified governance rejections.
        failure_events: Count of observed cache or timeout failure events.
        last_ood_drift_score: Most recently recorded OOD drift score.
        max_ood_drift_score: Maximum OOD drift score observed so far.
        ood_drift_threshold: Configured OOD drift threshold for ``HOLD``.
        governance_latency_mean_ms: Mean governance signal latency in ms.
        last_updated_mono_ns: Monotonic timestamp (nanoseconds) of last update.
    """

    tau_state: TauEpistemicState
    sample_count: int
    cache_hits: int
    cache_misses: int
    hit_rate: float
    lookup_latency_mean_ms: float
    store_latency_mean_ms: float
    evicted_keys: int
    eviction_rate: float
    governance_signals: int
    verified_signals: int
    unverified_rejections: int
    failure_events: int
    last_ood_drift_score: float
    max_ood_drift_score: float
    ood_drift_threshold: float
    governance_latency_mean_ms: float
    last_updated_mono_ns: int

    def __post_init__(self) -> None:
        if not isinstance(self.tau_state, TauEpistemicState):
            raise ValueError("tau_state must be a TauEpistemicState instance")
        for int_name in (
            "sample_count",
            "cache_hits",
            "cache_misses",
            "evicted_keys",
            "governance_signals",
            "verified_signals",
            "unverified_rejections",
            "failure_events",
            "last_updated_mono_ns",
        ):
            _require_non_negative_int(getattr(self, int_name), int_name)
        for float_name in (
            "hit_rate",
            "lookup_latency_mean_ms",
            "store_latency_mean_ms",
            "eviction_rate",
            "last_ood_drift_score",
            "max_ood_drift_score",
            "ood_drift_threshold",
            "governance_latency_mean_ms",
        ):
            _require_non_negative_finite_float(getattr(self, float_name), float_name)

    def to_canonical_json(self) -> str:
        """Serialize this snapshot to deterministic canonical JSON.

        Keys are sorted lexicographically, compact separators ``(",", ":")``
        are used, and non-finite floating-point values (``NaN``/``Infinity``)
        are strictly rejected.

        Returns:
            Deterministic canonical JSON representation of the snapshot.

        Raises:
            ValueError: If any floating-point field is ``NaN`` or ``Infinity``.
        """
        payload: dict[str, str | int | float] = {
            "cache_hits": self.cache_hits,
            "cache_misses": self.cache_misses,
            "evicted_keys": self.evicted_keys,
            "eviction_rate": _require_non_negative_finite_float(
                self.eviction_rate, "eviction_rate"
            ),
            "failure_events": self.failure_events,
            "governance_latency_mean_ms": _require_non_negative_finite_float(
                self.governance_latency_mean_ms, "governance_latency_mean_ms"
            ),
            "governance_signals": self.governance_signals,
            "hit_rate": _require_non_negative_finite_float(self.hit_rate, "hit_rate"),
            "last_ood_drift_score": _require_non_negative_finite_float(
                self.last_ood_drift_score, "last_ood_drift_score"
            ),
            "last_updated_mono_ns": self.last_updated_mono_ns,
            "lookup_latency_mean_ms": _require_non_negative_finite_float(
                self.lookup_latency_mean_ms, "lookup_latency_mean_ms"
            ),
            "max_ood_drift_score": _require_non_negative_finite_float(
                self.max_ood_drift_score, "max_ood_drift_score"
            ),
            "ood_drift_threshold": _require_non_negative_finite_float(
                self.ood_drift_threshold, "ood_drift_threshold"
            ),
            "sample_count": self.sample_count,
            "store_latency_mean_ms": _require_non_negative_finite_float(
                self.store_latency_mean_ms, "store_latency_mean_ms"
            ),
            "tau_state": self.tau_state.value,
            "unverified_rejections": self.unverified_rejections,
            "verified_signals": self.verified_signals,
        }
        return json.dumps(
            payload,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        )


class ASIGovernanceTelemetrySubscriber(EventSubscriber):
    """EventBus subscriber tracking ACAL KV-cache telemetry and ``tau`` state.

    Subscribes to real LMCache ``mp_observability`` events (lookup, store,
    eviction, and failure events) and accepts explicit ASI governance signals
    via :meth:`record_governance_signal`. Evaluates ``tau`` fail-closed:

    - ``NOT_DEMONSTRATED`` when ``sample_count == 0``.
    - ``HOLD`` when ``max_ood_drift_score > ood_drift_threshold``,
      ``unverified_rejections > 0``, or ``failure_events > 0``.
    - ``OBSERVED`` only when valid empirical telemetry exists inside the
      configured envelope.
    """

    def __init__(self, *, ood_drift_threshold: float = 0.25) -> None:
        """Initialize the ASI governance telemetry subscriber.

        Args:
            ood_drift_threshold: Non-negative finite maximum allowed OOD drift
                score before transitioning ``tau_state`` to ``HOLD``.

        Raises:
            ValueError: If *ood_drift_threshold* is not a finite non-negative
                real number.
        """
        self._ood_drift_threshold = _require_non_negative_finite_float(
            ood_drift_threshold, "ood_drift_threshold"
        )
        self._lock = threading.Lock()
        self._sample_count = 0
        self._cache_hits = 0
        self._cache_misses = 0
        self._lookup_latency_sum_ms = 0.0
        self._lookup_latency_count = 0
        self._store_latency_sum_ms = 0.0
        self._store_latency_count = 0
        self._stored_keys = 0
        self._evicted_keys = 0
        self._governance_signals = 0
        self._verified_signals = 0
        self._unverified_rejections = 0
        self._failure_events = 0
        self._last_ood_drift_score = 0.0
        self._max_ood_drift_score = 0.0
        self._governance_latency_sum_ms = 0.0
        self._last_updated_mono_ns = 0
        self._pending_lookup_starts: dict[str, float] = {}
        self._pending_store_starts: dict[str, float] = {}

    def get_subscriptions(self) -> dict[EventType, EventCallback]:
        """Return the ``EventType`` to callback mapping for ``EventBus``.

        Returns:
            Mapping from subscribed ``EventType`` values to bound handler
            callbacks.
        """
        return {
            EventType.MP_LOOKUP_PREFETCH_START: self._on_lookup_start,
            EventType.MP_LOOKUP_PREFETCH_END: self._on_lookup_end,
            EventType.MP_STORE_START: self._on_store_start,
            EventType.MP_STORE_END: self._on_store_end,
            EventType.L1_WRITE_FINISHED: self._on_keys_stored,
            EventType.L2_KEYS_STORED: self._on_keys_stored,
            EventType.L1_KEYS_EVICTED: self._on_keys_evicted,
            EventType.L2_KEYS_EVICTED: self._on_keys_evicted,
            EventType.L1_ALLOCATION_FAILED: self._on_failure_event,
            EventType.L1_READ_FAILED: self._on_failure_event,
            EventType.SM_READ_FAILED: self._on_failure_event,
            EventType.L2_PREFETCH_FAILED: self._on_failure_event,
            EventType.TIMEOUT_RAISED: self._on_failure_event,
        }

    def record_governance_signal(
        self,
        signal_type: str,
        latency_ms: float,
        ood_drift_score: float,
        *,
        verified: bool,
    ) -> ASITelemetrySnapshot:
        """Record an explicit ASI governance telemetry signal.

        Args:
            signal_type: Non-empty identifier of the governance signal.
            latency_ms: Observed governance evaluation latency in milliseconds
                (must be finite and ``>= 0.0``).
            ood_drift_score: Observed out-of-distribution regime drift score
                (must be finite and ``>= 0.0``).
            verified: Whether the governance signal passed independent
                verification. ``False`` increments ``unverified_rejections``
                and transitions ``tau_state`` to ``HOLD``.

        Returns:
            Updated immutable :class:`ASITelemetrySnapshot`.

        Raises:
            ValueError: If *signal_type* is empty/blank, *latency_ms* or
                *ood_drift_score* is negative/non-finite/bool, or *verified*
                is not a ``bool``.
        """
        _require_non_empty_str(signal_type, "signal_type")
        validated_latency = _require_non_negative_finite_float(latency_ms, "latency_ms")
        validated_drift = _require_non_negative_finite_float(
            ood_drift_score, "ood_drift_score"
        )
        validated_verified = _require_bool(verified, "verified")

        with self._lock:
            self._sample_count += 1
            self._governance_signals += 1
            self._governance_latency_sum_ms += validated_latency
            self._last_ood_drift_score = validated_drift
            if validated_drift > self._max_ood_drift_score:
                self._max_ood_drift_score = validated_drift
            if validated_verified:
                self._verified_signals += 1
            else:
                self._unverified_rejections += 1
            self._last_updated_mono_ns = time.monotonic_ns()
            return self._build_snapshot_locked()

    def snapshot(self) -> ASITelemetrySnapshot:
        """Return a thread-safe immutable snapshot of current telemetry.

        Computes the fail-closed epistemic ``tau`` state from accumulated
        empirical observations.

        Returns:
            Current :class:`ASITelemetrySnapshot`.
        """
        with self._lock:
            return self._build_snapshot_locked()

    # -- EventBus handlers -------------------------------------------------

    def _on_lookup_start(self, event: Event) -> None:
        if not event.session_id:
            return
        with self._lock:
            self._record_start_locked(
                self._pending_lookup_starts, event.session_id, event.timestamp
            )

    def _on_lookup_end(self, event: Event) -> None:
        requested = _require_non_negative_int(
            event.metadata.get("requested_tokens", 0), "requested_tokens"
        )
        hits = _require_non_negative_int(
            event.metadata.get("hit_tokens", 0), "hit_tokens"
        )
        if hits > requested:
            raise ValueError(
                f"hit_tokens ({hits}) cannot exceed requested_tokens ({requested})"
            )
        explicit_latency = event.metadata.get("latency_ms")
        validated_latency = (
            _require_non_negative_finite_float(explicit_latency, "latency_ms")
            if explicit_latency is not None
            else None
        )

        with self._lock:
            latency_ms = self._resolve_latency_locked(
                self._pending_lookup_starts,
                event.session_id,
                event.timestamp,
                validated_latency,
            )
            self._cache_hits += hits
            self._cache_misses += requested - hits
            if latency_ms is not None:
                self._lookup_latency_sum_ms += latency_ms
                self._lookup_latency_count += 1
            self._sample_count += 1
            self._last_updated_mono_ns = time.monotonic_ns()

    def _on_store_start(self, event: Event) -> None:
        if not event.session_id:
            return
        with self._lock:
            self._record_start_locked(
                self._pending_store_starts, event.session_id, event.timestamp
            )

    def _on_store_end(self, event: Event) -> None:
        stored_count = _require_non_negative_int(
            event.metadata.get("stored_count", 0), "stored_count"
        )
        explicit_latency = event.metadata.get("latency_ms")
        validated_latency = (
            _require_non_negative_finite_float(explicit_latency, "latency_ms")
            if explicit_latency is not None
            else None
        )

        with self._lock:
            latency_ms = self._resolve_latency_locked(
                self._pending_store_starts,
                event.session_id,
                event.timestamp,
                validated_latency,
            )
            self._stored_keys += stored_count
            if latency_ms is not None:
                self._store_latency_sum_ms += latency_ms
                self._store_latency_count += 1
            self._sample_count += 1
            self._last_updated_mono_ns = time.monotonic_ns()

    def _on_keys_stored(self, event: Event) -> None:
        count = _extract_key_count(event.metadata)
        with self._lock:
            self._stored_keys += count
            self._sample_count += 1
            self._last_updated_mono_ns = time.monotonic_ns()

    def _on_keys_evicted(self, event: Event) -> None:
        count = _extract_key_count(event.metadata)
        with self._lock:
            self._evicted_keys += count
            self._sample_count += 1
            self._last_updated_mono_ns = time.monotonic_ns()

    def _on_failure_event(self, event: Event) -> None:
        del event
        with self._lock:
            self._failure_events += 1
            self._sample_count += 1
            self._last_updated_mono_ns = time.monotonic_ns()

    # -- Internal helpers --------------------------------------------------

    def _record_start_locked(
        self,
        pending: dict[str, float],
        session_id: str,
        timestamp: float,
    ) -> None:
        if len(pending) >= _MAX_PENDING_TIMESTAMPS and session_id not in pending:
            oldest_key = next(iter(pending))
            del pending[oldest_key]
        pending[session_id] = timestamp

    def _resolve_latency_locked(
        self,
        pending: dict[str, float],
        session_id: str,
        end_timestamp: float,
        explicit_latency_ms: float | None,
    ) -> float | None:
        start_ts = pending.pop(session_id, None) if session_id else None
        if explicit_latency_ms is not None:
            return explicit_latency_ms
        if start_ts is None:
            return None
        elapsed_ms = (end_timestamp - start_ts) * 1000.0
        if not math.isfinite(elapsed_ms):
            return None
        return max(0.0, elapsed_ms)

    def _compute_tau_state_locked(self) -> TauEpistemicState:
        if self._sample_count == 0:
            return TauEpistemicState.NOT_DEMONSTRATED
        if (
            self._max_ood_drift_score > self._ood_drift_threshold
            or self._unverified_rejections > 0
            or self._failure_events > 0
        ):
            return TauEpistemicState.HOLD
        return TauEpistemicState.OBSERVED

    def _build_snapshot_locked(self) -> ASITelemetrySnapshot:
        total_lookup_tokens = self._cache_hits + self._cache_misses
        hit_rate = (
            self._cache_hits / total_lookup_tokens if total_lookup_tokens > 0 else 0.0
        )
        lookup_latency_mean_ms = (
            self._lookup_latency_sum_ms / self._lookup_latency_count
            if self._lookup_latency_count > 0
            else 0.0
        )
        store_latency_mean_ms = (
            self._store_latency_sum_ms / self._store_latency_count
            if self._store_latency_count > 0
            else 0.0
        )
        total_tracked_keys = self._stored_keys + self._evicted_keys
        eviction_rate = (
            self._evicted_keys / total_tracked_keys if total_tracked_keys > 0 else 0.0
        )
        governance_latency_mean_ms = (
            self._governance_latency_sum_ms / self._governance_signals
            if self._governance_signals > 0
            else 0.0
        )
        return ASITelemetrySnapshot(
            tau_state=self._compute_tau_state_locked(),
            sample_count=self._sample_count,
            cache_hits=self._cache_hits,
            cache_misses=self._cache_misses,
            hit_rate=hit_rate,
            lookup_latency_mean_ms=lookup_latency_mean_ms,
            store_latency_mean_ms=store_latency_mean_ms,
            evicted_keys=self._evicted_keys,
            eviction_rate=eviction_rate,
            governance_signals=self._governance_signals,
            verified_signals=self._verified_signals,
            unverified_rejections=self._unverified_rejections,
            failure_events=self._failure_events,
            last_ood_drift_score=self._last_ood_drift_score,
            max_ood_drift_score=self._max_ood_drift_score,
            ood_drift_threshold=self._ood_drift_threshold,
            governance_latency_mean_ms=governance_latency_mean_ms,
            last_updated_mono_ns=self._last_updated_mono_ns,
        )
