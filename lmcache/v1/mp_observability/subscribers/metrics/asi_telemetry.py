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

# First Party
from lmcache.v1.mp_observability.event import EventType
from lmcache.v1.mp_observability.event_bus import EventCallback, EventSubscriber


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
        raise NotImplementedError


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
        raise NotImplementedError

    def get_subscriptions(self) -> dict[EventType, EventCallback]:
        """Return the ``EventType`` to callback mapping for ``EventBus``.

        Returns:
            Mapping from subscribed ``EventType`` values to bound handler
            callbacks.
        """
        raise NotImplementedError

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
        raise NotImplementedError

    def snapshot(self) -> ASITelemetrySnapshot:
        """Return a thread-safe immutable snapshot of current telemetry.

        Computes the fail-closed epistemic ``tau`` state from accumulated
        empirical observations.

        Returns:
            Current :class:`ASITelemetrySnapshot`.
        """
        raise NotImplementedError
