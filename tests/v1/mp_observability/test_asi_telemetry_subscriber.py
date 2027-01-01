# SPDX-License-Identifier: Apache-2.0

"""Consumer and EventBus integration tests for ASIGovernanceTelemetrySubscriber."""

# Future
from __future__ import annotations

# Standard
from typing import TYPE_CHECKING, Any
import importlib.util
import json
import math
import sys
import time

# Third Party
import pytest

# First Party
from lmcache.v1.mp_observability.event import Event, EventType
from lmcache.v1.mp_observability.event_bus import EventBus, EventBusConfig
from tests.import_utils import lmcache_path

if TYPE_CHECKING:
    # First Party
    from lmcache.v1.mp_observability.subscribers.metrics.asi_telemetry import (
        ASIGovernanceTelemetrySubscriber,
        ASITelemetrySnapshot,
        TauEpistemicState,
    )
else:
    try:
        # First Party
        from lmcache.v1.mp_observability.subscribers.metrics.asi_telemetry import (
            ASIGovernanceTelemetrySubscriber,
            ASITelemetrySnapshot,
            TauEpistemicState,
        )
    except ModuleNotFoundError as exc:
        if exc.name not in {"torch", "opentelemetry"}:
            raise
        _mod_path = lmcache_path(
            "v1", "mp_observability", "subscribers", "metrics", "asi_telemetry.py"
        )
        if not _mod_path.is_file():
            raise ModuleNotFoundError(
                "lmcache.v1.mp_observability.subscribers.metrics.asi_telemetry"
            ) from exc
        _mod_name = "lmcache.v1.mp_observability.subscribers.metrics.asi_telemetry"
        _spec = importlib.util.spec_from_file_location(_mod_name, _mod_path)
        if _spec is None or _spec.loader is None:
            raise ImportError(f"Cannot load {_mod_name} from {_mod_path}") from exc
        _mod = importlib.util.module_from_spec(_spec)
        sys.modules[_mod_name] = _mod
        _spec.loader.exec_module(_mod)
        ASIGovernanceTelemetrySubscriber = _mod.ASIGovernanceTelemetrySubscriber
        ASITelemetrySnapshot = _mod.ASITelemetrySnapshot
        TauEpistemicState = _mod.TauEpistemicState


def _new_enabled_bus() -> EventBus:
    return EventBus(EventBusConfig(enabled=True, max_queue_size=128))


class TestASIGovernanceTelemetrySubscriber:
    """Integration and contract tests for ACAL/tau telemetry subscriber."""

    def test_initial_state_is_not_demonstrated(self) -> None:
        sub = ASIGovernanceTelemetrySubscriber(ood_drift_threshold=0.25)
        snap = sub.snapshot()

        assert snap.tau_state is TauEpistemicState.NOT_DEMONSTRATED
        assert snap.sample_count == 0
        assert snap.cache_hits == 0
        assert snap.cache_misses == 0
        assert snap.hit_rate == 0.0
        assert snap.evicted_keys == 0
        assert snap.eviction_rate == 0.0
        assert snap.unverified_rejections == 0
        assert snap.failure_events == 0
        assert snap.ood_drift_threshold == pytest.approx(0.25)

    def test_event_bus_transitions_not_demonstrated_observed_hold(self) -> None:
        bus = _new_enabled_bus()
        sub = ASIGovernanceTelemetrySubscriber(ood_drift_threshold=0.25)
        bus.register_subscriber(sub)

        assert sub.snapshot().tau_state is TauEpistemicState.NOT_DEMONSTRATED

        bus.start()
        bus.publish(
            Event(
                event_type=EventType.MP_LOOKUP_PREFETCH_START,
                session_id="req-1",
            )
        )
        bus.publish(
            Event(
                event_type=EventType.MP_LOOKUP_PREFETCH_END,
                session_id="req-1",
                metadata={
                    "requested_tokens": 100,
                    "hit_tokens": 75,
                    "latency_ms": 1.5,
                },
            )
        )
        bus.publish(
            Event(
                event_type=EventType.MP_STORE_START,
                session_id="req-1",
            )
        )
        bus.publish(
            Event(
                event_type=EventType.MP_STORE_END,
                session_id="req-1",
                metadata={
                    "stored_count": 4,
                    "latency_ms": 2.0,
                },
            )
        )
        bus.publish(
            Event(
                event_type=EventType.L1_KEYS_EVICTED,
                session_id="req-1",
                metadata={"keys": ["k1"]},
            )
        )
        bus.stop()

        assert bus.subscriber_exception_counts() == {}

        observed = sub.snapshot()
        assert observed.tau_state is TauEpistemicState.OBSERVED
        assert observed.sample_count == 3
        assert observed.cache_hits == 75
        assert observed.cache_misses == 25
        assert observed.hit_rate == pytest.approx(0.75)
        assert observed.lookup_latency_mean_ms == pytest.approx(1.5)
        assert observed.store_latency_mean_ms == pytest.approx(2.0)
        assert observed.evicted_keys == 1
        assert observed.eviction_rate == pytest.approx(1.0 / 5.0)
        assert observed.last_updated_mono_ns > 0

        # Exact threshold boundary remains OBSERVED.
        boundary = sub.record_governance_signal(
            "envelope_boundary_check",
            latency_ms=0.8,
            ood_drift_score=0.25,
            verified=True,
        )
        assert boundary.tau_state is TauEpistemicState.OBSERVED
        assert boundary.verified_signals == 1
        assert boundary.unverified_rejections == 0

        # Exceeding OOD drift threshold transitions fail-closed to HOLD.
        held = sub.record_governance_signal(
            "ood_regime_shift",
            latency_ms=1.2,
            ood_drift_score=0.35,
            verified=True,
        )
        assert held.tau_state is TauEpistemicState.HOLD
        assert held.governance_signals == 2
        assert held.last_ood_drift_score == pytest.approx(0.35)
        assert held.max_ood_drift_score == pytest.approx(0.35)
        assert held.governance_latency_mean_ms == pytest.approx(1.0)

    def test_unverified_rejection_transitions_to_hold(self) -> None:
        sub = ASIGovernanceTelemetrySubscriber(ood_drift_threshold=0.5)

        snap_ok = sub.record_governance_signal(
            "gate_check",
            latency_ms=0.4,
            ood_drift_score=0.05,
            verified=True,
        )
        assert snap_ok.tau_state is TauEpistemicState.OBSERVED

        snap_rejected = sub.record_governance_signal(
            "gate_check",
            latency_ms=0.6,
            ood_drift_score=0.05,
            verified=False,
        )
        assert snap_rejected.tau_state is TauEpistemicState.HOLD
        assert snap_rejected.verified_signals == 1
        assert snap_rejected.unverified_rejections == 1

    def test_failure_event_on_event_bus_transitions_to_hold(self) -> None:
        bus = _new_enabled_bus()
        sub = ASIGovernanceTelemetrySubscriber()
        bus.register_subscriber(sub)
        bus.start()

        bus.publish(
            Event(
                event_type=EventType.MP_LOOKUP_PREFETCH_END,
                session_id="req-ok",
                metadata={"requested_tokens": 32, "hit_tokens": 32},
            )
        )
        bus.publish(
            Event(
                event_type=EventType.TIMEOUT_RAISED,
                session_id="req-timeout",
                metadata={"message": "kv lookup timed out"},
            )
        )
        bus.stop()

        snap = sub.snapshot()
        assert snap.tau_state is TauEpistemicState.HOLD
        assert snap.failure_events == 1
        assert snap.sample_count == 2

    def test_paired_start_end_events_compute_non_negative_latency(self) -> None:
        bus = _new_enabled_bus()
        sub = ASIGovernanceTelemetrySubscriber()
        bus.register_subscriber(sub)
        bus.start()

        bus.publish(
            Event(
                event_type=EventType.MP_LOOKUP_PREFETCH_START,
                session_id="pair-1",
            )
        )
        time.sleep(0.005)
        bus.publish(
            Event(
                event_type=EventType.MP_LOOKUP_PREFETCH_END,
                session_id="pair-1",
                metadata={"requested_tokens": 64, "hit_tokens": 64},
            )
        )
        bus.publish(
            Event(
                event_type=EventType.MP_STORE_START,
                session_id="pair-1",
            )
        )
        time.sleep(0.005)
        bus.publish(
            Event(
                event_type=EventType.MP_STORE_END,
                session_id="pair-1",
                metadata={"stored_count": 2},
            )
        )
        bus.stop()

        snap = sub.snapshot()
        assert snap.tau_state is TauEpistemicState.OBSERVED
        assert math.isfinite(snap.lookup_latency_mean_ms)
        assert math.isfinite(snap.store_latency_mean_ms)
        assert snap.lookup_latency_mean_ms >= 0.0
        assert snap.store_latency_mean_ms >= 0.0

    @pytest.mark.parametrize(
        "bad_threshold",
        [float("nan"), float("inf"), float("-inf"), -0.1, True, False],
    )
    def test_invalid_threshold_rejected_fail_closed(self, bad_threshold: Any) -> None:
        with pytest.raises(ValueError):
            ASIGovernanceTelemetrySubscriber(ood_drift_threshold=bad_threshold)

    @pytest.mark.parametrize(
        ("signal_type", "latency_ms", "ood_drift_score", "verified"),
        [
            ("", 1.0, 0.1, True),
            ("   ", 1.0, 0.1, True),
            ("sig", float("nan"), 0.1, True),
            ("sig", float("inf"), 0.1, True),
            ("sig", float("-inf"), 0.1, True),
            ("sig", -0.5, 0.1, True),
            ("sig", True, 0.1, True),
            ("sig", 1.0, float("nan"), True),
            ("sig", 1.0, float("inf"), True),
            ("sig", 1.0, float("-inf"), True),
            ("sig", 1.0, -0.01, True),
            ("sig", 1.0, False, True),
            ("sig", 1.0, 0.1, 1),
        ],
    )
    def test_invalid_governance_signal_rejected_without_mutation(
        self,
        signal_type: str,
        latency_ms: Any,
        ood_drift_score: Any,
        verified: Any,
    ) -> None:
        sub = ASIGovernanceTelemetrySubscriber()
        with pytest.raises(ValueError):
            sub.record_governance_signal(
                signal_type,
                latency_ms,
                ood_drift_score,
                verified=verified,
            )

        snap = sub.snapshot()
        assert snap.sample_count == 0
        assert snap.tau_state is TauEpistemicState.NOT_DEMONSTRATED

    @pytest.mark.parametrize(
        "bad_float",
        [float("nan"), float("inf"), float("-inf"), -1.0],
    )
    def test_snapshot_rejects_non_finite_or_negative_floats(
        self, bad_float: float
    ) -> None:
        with pytest.raises(ValueError):
            ASITelemetrySnapshot(
                tau_state=TauEpistemicState.OBSERVED,
                sample_count=1,
                cache_hits=1,
                cache_misses=0,
                hit_rate=bad_float,
                lookup_latency_mean_ms=0.0,
                store_latency_mean_ms=0.0,
                evicted_keys=0,
                eviction_rate=0.0,
                governance_signals=0,
                verified_signals=0,
                unverified_rejections=0,
                failure_events=0,
                last_ood_drift_score=0.0,
                max_ood_drift_score=0.0,
                ood_drift_threshold=0.25,
                governance_latency_mean_ms=0.0,
                last_updated_mono_ns=1,
            )

    def test_canonical_json_is_deterministic_sorted_and_finite(self) -> None:
        sub = ASIGovernanceTelemetrySubscriber(ood_drift_threshold=0.3)
        snap = sub.record_governance_signal(
            "verification_ok",
            latency_ms=2.25,
            ood_drift_score=0.125,
            verified=True,
        )

        raw_first = snap.to_canonical_json()
        raw_second = snap.to_canonical_json()
        assert raw_first == raw_second
        assert "NaN" not in raw_first
        assert "Infinity" not in raw_first
        assert ": " not in raw_first
        assert ", " not in raw_first

        parsed = json.loads(raw_first)
        assert list(parsed.keys()) == sorted(parsed.keys())
        assert parsed["tau_state"] == "OBSERVED"
        assert parsed["sample_count"] == 1
        assert parsed["verified_signals"] == 1
        assert parsed["last_ood_drift_score"] == pytest.approx(0.125)
