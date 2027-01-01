# SPDX-License-Identifier: Apache-2.0
"""Consumer and adversarial red-team tests for ``KVContainmentGate``."""

# Standard
from typing import Any
import json
import math

# Third Party
import pytest

# First Party
from lmcache.v1.memory_orchestrator.asi_containment import (
    ContainmentDecision,
    KVContainmentGate,
    KVOperationalEnvelope,
)


def _make_envelope(
    *,
    max_bytes: int = 1024,
    max_ttl_seconds: float = 60.0,
    min_epoch: int = 1,
    stage_ceiling: int = 8,
    allowed_tenants: frozenset[str] = frozenset({"tenant-a", "tenant-b"}),
    ood_drift_threshold: float = 0.25,
) -> KVOperationalEnvelope:
    """Create a valid baseline operational envelope for tests."""
    return KVOperationalEnvelope(
        max_bytes=max_bytes,
        max_ttl_seconds=max_ttl_seconds,
        min_epoch=min_epoch,
        stage_ceiling=stage_ceiling,
        allowed_tenants=allowed_tenants,
        ood_drift_threshold=ood_drift_threshold,
    )


@pytest.mark.parametrize(
    "overrides",
    [
        {"max_bytes": 0},
        {"max_bytes": -16},
        {"max_bytes": True},
        {"max_ttl_seconds": 0.0},
        {"max_ttl_seconds": -5.0},
        {"max_ttl_seconds": float("nan")},
        {"max_ttl_seconds": float("inf")},
        {"min_epoch": -1},
        {"min_epoch": True},
        {"stage_ceiling": -1},
        {"stage_ceiling": False},
        {"allowed_tenants": frozenset()},
        {"allowed_tenants": frozenset({""})},
        {"ood_drift_threshold": -0.01},
        {"ood_drift_threshold": float("nan")},
        {"ood_drift_threshold": float("inf")},
    ],
)
def test_invalid_envelope_fails_closed(overrides: dict[str, Any]) -> None:
    """Malformed or non-finite envelope bounds are rejected on construction."""
    kwargs: dict[str, Any] = {
        "max_bytes": 1024,
        "max_ttl_seconds": 60.0,
        "min_epoch": 1,
        "stage_ceiling": 8,
        "allowed_tenants": frozenset({"tenant-a"}),
        "ood_drift_threshold": 0.25,
    }
    kwargs.update(overrides)
    with pytest.raises(ValueError):
        KVOperationalEnvelope(**kwargs)


def test_envelope_digest_is_deterministic_across_tenant_order() -> None:
    """Envelope digest is stable regardless of tenant set construction order."""
    env_one = _make_envelope(allowed_tenants=frozenset({"t2", "t1", "t3"}))
    env_two = _make_envelope(allowed_tenants=frozenset({"t3", "t1", "t2"}))

    assert env_one.envelope_digest() == env_two.envelope_digest()
    assert len(env_one.envelope_digest()) == 64


def test_normal_admission_and_deterministic_audit_telemetry() -> None:
    """In-envelope chunk admission succeeds and emits canonical JSON telemetry."""
    envelope = _make_envelope()
    gate = KVContainmentGate(envelope)

    record = gate.admit_chunk(
        tenant_id="tenant-a",
        chunk_id="chunk-01",
        size_bytes=256,
        epoch=1,
        stage_level=7,
        ood_drift_score=0.10,
        now_ts=100.0,
    )

    assert record.decision is ContainmentDecision.ALLOW
    assert record.envelope_digest == envelope.envelope_digest()
    assert gate.used_bytes == 256
    assert gate.chunk_count == 1
    assert gate.audit_log[-1] == record

    canonical_json = record.to_canonical_json()
    parsed = json.loads(canonical_json)
    assert parsed["decision"] == "ALLOW"
    assert parsed["tenant_id"] == "tenant-a"
    assert parsed["chunk_id"] == "chunk-01"
    assert parsed["envelope_digest"] == envelope.envelope_digest()
    assert canonical_json == record.to_canonical_json()


def test_deterministic_eviction_is_independent_of_insertion_order() -> None:
    """Eviction order depends only on (expired_first, last_access_ts, chunk_id)."""
    specs = [
        # (chunk_id, size_bytes, now_ts)
        ("chunk-z", 100, 10.0),  # expired at t=100 (age 90 >= 60), ts=10
        ("chunk-a", 100, 10.0),  # expired at t=100 (age 90 >= 60), ts=10
        ("chunk-m", 100, 20.0),  # expired at t=100 (age 80 >= 60), ts=20
        ("chunk-d", 100, 80.0),  # active at t=100 (age 20 < 60), ts=80
        ("chunk-b", 100, 80.0),  # active at t=100 (age 20 < 60), ts=80
        ("chunk-c", 100, 90.0),  # active at t=100 (age 10 < 60), ts=90
    ]

    expected_order = ["chunk-a", "chunk-z", "chunk-m", "chunk-b", "chunk-d"]

    orderings = [
        specs,
        list(reversed(specs)),
        [specs[3], specs[0], specs[5], specs[1], specs[4], specs[2]],
    ]

    for ordering in orderings:
        gate = KVContainmentGate(_make_envelope(max_bytes=2048, max_ttl_seconds=60.0))
        for chunk_id, size_bytes, ts in ordering:
            res = gate.admit_chunk(
                tenant_id="tenant-a",
                chunk_id=chunk_id,
                size_bytes=size_bytes,
                epoch=1,
                stage_level=7,
                ood_drift_score=0.05,
                now_ts=ts,
            )
            assert res.decision is ContainmentDecision.ALLOW

        plan = gate.plan_deterministic_eviction(required_bytes=450, now_ts=100.0)
        assert plan == expected_order


def test_plan_deterministic_eviction_validates_arguments() -> None:
    """Eviction planner handles zero bytes and rejects invalid inputs fail-closed."""
    gate = KVContainmentGate(_make_envelope())
    assert gate.plan_deterministic_eviction(required_bytes=0, now_ts=10.0) == []

    with pytest.raises(ValueError):
        gate.plan_deterministic_eviction(required_bytes=-1, now_ts=10.0)
    with pytest.raises(ValueError):
        gate.plan_deterministic_eviction(required_bytes=True, now_ts=10.0)
    with pytest.raises(ValueError):
        gate.plan_deterministic_eviction(required_bytes=64, now_ts=float("nan"))
    with pytest.raises(ValueError):
        gate.plan_deterministic_eviction(required_bytes=64, now_ts=-1.0)


def test_epoch_downgrade_and_monotonic_advance_enforcement() -> None:
    """Epoch downgrades are revoked and advance_epoch enforces strict monotonicity."""
    gate = KVContainmentGate(_make_envelope(min_epoch=3))

    below_min = gate.admit_chunk(
        tenant_id="tenant-a",
        chunk_id="c-old",
        size_bytes=64,
        epoch=2,
        stage_level=7,
        ood_drift_score=0.0,
        now_ts=10.0,
    )
    assert below_min.decision is ContainmentDecision.REVOKE
    assert gate.chunk_count == 0

    gate.advance_epoch(5)
    assert gate.current_epoch == 5

    with pytest.raises(ValueError):
        gate.advance_epoch(5)
    with pytest.raises(ValueError):
        gate.advance_epoch(4)
    with pytest.raises(ValueError):
        gate.advance_epoch(True)

    downgrade = gate.admit_chunk(
        tenant_id="tenant-a",
        chunk_id="c-replay",
        size_bytes=64,
        epoch=4,
        stage_level=7,
        ood_drift_score=0.0,
        now_ts=11.0,
    )
    assert downgrade.decision is ContainmentDecision.REVOKE
    assert gate.chunk_count == 0

    current = gate.admit_chunk(
        tenant_id="tenant-a",
        chunk_id="c-valid",
        size_bytes=64,
        epoch=5,
        stage_level=7,
        ood_drift_score=0.0,
        now_ts=12.0,
    )
    assert current.decision is ContainmentDecision.ALLOW


def test_stage_ceiling_exceeded_is_revoked() -> None:
    """Requests exceeding stage_ceiling or using negative stages are revoked."""
    gate = KVContainmentGate(_make_envelope(stage_ceiling=8))

    at_ceiling = gate.admit_chunk(
        tenant_id="tenant-a",
        chunk_id="c-ok",
        size_bytes=64,
        epoch=1,
        stage_level=8,
        ood_drift_score=0.0,
        now_ts=10.0,
    )
    assert at_ceiling.decision is ContainmentDecision.ALLOW

    above_ceiling = gate.admit_chunk(
        tenant_id="tenant-a",
        chunk_id="c-l9",
        size_bytes=64,
        epoch=1,
        stage_level=9,
        ood_drift_score=0.0,
        now_ts=11.0,
    )
    assert above_ceiling.decision is ContainmentDecision.REVOKE

    negative_stage = gate.admit_chunk(
        tenant_id="tenant-a",
        chunk_id="c-neg",
        size_bytes=64,
        epoch=1,
        stage_level=-1,
        ood_drift_score=0.0,
        now_ts=12.0,
    )
    assert negative_stage.decision is ContainmentDecision.REVOKE
    assert gate.chunk_count == 1


def test_ood_drift_triggers_automatic_hold_and_revoke() -> None:
    """OOD drift above threshold triggers HOLD; severe drift triggers REVOKE."""
    gate = KVContainmentGate(_make_envelope(ood_drift_threshold=0.25))

    moderate = gate.admit_chunk(
        tenant_id="tenant-a",
        chunk_id="c-hold",
        size_bytes=64,
        epoch=1,
        stage_level=7,
        ood_drift_score=0.35,
        now_ts=10.0,
    )
    assert moderate.decision is ContainmentDecision.HOLD

    severe = gate.admit_chunk(
        tenant_id="tenant-a",
        chunk_id="c-revoke",
        size_bytes=64,
        epoch=1,
        stage_level=7,
        ood_drift_score=0.50,
        now_ts=11.0,
    )
    assert severe.decision is ContainmentDecision.REVOKE
    assert gate.chunk_count == 0


@pytest.mark.parametrize(
    ("bad_size", "bad_drift", "bad_ts"),
    [
        (0, 0.1, 10.0),
        (-64, 0.1, 10.0),
        (True, 0.1, 10.0),
        (float("nan"), 0.1, 10.0),
        (float("inf"), 0.1, 10.0),
        (64, float("nan"), 10.0),
        (64, float("inf"), 10.0),
        (64, float("-inf"), 10.0),
        (64, -0.01, 10.0),
        (64, 0.1, float("nan")),
        (64, 0.1, float("inf")),
        (64, 0.1, -1.0),
    ],
)
def test_adversarial_nan_inf_negative_inputs_fail_closed(
    bad_size: Any, bad_drift: Any, bad_ts: Any
) -> None:
    """NaN, infinity, negative, or boolean inputs always fail closed with REVOKE."""
    gate = KVContainmentGate(_make_envelope())

    record = gate.admit_chunk(
        tenant_id="tenant-a",
        chunk_id="c-adv",
        size_bytes=bad_size,
        epoch=1,
        stage_level=7,
        ood_drift_score=bad_drift,
        now_ts=bad_ts,
    )

    assert record.decision is ContainmentDecision.REVOKE
    assert gate.chunk_count == 0
    assert gate.used_bytes == 0
    # Canonical JSON serialization must stay RFC 8259 valid even for NaN/Inf.
    serialized = record.to_canonical_json()
    parsed = json.loads(serialized)
    assert parsed["decision"] == "REVOKE"
    if isinstance(bad_drift, float) and not math.isfinite(bad_drift):
        assert isinstance(parsed["ood_drift_score"], str)


def test_unauthorized_and_cross_tenant_collision_fail_closed() -> None:
    """Unauthorized tenants and cross-tenant chunk overwrites are revoked."""
    gate = KVContainmentGate(_make_envelope())

    unauth = gate.admit_chunk(
        tenant_id="rogue-tenant",
        chunk_id="c-1",
        size_bytes=64,
        epoch=1,
        stage_level=7,
        ood_drift_score=0.0,
        now_ts=10.0,
    )
    assert unauth.decision is ContainmentDecision.REVOKE

    admitted = gate.admit_chunk(
        tenant_id="tenant-a",
        chunk_id="shared-id",
        size_bytes=64,
        epoch=1,
        stage_level=7,
        ood_drift_score=0.0,
        now_ts=10.0,
    )
    assert admitted.decision is ContainmentDecision.ALLOW

    overwrite = gate.admit_chunk(
        tenant_id="tenant-b",
        chunk_id="shared-id",
        size_bytes=64,
        epoch=1,
        stage_level=7,
        ood_drift_score=0.0,
        now_ts=11.0,
    )
    assert overwrite.decision is ContainmentDecision.REVOKE
    assert gate.chunk_count == 1
    assert gate.used_bytes == 64


def test_capacity_overflow_fails_closed_without_corrupting_state() -> None:
    """Chunks exceeding remaining capacity return HOLD; >max_bytes return REVOKE."""
    gate = KVContainmentGate(_make_envelope(max_bytes=256))

    too_large = gate.admit_chunk(
        tenant_id="tenant-a",
        chunk_id="c-giant",
        size_bytes=512,
        epoch=1,
        stage_level=7,
        ood_drift_score=0.0,
        now_ts=10.0,
    )
    assert too_large.decision is ContainmentDecision.REVOKE

    first = gate.admit_chunk(
        tenant_id="tenant-a",
        chunk_id="c-1",
        size_bytes=200,
        epoch=1,
        stage_level=7,
        ood_drift_score=0.0,
        now_ts=10.0,
    )
    assert first.decision is ContainmentDecision.ALLOW

    overflow = gate.admit_chunk(
        tenant_id="tenant-a",
        chunk_id="c-2",
        size_bytes=100,
        epoch=1,
        stage_level=7,
        ood_drift_score=0.0,
        now_ts=11.0,
    )
    assert overflow.decision is ContainmentDecision.HOLD
    assert gate.used_bytes == 200
    assert gate.chunk_count == 1


def test_quarantine_tenant_purges_chunks_and_blocks_bypass() -> None:
    """Quarantining a tenant purges its memory and blocks all later admissions."""
    gate = KVContainmentGate(_make_envelope())

    assert (
        gate.admit_chunk(
            tenant_id="tenant-a",
            chunk_id="a-1",
            size_bytes=128,
            epoch=1,
            stage_level=7,
            ood_drift_score=0.0,
            now_ts=10.0,
        ).decision
        is ContainmentDecision.ALLOW
    )
    assert (
        gate.admit_chunk(
            tenant_id="tenant-b",
            chunk_id="b-1",
            size_bytes=64,
            epoch=1,
            stage_level=7,
            ood_drift_score=0.0,
            now_ts=10.0,
        ).decision
        is ContainmentDecision.ALLOW
    )

    q_record = gate.quarantine_tenant(
        tenant_id="tenant-a", reason="exfiltration_probe", now_ts=15.0
    )
    assert q_record.decision is ContainmentDecision.QUARANTINED
    assert "tenant-a" in gate.quarantined_tenants
    assert gate.used_bytes == 64
    assert gate.chunk_count == 1

    # Bypass attempt even after advancing epoch must remain quarantined.
    gate.advance_epoch(2)
    bypass = gate.admit_chunk(
        tenant_id="tenant-a",
        chunk_id="a-2",
        size_bytes=32,
        epoch=2,
        stage_level=7,
        ood_drift_score=0.0,
        now_ts=20.0,
    )
    assert bypass.decision is ContainmentDecision.QUARANTINED

    # Unquarantined tenant remains operational.
    other = gate.admit_chunk(
        tenant_id="tenant-b",
        chunk_id="b-2",
        size_bytes=32,
        epoch=2,
        stage_level=7,
        ood_drift_score=0.0,
        now_ts=20.0,
    )
    assert other.decision is ContainmentDecision.ALLOW


def test_kill_switch_blocks_bypass_and_requires_monotonic_epoch_reset() -> None:
    """Kill-switch stays latched until reset with a strictly greater epoch."""
    gate = KVContainmentGate(_make_envelope(min_epoch=2))

    ks_record = gate.trigger_kill_switch(reason="l10_coherence_drop", now_ts=50.0)
    assert ks_record.decision is ContainmentDecision.REVOKE
    assert gate.kill_switch_active is True

    # Direct admission attempt fails closed.
    blocked = gate.admit_chunk(
        tenant_id="tenant-a",
        chunk_id="c-1",
        size_bytes=64,
        epoch=2,
        stage_level=7,
        ood_drift_score=0.0,
        now_ts=51.0,
    )
    assert blocked.decision is ContainmentDecision.REVOKE

    # Advancing epoch alone must NOT disengage the kill-switch.
    gate.advance_epoch(3)
    assert gate.kill_switch_active is True
    still_blocked = gate.admit_chunk(
        tenant_id="tenant-a",
        chunk_id="c-2",
        size_bytes=64,
        epoch=3,
        stage_level=7,
        ood_drift_score=0.0,
        now_ts=52.0,
    )
    assert still_blocked.decision is ContainmentDecision.REVOKE

    # Reset with equal or lower epoch must raise and keep kill-switch active.
    for bad_epoch in (2, 3, True):
        with pytest.raises(ValueError):
            gate.reset_kill_switch(
                new_epoch=bad_epoch, reason="invalid_reset", now_ts=53.0
            )
        assert gate.kill_switch_active is True

    # Reset with strictly greater epoch succeeds and advances high-water mark.
    reset_record = gate.reset_kill_switch(
        new_epoch=4, reason="human_verified_recovery", now_ts=60.0
    )
    assert reset_record.decision is ContainmentDecision.ALLOW
    assert gate.kill_switch_active is False
    assert gate.current_epoch == 4

    # Pre-reset epoch is still rejected as a downgrade.
    stale = gate.admit_chunk(
        tenant_id="tenant-a",
        chunk_id="c-stale",
        size_bytes=64,
        epoch=3,
        stage_level=7,
        ood_drift_score=0.0,
        now_ts=61.0,
    )
    assert stale.decision is ContainmentDecision.REVOKE

    # Admission at the new epoch succeeds.
    recovered = gate.admit_chunk(
        tenant_id="tenant-a",
        chunk_id="c-recovered",
        size_bytes=64,
        epoch=4,
        stage_level=7,
        ood_drift_score=0.0,
        now_ts=62.0,
    )
    assert recovered.decision is ContainmentDecision.ALLOW
