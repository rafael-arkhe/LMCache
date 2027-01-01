# SPDX-License-Identifier: Apache-2.0
"""Consumer and adversarial red-team tests for F0.1 KV-cache provenance."""

# Standard
from typing import Any
import json
import math

# Third Party
import pytest

# First Party
from lmcache.v1.common.kv_provenance import (
    DEFAULT_MAX_JSON_DEPTH,
    KVAttestationPolicy,
    KVAttestationVerifier,
    KVChunkProvenance,
    KVEpochReplayError,
    KVPoisoningDetectedError,
    KVStrictJsonError,
    KVTenantIsolationError,
    canonical_f01_bytes,
    compute_chunk_hash,
    compute_kv_provenance_digest,
    parse_strict_f01_json,
)

POLICY_DIGEST = "a" * 64
OTHER_POLICY_DIGEST = "b" * 64


def _make_policy(
    *,
    model_id: str = "arkhe-llm-v1",
    tenant_id: str = "tenant-alpha",
    policy_digest: str = POLICY_DIGEST,
    min_epoch: int = 1,
    require_parent_chain: bool = False,
) -> KVAttestationPolicy:
    return KVAttestationPolicy(
        expected_model_id=model_id,
        expected_tenant_id=tenant_id,
        policy_digest=policy_digest,
        min_epoch=min_epoch,
        require_parent_chain=require_parent_chain,
    )


def test_kv_chunk_provenance_roundtrip_and_parent_chaining() -> None:
    """KV store/load lifecycle preserves deterministic digests and parent chain."""
    policy = _make_policy(min_epoch=1)
    verifier = KVAttestationVerifier(policy)

    store: dict[str, tuple[bytes, bytes]] = {}
    parent_digest: str | None = None
    verified_digests: list[str] = []

    for idx, payload in enumerate(
        [b"kv-layer0-block0", b"kv-layer0-block1", b"kv-layer0-block2"],
        start=1,
    ):
        chunk_hash = compute_chunk_hash(payload)
        provenance = KVChunkProvenance.create(
            model_id=policy.expected_model_id,
            tenant_id=policy.expected_tenant_id,
            chunk_hash=chunk_hash,
            epoch=idx,
            policy_digest=policy.policy_digest,
            parent_digest=parent_digest,
        )
        raw_envelope = provenance.to_canonical_json()
        store[f"chunk-{idx}"] = (payload, raw_envelope)

        # Simulate readback from untrusted tier and fail-closed verification.
        loaded_payload, loaded_envelope = store[f"chunk-{idx}"]
        parsed = KVChunkProvenance.from_strict_json(loaded_envelope)
        assert parsed == provenance
        assert parsed.to_canonical_json() == loaded_envelope

        result = verifier.verify_chunk(
            loaded_envelope,
            chunk_payload=loaded_payload,
            expected_parent_digest=parent_digest,
            last_verified_epoch=idx - 1,
        )
        assert result.verified is True
        assert result.provenance_digest == provenance.provenance_digest
        assert result.chunk_hash == chunk_hash
        assert result.epoch == idx
        assert result.tenant_id == policy.expected_tenant_id
        assert result.model_id == policy.expected_model_id
        assert result.parent_digest == parent_digest
        assert result.reason == "ok"

        parent_digest = result.provenance_digest
        verified_digests.append(result.provenance_digest)

    # All digests must be distinct lowercase 64-char SHA-256 hex strings.
    assert len(set(verified_digests)) == 3
    for digest in verified_digests:
        assert len(digest) == 64
        assert digest == digest.lower()


def test_canonical_f01_bytes_deterministic_and_fail_closed() -> None:
    """Canonical F0.1 bytes sort keys deterministically and reject invalid values."""
    first = canonical_f01_bytes({"z": 1, "a": {"d": True, "b": [1, 2, None]}})
    second = canonical_f01_bytes({"a": {"b": [1, 2, None], "d": True}, "z": 1})
    assert first == second
    assert first == b'{"a":{"b":[1,2,null],"d":true},"z":1}'

    for bad_float in (math.nan, math.inf, -math.inf):
        with pytest.raises(KVStrictJsonError):
            canonical_f01_bytes({"v": bad_float})

    with pytest.raises(KVStrictJsonError):
        canonical_f01_bytes({"e\u0301": 1})

    with pytest.raises(KVStrictJsonError):
        canonical_f01_bytes({"\u00e9": 1, "e\u0301": 2})

    with pytest.raises(KVStrictJsonError):
        canonical_f01_bytes({"raw": b"not-json"})

    with pytest.raises(KVStrictJsonError):
        canonical_f01_bytes("not-a-mapping")  # type: ignore[arg-type]


def test_rejects_kv_payload_poisoning() -> None:
    """Tampering with KV chunk payload bytes is rejected fail-closed."""
    policy = _make_policy()
    verifier = KVAttestationVerifier(policy)

    original_payload = b"clean-kv-tensor-bytes"
    poisoned_payload = b"clean-kv-tensor-byteX"

    provenance = KVChunkProvenance.create(
        model_id=policy.expected_model_id,
        tenant_id=policy.expected_tenant_id,
        chunk_hash=compute_chunk_hash(original_payload),
        epoch=5,
        policy_digest=policy.policy_digest,
    )

    with pytest.raises(KVPoisoningDetectedError):
        verifier.verify_chunk(provenance, chunk_payload=poisoned_payload)


def test_rejects_provenance_digest_and_metadata_tampering() -> None:
    """Tampering with provenance digest, model_id, or policy_digest fails closed."""
    policy = _make_policy()
    verifier = KVAttestationVerifier(policy)

    payload = b"kv-data"
    chunk_hash = compute_chunk_hash(payload)
    valid = KVChunkProvenance.create(
        model_id=policy.expected_model_id,
        tenant_id=policy.expected_tenant_id,
        chunk_hash=chunk_hash,
        epoch=2,
        policy_digest=policy.policy_digest,
    )

    tampered_digest = (
        "0" if valid.provenance_digest[0] != "0" else "1"
    ) + valid.provenance_digest[1:]
    forged = KVChunkProvenance(
        model_id=valid.model_id,
        tenant_id=valid.tenant_id,
        chunk_hash=valid.chunk_hash,
        epoch=valid.epoch,
        policy_digest=valid.policy_digest,
        parent_digest=valid.parent_digest,
        provenance_digest=tampered_digest,
    )
    with pytest.raises(KVPoisoningDetectedError):
        verifier.verify_chunk(forged, chunk_payload=payload)

    wrong_model = KVChunkProvenance.create(
        model_id="other-model-v2",
        tenant_id=policy.expected_tenant_id,
        chunk_hash=chunk_hash,
        epoch=2,
        policy_digest=policy.policy_digest,
    )
    with pytest.raises(KVPoisoningDetectedError):
        verifier.verify_chunk(wrong_model, chunk_payload=payload)

    wrong_policy = KVChunkProvenance.create(
        model_id=policy.expected_model_id,
        tenant_id=policy.expected_tenant_id,
        chunk_hash=chunk_hash,
        epoch=2,
        policy_digest=OTHER_POLICY_DIGEST,
    )
    with pytest.raises(KVPoisoningDetectedError):
        verifier.verify_chunk(wrong_policy, chunk_payload=payload)


def test_rejects_cross_tenant_replay() -> None:
    """A valid chunk from another tenant is rejected with KVTenantIsolationError."""
    policy_a = _make_policy(tenant_id="tenant-alpha")
    verifier_a = KVAttestationVerifier(policy_a)

    payload = b"tenant-beta-secret-kv"
    tenant_b_prov = KVChunkProvenance.create(
        model_id=policy_a.expected_model_id,
        tenant_id="tenant-beta",
        chunk_hash=compute_chunk_hash(payload),
        epoch=3,
        policy_digest=policy_a.policy_digest,
    )

    with pytest.raises(KVTenantIsolationError):
        verifier_a.verify_chunk(tenant_b_prov, chunk_payload=payload)


def test_rejects_epoch_downgrade_and_exact_replay() -> None:
    """Epoch downgrades and exact duplicate chunk replays fail closed."""
    policy = _make_policy(min_epoch=10)
    verifier = KVAttestationVerifier(policy)

    payload_old = b"kv-old-epoch"
    below_min = KVChunkProvenance.create(
        model_id=policy.expected_model_id,
        tenant_id=policy.expected_tenant_id,
        chunk_hash=compute_chunk_hash(payload_old),
        epoch=9,
        policy_digest=policy.policy_digest,
    )
    with pytest.raises(KVEpochReplayError):
        verifier.verify_chunk(below_min, chunk_payload=payload_old)

    payload_12 = b"kv-epoch-12"
    chunk_12 = KVChunkProvenance.create(
        model_id=policy.expected_model_id,
        tenant_id=policy.expected_tenant_id,
        chunk_hash=compute_chunk_hash(payload_12),
        epoch=12,
        policy_digest=policy.policy_digest,
    )
    # External floor greater than chunk epoch must fail.
    with pytest.raises(KVEpochReplayError):
        verifier.verify_chunk(
            chunk_12, chunk_payload=payload_12, last_verified_epoch=13
        )

    # First verification at epoch 12 succeeds.
    result = verifier.verify_chunk(chunk_12, chunk_payload=payload_12)
    assert result.verified is True

    # Replaying the exact same chunk must fail.
    with pytest.raises(KVEpochReplayError):
        verifier.verify_chunk(chunk_12, chunk_payload=payload_12)

    # Downgrading to epoch 11 after epoch 12 was verified must fail.
    payload_11 = b"kv-epoch-11"
    chunk_11 = KVChunkProvenance.create(
        model_id=policy.expected_model_id,
        tenant_id=policy.expected_tenant_id,
        chunk_hash=compute_chunk_hash(payload_11),
        epoch=11,
        policy_digest=policy.policy_digest,
    )
    with pytest.raises(KVEpochReplayError):
        verifier.verify_chunk(chunk_11, chunk_payload=payload_11)


def test_rejects_parent_chain_violations() -> None:
    """Missing or mismatched parent_digest is rejected when chain is enforced."""
    policy = _make_policy(require_parent_chain=True)
    verifier = KVAttestationVerifier(policy)

    payload = b"chained-kv"
    chunk_hash = compute_chunk_hash(payload)

    root_without_parent = KVChunkProvenance.create(
        model_id=policy.expected_model_id,
        tenant_id=policy.expected_tenant_id,
        chunk_hash=chunk_hash,
        epoch=1,
        policy_digest=policy.policy_digest,
        parent_digest=None,
    )
    with pytest.raises(KVPoisoningDetectedError):
        verifier.verify_chunk(root_without_parent, chunk_payload=payload)

    expected_parent = "c" * 64
    wrong_parent = "d" * 64
    mismatched = KVChunkProvenance.create(
        model_id=policy.expected_model_id,
        tenant_id=policy.expected_tenant_id,
        chunk_hash=chunk_hash,
        epoch=1,
        policy_digest=policy.policy_digest,
        parent_digest=wrong_parent,
    )
    with pytest.raises(KVPoisoningDetectedError):
        verifier.verify_chunk(
            mismatched,
            chunk_payload=payload,
            expected_parent_digest=expected_parent,
        )


@pytest.mark.parametrize(
    "raw_json",
    [
        '{"a": 1, "a": 2}',
        '{"outer": {"dup": 1, "dup": 2}}',
        '{"e\\u0301": 1}',
        '{"\\u00e9": 1, "e\\u0301": 2}',
        '{"val": NaN}',
        '{"val": Infinity}',
        '{"val": -Infinity}',
        '{"val": 1e400}',
        "[1, 2, 3]",
        '"scalar"',
        b"\xff\xfe\xfd",
        "{invalid json",
    ],
)
def test_parse_strict_f01_json_rejects_adversarial_inputs(
    raw_json: str | bytes,
) -> None:
    """Strict F0.1 JSON rejects duplicate keys, non-NFC, NaN/Inf, and bad inputs."""
    with pytest.raises(KVStrictJsonError):
        parse_strict_f01_json(raw_json)


def test_parse_strict_f01_json_depth_limit() -> None:
    """Nesting depth <= 32 is accepted while depth > 32 is rejected fail-closed."""
    depth_32 = '{"a":' * DEFAULT_MAX_JSON_DEPTH + "1" + "}" * DEFAULT_MAX_JSON_DEPTH
    parsed = parse_strict_f01_json(depth_32, max_depth=DEFAULT_MAX_JSON_DEPTH)
    assert isinstance(parsed, dict)

    depth_33 = (
        '{"a":' * (DEFAULT_MAX_JSON_DEPTH + 1)
        + "1"
        + "}" * (DEFAULT_MAX_JSON_DEPTH + 1)
    )
    with pytest.raises(KVStrictJsonError):
        parse_strict_f01_json(depth_33, max_depth=DEFAULT_MAX_JSON_DEPTH)

    # Mixed dict + list nesting exceeding max_depth must also be rejected.
    mixed_depth_33 = '{"a":' + "[" * 32 + "1" + "]" * 32 + "}"
    with pytest.raises(KVStrictJsonError):
        parse_strict_f01_json(mixed_depth_33, max_depth=DEFAULT_MAX_JSON_DEPTH)

    # Very deep nesting must raise KVStrictJsonError instead of RecursionError.
    extreme_depth = '{"a":' * 1500 + "1" + "}" * 1500
    with pytest.raises(KVStrictJsonError):
        parse_strict_f01_json(extreme_depth, max_depth=DEFAULT_MAX_JSON_DEPTH)


def test_rejects_unknown_and_missing_fields_fail_closed() -> None:
    """Unknown fields or missing required fields in provenance records fail closed."""
    policy = _make_policy()
    verifier = KVAttestationVerifier(policy)

    payload = b"kv-strict-schema"
    prov = KVChunkProvenance.create(
        model_id=policy.expected_model_id,
        tenant_id=policy.expected_tenant_id,
        chunk_hash=compute_chunk_hash(payload),
        epoch=1,
        policy_digest=policy.policy_digest,
    )

    # Inject an unknown field into JSON and into mapping.
    injected_dict: dict[str, Any] = prov.to_dict()
    injected_dict["untrusted_extra"] = "poison"
    injected_json = json.dumps(injected_dict)

    with pytest.raises(KVPoisoningDetectedError):
        KVChunkProvenance.from_strict_json(injected_json)

    with pytest.raises(KVPoisoningDetectedError):
        verifier.verify_chunk(injected_json, chunk_payload=payload)

    with pytest.raises(KVPoisoningDetectedError):
        verifier.verify_chunk(injected_dict, chunk_payload=payload)

    # Omit a required field.
    incomplete_dict = prov.to_dict()
    del incomplete_dict["provenance_digest"]
    with pytest.raises(KVPoisoningDetectedError):
        verifier.verify_chunk(incomplete_dict, chunk_payload=payload)


def test_rejects_invalid_digest_and_epoch_types() -> None:
    """Invalid SHA-256 hex strings and boolean/negative epochs are rejected."""
    valid_hash = compute_chunk_hash(b"ok")

    with pytest.raises(KVPoisoningDetectedError):
        compute_kv_provenance_digest(
            model_id="m",
            tenant_id="t",
            chunk_hash="A" * 64,  # uppercase hex rejected
            epoch=1,
            policy_digest=POLICY_DIGEST,
        )

    with pytest.raises(KVPoisoningDetectedError):
        compute_kv_provenance_digest(
            model_id="m",
            tenant_id="t",
            chunk_hash=valid_hash,
            epoch=True,  # bool is subclass of int, must be rejected
            policy_digest=POLICY_DIGEST,
        )

    with pytest.raises(KVPoisoningDetectedError):
        compute_kv_provenance_digest(
            model_id="m",
            tenant_id="t",
            chunk_hash=valid_hash,
            epoch=-1,
            policy_digest=POLICY_DIGEST,
        )
