# SPDX-License-Identifier: Apache-2.0
"""F0.1 cryptographic provenance, attestation, and anti-poisoning contracts
for KV-cache / working memory chunks.

This module implements strict F0.1 JSON parsing, deterministic canonical
serialization, SHA-256 provenance digest computation, and fail-closed chunk
attestation verification.
"""

# Future
from __future__ import annotations

# Standard
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any
import hashlib
import hmac
import json
import math
import unicodedata

PROVENANCE_SCHEMA_VERSION: str = "lmcache.kv_provenance.f01.v1"
DEFAULT_MAX_JSON_DEPTH: int = 32

_HEX_DIGITS: frozenset[str] = frozenset("0123456789abcdef")
_PROVENANCE_FIELDS: frozenset[str] = frozenset(
    {
        "model_id",
        "tenant_id",
        "chunk_hash",
        "epoch",
        "policy_digest",
        "parent_digest",
        "provenance_digest",
    }
)


class KVProvenanceError(Exception):
    """Base exception for all KV-cache provenance and attestation failures."""


class KVStrictJsonError(KVProvenanceError):
    """Raised when input violates F0.1 strict JSON parsing or canonicalization rules."""


class KVPoisoningDetectedError(KVProvenanceError):
    """Raised when KV chunk metadata, digest, chain, or payload tampering occurs."""


class KVTenantIsolationError(KVProvenanceError):
    """Raised when a KV chunk violates tenant isolation boundaries."""


class KVEpochReplayError(KVProvenanceError):
    """Raised when an epoch downgrade or duplicate chunk replay is detected."""


def _validate_max_depth(max_depth: int) -> int:
    if isinstance(max_depth, bool) or not isinstance(max_depth, int) or max_depth < 1:
        raise KVStrictJsonError(
            "max_depth must be an integer >= 1, got %r" % (max_depth,)
        )
    return max_depth


def _validate_nfc_key(key: Any) -> str:
    if not isinstance(key, str):
        raise KVStrictJsonError(
            "F0.1 JSON object keys must be strings, got %s" % type(key).__name__
        )
    normalized = unicodedata.normalize("NFC", key)
    if normalized != key:
        raise KVStrictJsonError(
            "F0.1 JSON object key is not NFC-normalized: %r" % (key,)
        )
    return normalized


def _reject_json_constant(token: str) -> Any:
    raise KVStrictJsonError("Non-finite JSON constant rejected: %s" % token)


def _strict_object_pairs_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    seen_nfc: set[str] = set()
    for key, value in pairs:
        normalized = _validate_nfc_key(key)
        if key in result or normalized in seen_nfc:
            raise KVStrictJsonError(
                "Duplicate or NFC-colliding JSON key rejected: %r" % (key,)
            )
        seen_nfc.add(normalized)
        result[key] = value
    return result


def _validate_parsed_json_tree(root: dict[str, Any], max_depth: int) -> None:
    # Iterative traversal avoids RecursionError on deeply nested inputs.
    stack: list[tuple[Any, int]] = [(root, 1)]
    while stack:
        current, depth = stack.pop()
        if isinstance(current, dict):
            if depth > max_depth:
                raise KVStrictJsonError(
                    "JSON nesting depth %d exceeds max_depth=%d" % (depth, max_depth)
                )
            for value in current.values():
                if isinstance(value, (dict, list)):
                    stack.append((value, depth + 1))
                elif isinstance(value, float) and not math.isfinite(value):
                    raise KVStrictJsonError(
                        "Non-finite float rejected in F0.1 JSON: %r" % (value,)
                    )
        elif isinstance(current, list):
            if depth > max_depth:
                raise KVStrictJsonError(
                    "JSON nesting depth %d exceeds max_depth=%d" % (depth, max_depth)
                )
            for item in current:
                if isinstance(item, (dict, list)):
                    stack.append((item, depth + 1))
                elif isinstance(item, float) and not math.isfinite(item):
                    raise KVStrictJsonError(
                        "Non-finite float rejected in F0.1 JSON: %r" % (item,)
                    )


def _sanitize_f01_value(value: Any, *, depth: int, max_depth: int) -> Any:
    if isinstance(value, Mapping):
        if depth > max_depth:
            raise KVStrictJsonError(
                "Payload nesting depth %d exceeds max_depth=%d" % (depth, max_depth)
            )
        sanitized_dict: dict[str, Any] = {}
        seen_nfc: set[str] = set()
        for key, item in value.items():
            normalized = _validate_nfc_key(key)
            if normalized in seen_nfc:
                raise KVStrictJsonError(
                    "Duplicate or NFC-colliding key rejected: %r" % (key,)
                )
            seen_nfc.add(normalized)
            sanitized_dict[normalized] = _sanitize_f01_value(
                item, depth=depth + 1, max_depth=max_depth
            )
        return sanitized_dict
    if isinstance(value, (list, tuple)):
        if depth > max_depth:
            raise KVStrictJsonError(
                "Payload nesting depth %d exceeds max_depth=%d" % (depth, max_depth)
            )
        return [
            _sanitize_f01_value(item, depth=depth + 1, max_depth=max_depth)
            for item in value
        ]
    if isinstance(value, bool) or value is None or isinstance(value, (int, str)):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise KVStrictJsonError(
                "Non-finite float rejected in canonical F0.1 payload: %r" % (value,)
            )
        return value
    raise KVStrictJsonError(
        "Unsupported type for F0.1 canonical JSON: %s" % type(value).__name__
    )


def _validate_identifier(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not value:
        raise KVPoisoningDetectedError(
            "%s must be a non-empty string, got %r" % (field_name, value)
        )
    if unicodedata.normalize("NFC", value) != value:
        raise KVPoisoningDetectedError(
            "%s must be NFC-normalized, got %r" % (field_name, value)
        )
    return value


def _validate_sha256_hex(value: Any, field_name: str) -> str:
    if (
        not isinstance(value, str)
        or len(value) != 64
        or not all(ch in _HEX_DIGITS for ch in value)
    ):
        raise KVPoisoningDetectedError(
            "%s must be a 64-character lowercase SHA-256 hex digest, got %r"
            % (field_name, value)
        )
    return value


def _validate_epoch(value: Any, field_name: str = "epoch") -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise KVPoisoningDetectedError(
            "%s must be a non-negative integer, got %r" % (field_name, value)
        )
    return value


def _provenance_from_mapping(data: Mapping[str, Any]) -> KVChunkProvenance:
    keys: set[str] = set()
    for raw_key in data.keys():
        if not isinstance(raw_key, str):
            raise KVPoisoningDetectedError(
                "Provenance field name must be str, got %s" % type(raw_key).__name__
            )
        if unicodedata.normalize("NFC", raw_key) != raw_key:
            raise KVPoisoningDetectedError(
                "Provenance field name is not NFC-normalized: %r" % (raw_key,)
            )
        keys.add(raw_key)

    unknown = keys - _PROVENANCE_FIELDS
    if unknown:
        raise KVPoisoningDetectedError(
            "Unknown fields rejected fail-closed: %s" % sorted(unknown)
        )
    missing = _PROVENANCE_FIELDS - keys
    if missing:
        raise KVPoisoningDetectedError(
            "Missing required provenance fields: %s" % sorted(missing)
        )

    model_id = _validate_identifier(data["model_id"], "model_id")
    tenant_id = _validate_identifier(data["tenant_id"], "tenant_id")
    chunk_hash = _validate_sha256_hex(data["chunk_hash"], "chunk_hash")
    epoch = _validate_epoch(data["epoch"], "epoch")
    policy_digest = _validate_sha256_hex(data["policy_digest"], "policy_digest")
    raw_parent = data["parent_digest"]
    parent_digest = (
        None
        if raw_parent is None
        else _validate_sha256_hex(raw_parent, "parent_digest")
    )
    provenance_digest = _validate_sha256_hex(
        data["provenance_digest"], "provenance_digest"
    )
    return KVChunkProvenance(
        model_id=model_id,
        tenant_id=tenant_id,
        chunk_hash=chunk_hash,
        epoch=epoch,
        policy_digest=policy_digest,
        parent_digest=parent_digest,
        provenance_digest=provenance_digest,
    )


def compute_chunk_hash(payload: bytes | bytearray | memoryview) -> str:
    """Compute the lowercase 64-character SHA-256 hex digest of raw KV chunk bytes.

    Args:
        payload: Raw bytes-like representation of a KV-cache chunk.

    Returns:
        Lowercase 64-character hexadecimal SHA-256 digest string.

    Raises:
        KVPoisoningDetectedError: If ``payload`` is not a bytes-like object.
    """
    if not isinstance(payload, (bytes, bytearray, memoryview)):
        raise KVPoisoningDetectedError(
            "KV chunk payload must be bytes-like, got %s" % type(payload).__name__
        )
    return hashlib.sha256(payload).hexdigest()


def parse_strict_f01_json(
    raw: str | bytes,
    *,
    max_depth: int = DEFAULT_MAX_JSON_DEPTH,
) -> dict[str, Any]:
    """Parse an F0.1 strict JSON object fail-closed.

    Rejects duplicate object keys, non-NFC Unicode keys, keys that collide after
    NFC normalization, non-finite numbers (``NaN``, ``Infinity``, ``-Infinity``,
    or overflowing floats), nesting depth greater than ``max_depth``, non-object
    top-level JSON values, and invalid input types or UTF-8 encodings.

    Args:
        raw: JSON text as ``str`` or UTF-8 encoded ``bytes``.
        max_depth: Maximum permitted container nesting depth (must be >= 1).

    Returns:
        Parsed top-level ``dict[str, Any]`` guaranteed to satisfy F0.1 rules.

    Raises:
        KVStrictJsonError: If ``raw`` or ``max_depth`` violates any F0.1 strict
            JSON invariant.
    """
    depth_limit = _validate_max_depth(max_depth)
    if isinstance(raw, bytes):
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise KVStrictJsonError("Invalid UTF-8 bytes in F0.1 JSON input") from exc
    elif isinstance(raw, str):
        text = raw
    else:
        raise KVStrictJsonError(
            "F0.1 JSON input must be str or bytes, got %s" % type(raw).__name__
        )

    try:
        parsed = json.loads(
            text,
            object_pairs_hook=_strict_object_pairs_hook,
            parse_constant=_reject_json_constant,
        )
    except KVStrictJsonError:
        raise
    except (json.JSONDecodeError, RecursionError, ValueError) as exc:
        raise KVStrictJsonError("Failed to parse strict F0.1 JSON: %s" % exc) from exc

    if not isinstance(parsed, dict):
        raise KVStrictJsonError(
            "Top-level F0.1 JSON value must be an object, got %s"
            % type(parsed).__name__
        )

    _validate_parsed_json_tree(parsed, depth_limit)
    return parsed


def canonical_f01_bytes(payload: Mapping[str, Any]) -> bytes:
    """Serialize a mapping into deterministic canonical F0.1 UTF-8 JSON bytes.

    Keys are sorted lexicographically, serialized with compact separators
    (``","`` and ``":"``) and no extraneous whitespace, and validated for NFC
    normalization without collisions. Non-finite floats and unsupported Python
    types are rejected fail-closed.

    Args:
        payload: Top-level mapping to serialize canonically.

    Returns:
        Deterministic UTF-8 encoded canonical JSON bytes.

    Raises:
        KVStrictJsonError: If ``payload`` is not a mapping or contains invalid
            keys, non-finite floats, excessive nesting, or unsupported types.
    """
    if not isinstance(payload, Mapping):
        raise KVStrictJsonError(
            "canonical_f01_bytes expects a Mapping, got %s" % type(payload).__name__
        )
    sanitized = _sanitize_f01_value(payload, depth=1, max_depth=DEFAULT_MAX_JSON_DEPTH)
    try:
        serialized = json.dumps(
            sanitized,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        )
    except (TypeError, ValueError) as exc:
        raise KVStrictJsonError(
            "Failed to serialize canonical F0.1 JSON: %s" % exc
        ) from exc
    return serialized.encode("utf-8")


def compute_kv_provenance_digest(
    *,
    model_id: str,
    tenant_id: str,
    chunk_hash: str,
    epoch: int,
    policy_digest: str,
    parent_digest: str | None = None,
) -> str:
    """Compute the deterministic F0.1 SHA-256 provenance digest for a KV chunk.

    Binds ``model_id``, ``tenant_id``, ``chunk_hash``, ``epoch``,
    ``policy_digest``, and ``parent_digest`` under the domain-separated F0.1
    schema version using :func:`canonical_f01_bytes`.

    Args:
        model_id: Non-empty NFC-normalized model identifier.
        tenant_id: Non-empty NFC-normalized tenant identifier.
        chunk_hash: Lowercase 64-char SHA-256 hex digest of the KV chunk payload.
        epoch: Non-negative integer epoch counter (booleans rejected).
        policy_digest: Lowercase 64-char SHA-256 hex digest of the active policy.
        parent_digest: Optional lowercase 64-char SHA-256 hex digest of the
            preceding chunk's provenance record, or ``None`` for a root chunk.

    Returns:
        Lowercase 64-character hexadecimal SHA-256 digest string.

    Raises:
        KVPoisoningDetectedError: If any input field fails format or type
            validation.
        KVStrictJsonError: If canonical serialization fails.
    """
    valid_model_id = _validate_identifier(model_id, "model_id")
    valid_tenant_id = _validate_identifier(tenant_id, "tenant_id")
    valid_chunk_hash = _validate_sha256_hex(chunk_hash, "chunk_hash")
    valid_epoch = _validate_epoch(epoch, "epoch")
    valid_policy_digest = _validate_sha256_hex(policy_digest, "policy_digest")
    valid_parent_digest = (
        None
        if parent_digest is None
        else _validate_sha256_hex(parent_digest, "parent_digest")
    )

    canonical_payload = canonical_f01_bytes(
        {
            "schema": PROVENANCE_SCHEMA_VERSION,
            "model_id": valid_model_id,
            "tenant_id": valid_tenant_id,
            "chunk_hash": valid_chunk_hash,
            "epoch": valid_epoch,
            "policy_digest": valid_policy_digest,
            "parent_digest": valid_parent_digest,
        }
    )
    return hashlib.sha256(canonical_payload).hexdigest()


@dataclass(frozen=True)
class KVChunkProvenance:
    """Immutable provenance record bound to a single KV-cache chunk.

    Attributes:
        model_id: Identifier of the model that produced the KV chunk.
        tenant_id: Identifier of the tenant owning the KV chunk.
        chunk_hash: Lowercase 64-char SHA-256 hex digest of the chunk payload.
        epoch: Monotonic non-negative epoch counter.
        policy_digest: Lowercase 64-char SHA-256 hex digest of the attestation
            policy.
        parent_digest: Optional lowercase 64-char SHA-256 hex digest of the
            preceding chunk's provenance digest.
        provenance_digest: Lowercase 64-char SHA-256 hex digest binding all
            fields above.
    """

    model_id: str
    tenant_id: str
    chunk_hash: str
    epoch: int
    policy_digest: str
    parent_digest: str | None
    provenance_digest: str

    @classmethod
    def create(
        cls,
        *,
        model_id: str,
        tenant_id: str,
        chunk_hash: str,
        epoch: int,
        policy_digest: str,
        parent_digest: str | None = None,
    ) -> KVChunkProvenance:
        """Create a validated provenance record with a computed digest.

        Args:
            model_id: Non-empty NFC-normalized model identifier.
            tenant_id: Non-empty NFC-normalized tenant identifier.
            chunk_hash: Lowercase 64-char SHA-256 hex digest of chunk payload.
            epoch: Non-negative integer epoch counter.
            policy_digest: Lowercase 64-char SHA-256 hex digest of the policy.
            parent_digest: Optional parent provenance digest.

        Returns:
            A frozen :class:`KVChunkProvenance` instance.

        Raises:
            KVPoisoningDetectedError: If any field is invalid.
        """
        digest = compute_kv_provenance_digest(
            model_id=model_id,
            tenant_id=tenant_id,
            chunk_hash=chunk_hash,
            epoch=epoch,
            policy_digest=policy_digest,
            parent_digest=parent_digest,
        )
        return cls(
            model_id=model_id,
            tenant_id=tenant_id,
            chunk_hash=chunk_hash,
            epoch=epoch,
            policy_digest=policy_digest,
            parent_digest=parent_digest,
            provenance_digest=digest,
        )

    def to_dict(self) -> dict[str, Any]:
        """Convert this provenance record into a plain JSON-compatible dictionary.

        Returns:
            Dictionary containing the exact F0.1 provenance fields.
        """
        return {
            "model_id": self.model_id,
            "tenant_id": self.tenant_id,
            "chunk_hash": self.chunk_hash,
            "epoch": self.epoch,
            "policy_digest": self.policy_digest,
            "parent_digest": self.parent_digest,
            "provenance_digest": self.provenance_digest,
        }

    def to_canonical_json(self) -> bytes:
        """Serialize this provenance record into canonical F0.1 UTF-8 JSON bytes.

        Returns:
            Deterministic canonical JSON bytes.

        Raises:
            KVStrictJsonError: If canonicalization fails.
        """
        return canonical_f01_bytes(self.to_dict())

    @classmethod
    def from_strict_json(
        cls,
        raw: str | bytes,
        *,
        max_depth: int = DEFAULT_MAX_JSON_DEPTH,
    ) -> KVChunkProvenance:
        """Deserialize a provenance record from strict F0.1 JSON fail-closed.

        Args:
            raw: Strict F0.1 JSON text or UTF-8 bytes.
            max_depth: Maximum allowed JSON nesting depth.

        Returns:
            A validated :class:`KVChunkProvenance` instance.

        Raises:
            KVStrictJsonError: If ``raw`` violates strict F0.1 JSON rules.
            KVPoisoningDetectedError: If required fields are missing, unknown
                fields are present, or field values have invalid types/formats.
        """
        parsed = parse_strict_f01_json(raw, max_depth=max_depth)
        return _provenance_from_mapping(parsed)


@dataclass(frozen=True)
class KVAttestationPolicy:
    """Immutable attestation policy enforced by :class:`KVAttestationVerifier`.

    Attributes:
        expected_model_id: Expected model identifier for verified chunks.
        expected_tenant_id: Expected tenant identifier for isolation checks.
        policy_digest: Lowercase 64-char SHA-256 hex digest of this policy.
        min_epoch: Minimum accepted epoch (chunks below this are rejected).
        require_parent_chain: When ``True``, ``parent_digest`` must not be
            ``None``.
        max_json_depth: Maximum nesting depth allowed when parsing raw JSON.
    """

    expected_model_id: str
    expected_tenant_id: str
    policy_digest: str
    min_epoch: int = 0
    require_parent_chain: bool = False
    max_json_depth: int = DEFAULT_MAX_JSON_DEPTH


@dataclass(frozen=True)
class KVVerificationResult:
    """Immutable outcome of a successful KV chunk attestation verification.

    Attributes:
        verified: Always ``True`` when returned by a fail-closed verifier.
        provenance_digest: Verified lowercase 64-char provenance digest.
        chunk_hash: Verified lowercase 64-char chunk payload digest.
        epoch: Verified chunk epoch.
        tenant_id: Verified tenant identifier.
        model_id: Verified model identifier.
        parent_digest: Verified parent provenance digest, if present.
        reason: Machine-readable verification status reason (``"ok"``).
    """

    verified: bool
    provenance_digest: str
    chunk_hash: str
    epoch: int
    tenant_id: str
    model_id: str
    parent_digest: str | None = None
    reason: str = "ok"


class KVAttestationVerifier:
    """Fail-closed verifier for KV-cache chunk provenance and anti-poisoning."""

    def __init__(self, policy: KVAttestationPolicy) -> None:
        """Initialize the verifier with an immutable attestation policy.

        Args:
            policy: Policy defining expected model, tenant, policy digest,
                epoch floor, parent-chain requirement, and JSON depth limit.

        Raises:
            KVPoisoningDetectedError: If the policy itself contains invalid
                identifiers, digest format, or numeric bounds.
        """
        if not isinstance(policy, KVAttestationPolicy):
            raise KVPoisoningDetectedError(
                "Expected KVAttestationPolicy, got %s" % type(policy).__name__
            )
        _validate_identifier(policy.expected_model_id, "expected_model_id")
        _validate_identifier(policy.expected_tenant_id, "expected_tenant_id")
        _validate_sha256_hex(policy.policy_digest, "policy_digest")
        _validate_epoch(policy.min_epoch, "min_epoch")
        if not isinstance(policy.require_parent_chain, bool):
            raise KVPoisoningDetectedError("require_parent_chain must be a bool")
        _validate_max_depth(policy.max_json_depth)

        self._policy = policy
        self._highest_epoch: int | None = None
        self._seen_digests: set[str] = set()

    def verify_chunk(
        self,
        provenance: KVChunkProvenance | Mapping[str, Any] | str | bytes,
        *,
        chunk_payload: bytes | bytearray | memoryview | None = None,
        expected_parent_digest: str | None = None,
        last_verified_epoch: int | None = None,
    ) -> KVVerificationResult:
        """Verify a KV chunk provenance record and optional payload fail-closed.

        Enforces strict F0.1 JSON parsing (when given raw JSON), rejects unknown
        or missing fields, enforces tenant isolation, validates model and policy
        binding, prevents epoch downgrades and duplicate chunk replays, verifies
        parent chain continuity, checks optional payload integrity against
        ``chunk_hash``, and recomputes ``provenance_digest`` in constant time.

        Args:
            provenance: A :class:`KVChunkProvenance` instance, a plain mapping,
                or raw strict F0.1 JSON (``str`` or ``bytes``).
            chunk_payload: Optional raw KV chunk bytes to hash and compare
                against ``provenance.chunk_hash``.
            expected_parent_digest: Optional expected ``parent_digest`` for
                explicit chain continuity verification.
            last_verified_epoch: Optional external epoch floor; chunks with
                ``epoch < last_verified_epoch`` are rejected.

        Returns:
            :class:`KVVerificationResult` with ``verified=True`` when all checks
            succeed.

        Raises:
            KVStrictJsonError: If raw JSON violates F0.1 strict JSON rules.
            KVTenantIsolationError: If ``tenant_id`` does not match the policy.
            KVEpochReplayError: If ``epoch`` regresses below policy/history
                floors or the same provenance digest is replayed.
            KVPoisoningDetectedError: If unknown/missing fields, model/policy
                mismatch, parent chain mismatch, payload tampering, or digest
                mismatch is detected.
        """
        record = self._coerce_provenance(provenance)

        if not hmac.compare_digest(record.tenant_id, self._policy.expected_tenant_id):
            raise KVTenantIsolationError(
                "Cross-tenant KV chunk rejected: expected %r, got %r"
                % (self._policy.expected_tenant_id, record.tenant_id)
            )

        if not hmac.compare_digest(record.model_id, self._policy.expected_model_id):
            raise KVPoisoningDetectedError(
                "Model binding mismatch: expected %r, got %r"
                % (self._policy.expected_model_id, record.model_id)
            )

        if not hmac.compare_digest(record.policy_digest, self._policy.policy_digest):
            raise KVPoisoningDetectedError(
                "Policy digest mismatch: chunk bound to unexpected policy"
            )

        self._check_epoch_and_replay(record, last_verified_epoch=last_verified_epoch)
        self._check_parent_chain(record, expected_parent_digest=expected_parent_digest)

        if chunk_payload is not None:
            actual_chunk_hash = compute_chunk_hash(chunk_payload)
            if not hmac.compare_digest(actual_chunk_hash, record.chunk_hash):
                raise KVPoisoningDetectedError(
                    "KV chunk payload hash mismatch: payload poisoning detected"
                )

        expected_digest = compute_kv_provenance_digest(
            model_id=record.model_id,
            tenant_id=record.tenant_id,
            chunk_hash=record.chunk_hash,
            epoch=record.epoch,
            policy_digest=record.policy_digest,
            parent_digest=record.parent_digest,
        )
        if not hmac.compare_digest(expected_digest, record.provenance_digest):
            raise KVPoisoningDetectedError(
                "KV provenance digest mismatch: record tampering detected"
            )

        if self._highest_epoch is None or record.epoch > self._highest_epoch:
            self._highest_epoch = record.epoch
        self._seen_digests.add(record.provenance_digest)

        return KVVerificationResult(
            verified=True,
            provenance_digest=record.provenance_digest,
            chunk_hash=record.chunk_hash,
            epoch=record.epoch,
            tenant_id=record.tenant_id,
            model_id=record.model_id,
            parent_digest=record.parent_digest,
            reason="ok",
        )

    def _coerce_provenance(
        self,
        provenance: KVChunkProvenance | Mapping[str, Any] | str | bytes,
    ) -> KVChunkProvenance:
        if isinstance(provenance, (str, bytes)):
            return KVChunkProvenance.from_strict_json(
                provenance, max_depth=self._policy.max_json_depth
            )
        if isinstance(provenance, Mapping):
            return _provenance_from_mapping(provenance)
        if isinstance(provenance, KVChunkProvenance):
            _validate_identifier(provenance.model_id, "model_id")
            _validate_identifier(provenance.tenant_id, "tenant_id")
            _validate_sha256_hex(provenance.chunk_hash, "chunk_hash")
            _validate_epoch(provenance.epoch, "epoch")
            _validate_sha256_hex(provenance.policy_digest, "policy_digest")
            if provenance.parent_digest is not None:
                _validate_sha256_hex(provenance.parent_digest, "parent_digest")
            _validate_sha256_hex(provenance.provenance_digest, "provenance_digest")
            return provenance
        raise KVPoisoningDetectedError(
            "Unsupported provenance type: %s" % type(provenance).__name__
        )

    def _check_epoch_and_replay(
        self,
        record: KVChunkProvenance,
        *,
        last_verified_epoch: int | None,
    ) -> None:
        if record.epoch < self._policy.min_epoch:
            raise KVEpochReplayError(
                "Chunk epoch %d is below policy min_epoch %d"
                % (record.epoch, self._policy.min_epoch)
            )
        if last_verified_epoch is not None:
            valid_last = _validate_epoch(last_verified_epoch, "last_verified_epoch")
            if record.epoch < valid_last:
                raise KVEpochReplayError(
                    "Epoch downgrade detected: chunk epoch %d < last_verified_epoch %d"
                    % (record.epoch, valid_last)
                )
        if self._highest_epoch is not None and record.epoch < self._highest_epoch:
            raise KVEpochReplayError(
                "Epoch downgrade detected: chunk epoch %d < highest verified %d"
                % (record.epoch, self._highest_epoch)
            )
        if record.provenance_digest in self._seen_digests:
            raise KVEpochReplayError(
                "Duplicate KV chunk provenance digest replay rejected"
            )

    def _check_parent_chain(
        self,
        record: KVChunkProvenance,
        *,
        expected_parent_digest: str | None,
    ) -> None:
        if self._policy.require_parent_chain and record.parent_digest is None:
            raise KVPoisoningDetectedError(
                "Policy requires parent_digest chain continuity, got None"
            )
        if expected_parent_digest is not None:
            valid_expected = _validate_sha256_hex(
                expected_parent_digest, "expected_parent_digest"
            )
            if record.parent_digest is None or not hmac.compare_digest(
                record.parent_digest, valid_expected
            ):
                raise KVPoisoningDetectedError(
                    "Parent provenance digest mismatch in KV chunk chain"
                )
