# SPDX-License-Identifier: Apache-2.0
"""F0.1 cryptographic provenance, attestation, and anti-poisoning contracts
for KV-cache / working memory chunks.

This module defines the immutable public interface for strict F0.1 JSON parsing,
deterministic canonical serialization, SHA-256 provenance digest computation, and
fail-closed chunk attestation verification.
"""

# Future
from __future__ import annotations

# Standard
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

PROVENANCE_SCHEMA_VERSION: str = "lmcache.kv_provenance.f01.v1"
DEFAULT_MAX_JSON_DEPTH: int = 32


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


def compute_chunk_hash(payload: bytes | bytearray | memoryview) -> str:
    """Compute the lowercase 64-character SHA-256 hex digest of raw KV chunk bytes.

    Args:
        payload: Raw bytes-like representation of a KV-cache chunk.

    Returns:
        Lowercase 64-character hexadecimal SHA-256 digest string.

    Raises:
        KVPoisoningDetectedError: If ``payload`` is not a bytes-like object.
    """
    raise NotImplementedError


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
    raise NotImplementedError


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
    raise NotImplementedError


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
    raise NotImplementedError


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
        raise NotImplementedError

    def to_dict(self) -> dict[str, Any]:
        """Convert this provenance record into a plain JSON-compatible dictionary.

        Returns:
            Dictionary containing the exact F0.1 provenance fields.
        """
        raise NotImplementedError

    def to_canonical_json(self) -> bytes:
        """Serialize this provenance record into canonical F0.1 UTF-8 JSON bytes.

        Returns:
            Deterministic canonical JSON bytes.

        Raises:
            KVStrictJsonError: If canonicalization fails.
        """
        raise NotImplementedError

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
        raise NotImplementedError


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
        raise NotImplementedError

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
        raise NotImplementedError
