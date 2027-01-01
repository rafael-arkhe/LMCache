# SPDX-License-Identifier: Apache-2.0
"""Tests for transport-neutral API-key verification."""

# Standard
from pathlib import Path
import hashlib
import subprocess
import sys

# Third Party
import pytest

# First Party
from lmcache.v1.common.security.api_key import (
    APIKeyVerifier,
    load_api_keys_from_files,
)
from tests.import_utils import lmcache_subprocess_env, repo_path

_SECURITY_GATE_WORKFLOW = repo_path(".github", "workflows", "arkhe-security-gate.yml")
_PINNED_TRIVY_REUSABLE = (
    "rafael-arkhe/arkhe/.github/workflows/reusable-trivy-scan.yml"
    "@9813fa1ccd2371de88585effe4f09d40abd6a7ed"
)


@pytest.mark.parametrize(
    "token",
    [
        None,
        "",
        " ",
        "   ",
        "\t\n",
        "wrong",
        "wrong-\u00e9",
        " secret",
        "secret ",
        "secret\n",
        "secret\r\n",
        "secret\x00",
        "\x00secret",
        "sec\x00ret",
        "\x1b[31msecret",
        "sec",
        "secret-extra",
        "s" * 4096,
    ],
)
def test_invalid_tokens_are_rejected(token: str | None) -> None:
    """Invalid, control-char, non-ASCII, and length-divergent tokens fail closed."""
    assert not APIKeyVerifier(["secret"]).verify_token(token)


@pytest.mark.parametrize("token", [None, "", " ", "secret", "\x00"])
def test_empty_verifier_is_fail_closed(token: str | None) -> None:
    """A verifier with no configured keys stays disabled and rejects every token."""
    verifier = APIKeyVerifier()
    assert not verifier.enabled
    assert not verifier.verify_token(token)


@pytest.mark.parametrize("keys", [[""], ["valid-key", ""]])
def test_empty_configured_key_raises_value_error(keys: list[str]) -> None:
    """Configuring any empty API key fails closed with ValueError."""
    with pytest.raises(ValueError, match="must not be empty"):
        APIKeyVerifier(keys)


@pytest.mark.parametrize("file_content", ["", "   \n", "\t\r\n", "key-1\nkey-2\n"])
def test_load_api_keys_from_files_rejects_malformed_files(
    tmp_path: Path, file_content: str
) -> None:
    """Empty, whitespace-only, and multi-line key files are rejected fail-closed."""
    key_file = tmp_path / "bad-key"
    key_file.write_text(file_content, encoding="utf-8")
    with pytest.raises(ValueError):
        load_api_keys_from_files([key_file])


def test_sources_are_cumulative_for_rotation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """CLI files and environment sources all contribute accepted keys."""
    cli_file = tmp_path / "cli-key"
    cli_file.write_text("cli-secret\n", encoding="utf-8")
    environment_file = tmp_path / "environment-key"
    environment_file.write_text("file-secret\n", encoding="utf-8")
    monkeypatch.setenv("TEST_API_KEY_FILE", str(environment_file))
    monkeypatch.setenv("TEST_API_KEY", "environment-secret")

    verifier = APIKeyVerifier.from_named_sources(
        [cli_file],
        api_key_env_var="TEST_API_KEY",
        api_key_file_env_var="TEST_API_KEY_FILE",
    )

    assert verifier.verify_token("cli-secret")
    assert verifier.verify_token("file-secret")
    assert verifier.verify_token("environment-secret")
    assert not verifier.verify_token("wrong")


def test_verifier_representation_hides_keys() -> None:
    """Diagnostic representations never reveal secret material."""
    verifier = APIKeyVerifier(["top-secret"])

    assert "top-secret" not in repr(verifier)
    assert "key_count=1" in repr(verifier)


def test_sha256_digests_follow_configured_keys() -> None:
    """Each key yields its SHA-256 digest, so the keys themselves stay private."""
    verifier = APIKeyVerifier(["current", "next"])
    assert verifier.sha256_digests() == (
        hashlib.sha256(b"current").digest(),
        hashlib.sha256(b"next").digest(),
    )
    assert APIKeyVerifier().sha256_digests() == ()


def test_verify_token_behaves_identically_under_python_dash_o() -> None:
    """APIKeyVerifier enforces identical fail-closed behavior under python3 -O."""
    script = """
import sys
from lmcache.v1.common.security.api_key import APIKeyVerifier

if __debug__:
    raise RuntimeError("expected __debug__ to be False under -O")

verifier = APIKeyVerifier(["secret"])
if not verifier.verify_token("secret"):
    raise RuntimeError("valid token rejected under -O")

rejected = [
    None,
    "",
    "   ",
    "secret\\n",
    "secret\\x00",
    "\\x00secret",
    "sec",
    "secret-extra",
    "wrong-\\u00e9",
]
for token in rejected:
    if verifier.verify_token(token):
        raise RuntimeError(f"invalid token accepted under -O: {token!r}")

if "secret" in repr(verifier):
    raise RuntimeError("secret leaked in repr under -O")

try:
    APIKeyVerifier([""])
except ValueError:
    pass
else:
    raise RuntimeError("empty key did not raise ValueError under -O")

sys.exit(0)
"""
    result = subprocess.run(
        [sys.executable, "-O", "-c", script],
        env=lmcache_subprocess_env(),
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr or result.stdout


def test_arkhe_security_gate_workflow_contract() -> None:
    """Fail if the Arkhe CI security gate workflow is missing or weakens its gate."""
    assert _SECURITY_GATE_WORKFLOW.is_file(), (
        f"Missing required security gate workflow: {_SECURITY_GATE_WORKFLOW}"
    )
    content = _SECURITY_GATE_WORKFLOW.read_text(encoding="utf-8")

    assert "contents: read" in content
    assert "write-all" not in content
    assert "contents: write" not in content
    assert _PINNED_TRIVY_REUSABLE in content
    assert "python3 -O -m pytest -q tests/security/" in content
    assert "lmcache/v1/common/kv_provenance.py" in content
    assert "lmcache/v1/memory_orchestrator/asi_containment.py" in content
    assert "tests/security" in content
    assert "ast.Assert" in content
    assert "pickle" in content
