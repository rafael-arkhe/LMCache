# SPDX-License-Identifier: Apache-2.0
"""Consumer contract tests for Arkhe governance workflows and contracts."""

# Standard
from dataclasses import dataclass
from pathlib import Path
import json
import re
import shutil

# Third Party
import pytest

_ROOT = Path(__file__).resolve().parents[2]
_EXPECTED_HUB_SHA = "9813fa1ccd2371de88585effe4f09d40abd6a7ed"
_EXPECTED_ARCH_REGISTRY_SHA = "9bbdd16784ef79f6adb61bdcbbba916380067b9b"
_ARCH_REGISTRY_WORKFLOW_FILE = "architecture-registry-guard.yml"
_ARCH_REGISTRY_REUSABLE_WORKFLOW = (
    "rafael-arkhe/arkhe-chain/.github/workflows/reusable-architecture-guard.yml"
)
_SHA40_RE = re.compile(r"^[0-9a-f]{40}$")
_SEMVER_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+$")
_USES_RE = re.compile(
    r"^\s*(?:-\s*)?uses:\s*['\"]?(rafael-arkhe/arkhe/\.github/workflows/[^@'\"\s#]+)@([^'\"\s#]+)['\"]?"
)
_ARCH_REGISTRY_USES_RE = re.compile(
    r"^\s*(?:-\s*)?uses:\s*['\"]?"
    r"(rafael-arkhe/arkhe-chain/\.github/workflows/[^@'\"\s#]+)@([^'\"\s#]+)['\"]?"
)
_ANY_USES_RE = re.compile(r"^(\s*)(?:-\s*)?uses:\s*['\"]?([^'\"\s#]+)['\"]?")
_CHECKOUT_GIT_PUSH_EXEMPT_WORKFLOWS = frozenset({"weekly_full_build.yml"})
_REQUIRED_DEPENDABOT_ECOSYSTEMS = (
    "github-actions",
    "pip",
    "cargo",
    "docker",
    "gomod",
)
_HASHED_REQUIREMENTS_FILES = (
    "benchmarks/multi_round_qa/requirements.txt",
    "examples/agents/requirements.txt",
)
_FORBIDDEN_PERMISSIONS = ("write-all", "read-all", ": write")
_PTBR_ALLOWED_KEYS = frozenset(
    {
        "schemaVersion",
        "glossaryFiles",
        "htmlLangIgnoreGlobs",
        "htmlLangAllowedPlaceholders",
        "docsLanguageIgnoreGlobs",
        "governedDocGlobs",
        "sealedManifestPaths",
        "parallelPtPtCatalogs",
        "lexiconSourceExtensions",
        "lexiconIgnoreGlobs",
        "includeTestsInLexicon",
    }
)


@dataclass(frozen=True)
class WorkflowContract:
    """Expected contract for an Arkhe reusable governance workflow."""

    filename: str
    reusable_workflow: str
    ref_input: str


_EXPECTED_WORKFLOWS: tuple[WorkflowContract, ...] = (
    WorkflowContract(
        filename="guardrail-audit.yml",
        reusable_workflow=(
            "rafael-arkhe/arkhe/.github/workflows/reusable-guardrail-audit.yml"
        ),
        ref_input="hub_ref",
    ),
    WorkflowContract(
        filename="ci-supply-chain-guard.yml",
        reusable_workflow=(
            "rafael-arkhe/arkhe/.github/workflows/reusable-ci-supply-chain-guard.yml"
        ),
        ref_input="guard_ref",
    ),
    WorkflowContract(
        filename="workflow-permissions-guard.yml",
        reusable_workflow=(
            "rafael-arkhe/arkhe/.github/workflows/"
            "reusable-workflow-permissions-guard.yml"
        ),
        ref_input="tools_ref",
    ),
    WorkflowContract(
        filename="workflow-lint.yml",
        reusable_workflow=(
            "rafael-arkhe/arkhe/.github/workflows/reusable-workflow-guard.yml"
        ),
        ref_input="tools_ref",
    ),
    WorkflowContract(
        filename="ptbr-governance.yml",
        reusable_workflow=(
            "rafael-arkhe/arkhe/.github/workflows/reusable-ptbr-guard.yml"
        ),
        ref_input="glossary_ref",
    ),
    WorkflowContract(
        filename="dora-metrics.yml",
        reusable_workflow=(
            "rafael-arkhe/arkhe/.github/workflows/reusable-dora-metrics.yml"
        ),
        ref_input="hub_ref",
    ),
)


def _require(condition: bool, message: str) -> None:
    """Enforce a test invariant without relying on bare assert statements.

    Args:
        condition: Boolean invariant that must evaluate to True.
        message: Diagnostic failure message raised when the invariant fails.

    Raises:
        AssertionError: If condition is False.
    """
    if not condition:
        raise AssertionError(message)


def _extract_top_level_block(lines: list[str], key: str) -> list[str]:
    """Return indented lines belonging to a top-level YAML mapping block.

    Args:
        lines: Workflow file lines.
        key: Top-level YAML key name without trailing colon.

    Returns:
        List of non-empty lines nested under the requested top-level key.
    """
    prefix = f"{key}:"
    block: list[str] = []
    in_block = False
    for line in lines:
        stripped = line.strip()
        if not in_block:
            if line.startswith(prefix) and not line.startswith(" "):
                in_block = True
                inline = line[len(prefix) :].strip()
                if inline and not inline.startswith("#"):
                    block.append(inline)
            continue
        if stripped and not line.startswith(" ") and not stripped.startswith("#"):
            break
        if stripped and not stripped.startswith("#"):
            block.append(stripped)
    return block


def _validate_workflow_file(repo_root: Path, contract: WorkflowContract) -> None:
    """Validate a single Arkhe governance workflow against its contract.

    Args:
        repo_root: Path to the repository root being checked.
        contract: Expected workflow filename, reusable target, and ref input.

    Raises:
        AssertionError: If the workflow is missing or violates the contract.
    """
    wf_path = repo_root / ".github" / "workflows" / contract.filename
    _require(wf_path.is_file(), f"Missing required governance workflow: {wf_path}")

    content = wf_path.read_text(encoding="utf-8")
    lines = content.splitlines()

    uses_matches: list[tuple[str, str]] = []
    for line in lines:
        match = _USES_RE.match(line)
        if match is not None:
            uses_matches.append((match.group(1), match.group(2)))

    _require(
        len(uses_matches) == 1,
        f"{contract.filename}: expected exactly 1 rafael-arkhe/arkhe reusable "
        f"workflow call, found {len(uses_matches)}",
    )
    target_workflow, pinned_ref = uses_matches[0]
    _require(
        target_workflow == contract.reusable_workflow,
        f"{contract.filename}: expected uses '{contract.reusable_workflow}', "
        f"got '{target_workflow}'",
    )
    _require(
        _SHA40_RE.fullmatch(pinned_ref) is not None,
        f"{contract.filename}: uses ref '{pinned_ref}' is not a 40-char SHA",
    )
    _require(
        pinned_ref == _EXPECTED_HUB_SHA,
        f"{contract.filename}: expected pinned SHA '{_EXPECTED_HUB_SHA}', "
        f"got '{pinned_ref}'",
    )

    ref_input_re = re.compile(
        rf"^\s*{re.escape(contract.ref_input)}\s*:\s*['\"]?([^'\"\s#]+)['\"]?"
    )
    ref_values = [
        m.group(1) for line in lines if (m := ref_input_re.match(line)) is not None
    ]
    _require(
        ref_values == [_EXPECTED_HUB_SHA],
        f"{contract.filename}: expected {contract.ref_input}='{_EXPECTED_HUB_SHA}', "
        f"got {ref_values!r}",
    )

    permissions_block = _extract_top_level_block(lines, "permissions")
    _require(
        bool(permissions_block),
        f"{contract.filename}: missing explicit top-level permissions block",
    )
    _require(
        any(entry == "contents: read" for entry in permissions_block),
        f"{contract.filename}: top-level permissions must include 'contents: read'",
    )
    for entry in permissions_block:
        for forbidden in _FORBIDDEN_PERMISSIONS:
            _require(
                forbidden not in entry,
                f"{contract.filename}: forbidden top-level permission '{entry}'",
            )

    concurrency_block = _extract_top_level_block(lines, "concurrency")
    _require(
        any(entry.startswith("group:") for entry in concurrency_block)
        and any(entry.startswith("cancel-in-progress:") for entry in concurrency_block),
        f"{contract.filename}: top-level concurrency must define group and "
        "cancel-in-progress",
    )


def _validate_architecture_registry_guard(repo_root: Path) -> None:
    """Validate .github/workflows/architecture-registry-guard.yml fail-closed contract.

    Args:
        repo_root: Path to the repository root being checked.

    Raises:
        AssertionError: If the workflow is missing or violates any contract invariant.
    """
    wf_path = repo_root / ".github" / "workflows" / _ARCH_REGISTRY_WORKFLOW_FILE
    _require(
        wf_path.is_file(),
        f"Missing required architecture registry guard workflow: {wf_path}",
    )

    content = wf_path.read_text(encoding="utf-8")
    lines = content.splitlines()

    permissions_block = _extract_top_level_block(lines, "permissions")
    _require(
        permissions_block == ["contents: read"],
        f"{_ARCH_REGISTRY_WORKFLOW_FILE}: top-level permissions must be exactly "
        f"['contents: read'], got {permissions_block!r}",
    )

    on_block = _extract_top_level_block(lines, "on")
    _require(
        "push:" in on_block
        and "branches:" in on_block
        and "- dev" in on_block
        and "pull_request:" in on_block
        and "workflow_dispatch:" in on_block,
        f"{_ARCH_REGISTRY_WORKFLOW_FILE}: on block must declare push.branches "
        f"containing 'dev', pull_request, and workflow_dispatch, got {on_block!r}",
    )

    concurrency_block = _extract_top_level_block(lines, "concurrency")
    _require(
        "group: caller-architecture-registry-guard-${{ github.ref }}"
        in concurrency_block
        and "cancel-in-progress: ${{ github.event_name == 'pull_request' }}"
        in concurrency_block,
        f"{_ARCH_REGISTRY_WORKFLOW_FILE}: top-level concurrency must set "
        "group='caller-architecture-registry-guard-${{ github.ref }}' and "
        "cancel-in-progress='${{ github.event_name == 'pull_request' }}'",
    )

    jobs_block = _extract_top_level_block(lines, "jobs")
    _require(
        "canonical-registry-guard:" in jobs_block,
        f"{_ARCH_REGISTRY_WORKFLOW_FILE}: missing required job "
        "'canonical-registry-guard'",
    )

    uses_matches: list[tuple[str, str]] = []
    for line in lines:
        match = _ARCH_REGISTRY_USES_RE.match(line)
        if match is not None:
            uses_matches.append((match.group(1), match.group(2)))

    _require(
        len(uses_matches) == 1,
        f"{_ARCH_REGISTRY_WORKFLOW_FILE}: expected exactly 1 "
        f"rafael-arkhe/arkhe-chain reusable workflow call, found {len(uses_matches)}",
    )
    target_workflow, pinned_ref = uses_matches[0]
    _require(
        target_workflow == _ARCH_REGISTRY_REUSABLE_WORKFLOW,
        f"{_ARCH_REGISTRY_WORKFLOW_FILE}: expected uses "
        f"'{_ARCH_REGISTRY_REUSABLE_WORKFLOW}', got '{target_workflow}'",
    )
    _require(
        _SHA40_RE.fullmatch(pinned_ref) is not None,
        f"{_ARCH_REGISTRY_WORKFLOW_FILE}: uses ref '{pinned_ref}' is not a 40-char SHA",
    )
    _require(
        pinned_ref == _EXPECTED_ARCH_REGISTRY_SHA,
        f"{_ARCH_REGISTRY_WORKFLOW_FILE}: expected pinned SHA "
        f"'{_EXPECTED_ARCH_REGISTRY_SHA}', got '{pinned_ref}'",
    )

    repo_re = re.compile(r"^\s*repo\s*:\s*['\"]?([^'\"\s#]+)['\"]?")
    repo_values = [
        m.group(1) for line in lines if (m := repo_re.match(line)) is not None
    ]
    _require(
        repo_values == ["rafael-arkhe/LMCache"],
        f"{_ARCH_REGISTRY_WORKFLOW_FILE}: expected with.repo='rafael-arkhe/LMCache', "
        f"got {repo_values!r}",
    )

    registry_ref_re = re.compile(r"^\s*registry_ref\s*:\s*['\"]?([^'\"\s#]+)['\"]?")
    registry_ref_values = [
        m.group(1) for line in lines if (m := registry_ref_re.match(line)) is not None
    ]
    _require(
        len(registry_ref_values) == 1,
        f"{_ARCH_REGISTRY_WORKFLOW_FILE}: expected exactly 1 with.registry_ref input, "
        f"got {registry_ref_values!r}",
    )
    registry_ref = registry_ref_values[0]
    _require(
        _SHA40_RE.fullmatch(registry_ref) is not None,
        f"{_ARCH_REGISTRY_WORKFLOW_FILE}: with.registry_ref '{registry_ref}' "
        "is not a 40-char SHA",
    )
    _require(
        registry_ref == pinned_ref,
        f"{_ARCH_REGISTRY_WORKFLOW_FILE}: with.registry_ref '{registry_ref}' "
        f"must match uses SHA '{pinned_ref}'",
    )
    _require(
        registry_ref == _EXPECTED_ARCH_REGISTRY_SHA,
        f"{_ARCH_REGISTRY_WORKFLOW_FILE}: expected with.registry_ref="
        f"'{_EXPECTED_ARCH_REGISTRY_SHA}', got '{registry_ref}'",
    )


def _validate_ptbr_guard_contract(repo_root: Path) -> None:
    """Validate .github/ptbr-guard.json structure and Arkhe scoping.

    Args:
        repo_root: Path to the repository root being checked.

    Raises:
        AssertionError: If .github/ptbr-guard.json is missing or invalid.
    """
    config_path = repo_root / ".github" / "ptbr-guard.json"
    _require(config_path.is_file(), f"Missing pt-BR guard contract: {config_path}")

    raw = json.loads(config_path.read_text(encoding="utf-8"))
    _require(isinstance(raw, dict), ".github/ptbr-guard.json must be a JSON object")

    unknown_keys = set(raw.keys()) - _PTBR_ALLOWED_KEYS
    _require(
        not unknown_keys,
        f".github/ptbr-guard.json has unsupported keys: {sorted(unknown_keys)}",
    )

    schema_version = raw.get("schemaVersion")
    _require(
        isinstance(schema_version, str)
        and _SEMVER_RE.fullmatch(schema_version) is not None,
        f"Invalid schemaVersion in .github/ptbr-guard.json: {schema_version!r}",
    )

    governed_globs = raw.get("governedDocGlobs")
    _require(
        isinstance(governed_globs, list)
        and "docs/arkhe/**" in governed_globs
        and len(governed_globs) == len(set(governed_globs)),
        "governedDocGlobs must include 'docs/arkhe/**' without duplicates",
    )

    docs_ignore = raw.get("docsLanguageIgnoreGlobs")
    _require(
        isinstance(docs_ignore, list)
        and "README.md" in docs_ignore
        and "docs/source/**" in docs_ignore
        and "docs/arkhe/**" not in docs_ignore
        and len(docs_ignore) == len(set(docs_ignore)),
        "docsLanguageIgnoreGlobs must exempt upstream English docs without "
        "exempting docs/arkhe/**",
    )

    html_ignore = raw.get("htmlLangIgnoreGlobs")
    _require(
        isinstance(html_ignore, list)
        and len(html_ignore) > 0
        and len(html_ignore) == len(set(html_ignore)),
        "htmlLangIgnoreGlobs must list upstream English HTML files without duplicates",
    )


def _validate_pr_template_contract(repo_root: Path) -> None:
    """Validate .github/PULL_REQUEST_TEMPLATE.md preserves upstream and Arkhe blocks.

    Args:
        repo_root: Path to the repository root being checked.

    Raises:
        AssertionError: If the PR template is missing required sections.
    """
    template_path = repo_root / ".github" / "PULL_REQUEST_TEMPLATE.md"
    _require(template_path.is_file(), f"Missing PR template: {template_path}")
    text = template_path.read_text(encoding="utf-8")

    _require(
        "**What this PR does / why we need it**:" in text,
        "PR template must preserve upstream LMCache sections",
    )
    _require(
        "<!-- BEGIN: arkhe-decision-block -->" in text
        and "<!-- END: arkhe-decision-block -->" in text,
        "PR template must include canonical Arkhe decision block markers",
    )
    _require(
        "## Guardrails Mecânicos Arkhe" in text,
        "PR template must include the Arkhe mechanical guardrails section",
    )


def _iter_workflow_files(repo_root: Path) -> list[Path]:
    """Return all YAML workflow files under .github/workflows sorted by path.

    Args:
        repo_root: Path to the repository root being checked.

    Returns:
        Sorted list of .yml and .yaml workflow files.
    """
    workflows_dir = repo_root / ".github" / "workflows"
    return sorted(
        path
        for path in workflows_dir.iterdir()
        if path.is_file() and path.suffix in {".yml", ".yaml"}
    )


def _iter_non_scalar_lines(lines: list[str]) -> list[tuple[int, str]]:
    """Return 1-indexed YAML lines skipping indented block-scalar bodies.

    Args:
        lines: Raw lines from a YAML workflow or action file.

    Returns:
        List of (line_number, line_text) tuples outside block-scalar bodies.
    """
    result: list[tuple[int, str]] = []
    block_indent: int | None = None
    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if block_indent is not None:
            if not stripped:
                continue
            indent = len(line) - len(line.lstrip(" "))
            if indent > block_indent:
                continue
            block_indent = None

        result.append((idx, line))
        if not stripped or stripped.startswith("#"):
            continue
        code_part = line.split("#", 1)[0].rstrip()
        if code_part.endswith((": |", ": >", ": |-", ": >-", ": |+", ": >+")):
            block_indent = len(line) - len(line.lstrip(" "))
    return result


def _find_unpinned_external_uses(repo_root: Path) -> list[str]:
    """Collect all external uses: references not pinned to a 40-char hex SHA.

    Args:
        repo_root: Path to the repository root being checked.

    Returns:
        List of violation descriptions for unpinned external action/workflow refs.
    """
    targets = list(_iter_workflow_files(repo_root))
    actions_dir = repo_root / ".github" / "actions"
    if actions_dir.is_dir():
        targets.extend(sorted(actions_dir.rglob("action.yml")))
        targets.extend(sorted(actions_dir.rglob("action.yaml")))

    violations: list[str] = []
    for path in targets:
        rel_path = path.relative_to(repo_root).as_posix()
        lines = path.read_text(encoding="utf-8").splitlines()
        for line_no, line in _iter_non_scalar_lines(lines):
            match = _ANY_USES_RE.match(line)
            if match is None:
                continue
            ref_spec = match.group(2)
            if ref_spec.startswith(("./", "docker://")):
                continue
            if "@" not in ref_spec:
                violations.append(f"{rel_path}:{line_no}: missing @SHA in '{ref_spec}'")
                continue
            _, ref = ref_spec.rsplit("@", 1)
            if _SHA40_RE.fullmatch(ref) is None:
                violations.append(
                    f"{rel_path}:{line_no}: unpinned ref '{ref_spec}' "
                    "(expected 40-char hex SHA)"
                )
    return violations


def _find_checkout_missing_persist_credentials(repo_root: Path) -> list[str]:
    """Collect actions/checkout steps missing persist-credentials: false.

    Args:
        repo_root: Path to the repository root being checked.

    Returns:
        List of violation descriptions for checkout steps without
        persist-credentials: false (excluding git-push contents:write jobs).
    """
    violations: list[str] = []
    for path in _iter_workflow_files(repo_root):
        if path.name in _CHECKOUT_GIT_PUSH_EXEMPT_WORKFLOWS:
            continue
        rel_path = path.relative_to(repo_root).as_posix()
        lines = path.read_text(encoding="utf-8").splitlines()
        non_scalar = _iter_non_scalar_lines(lines)
        for pos, (line_no, line) in enumerate(non_scalar):
            match = _ANY_USES_RE.match(line)
            if match is None:
                continue
            ref_spec = match.group(2)
            if not ref_spec.startswith("actions/checkout@"):
                continue

            step_indent = len(match.group(1))
            if line.lstrip(" ").startswith("- "):
                key_indent = step_indent + 2
            else:
                key_indent = step_indent

            has_persist_false = False
            for _, next_line in non_scalar[pos + 1 :]:
                stripped = next_line.strip()
                if not stripped or stripped.startswith("#"):
                    continue
                next_indent = len(next_line) - len(next_line.lstrip(" "))
                if next_indent < key_indent:
                    break
                if next_indent == key_indent and stripped.startswith("- "):
                    break
                if re.match(r"^persist-credentials:\s*false\b", stripped):
                    has_persist_false = True
                    break

            if not has_persist_false:
                violations.append(
                    f"{rel_path}:{line_no}: actions/checkout missing "
                    "'persist-credentials: false'"
                )
    return violations


@pytest.mark.parametrize(
    "contract",
    _EXPECTED_WORKFLOWS,
    ids=[item.filename for item in _EXPECTED_WORKFLOWS],
)
def test_arkhe_governance_workflow_contract(contract: WorkflowContract) -> None:
    """Each Arkhe workflow exists, is SHA-pinned, and declares least privilege."""
    _validate_workflow_file(_ROOT, contract)


def test_ptbr_guard_config_contract() -> None:
    """The .github/ptbr-guard.json contract is valid and scopes Arkhe docs."""
    _validate_ptbr_guard_contract(_ROOT)


def test_pr_template_preserves_upstream_and_arkhe_guardrails() -> None:
    """The PR template retains upstream LMCache sections and Arkhe decision block."""
    _validate_pr_template_contract(_ROOT)


def test_guardrail_audit_keeps_upstream_precommit_opt_out() -> None:
    """Guardrail audit disables pre-commit parser while keeping SHA pins enabled."""
    wf_text = (_ROOT / ".github" / "workflows" / "guardrail-audit.yml").read_text(
        encoding="utf-8"
    )
    _require(
        "validate_precommit: false" in wf_text,
        "guardrail-audit.yml must set validate_precommit: false for upstream "
        ".pre-commit-config.yaml compatibility",
    )
    _require(
        "enforce_sha_pins: true" in wf_text,
        "guardrail-audit.yml must keep enforce_sha_pins: true",
    )


def test_removing_workflow_or_contract_fails_immediately(tmp_path: Path) -> None:
    """Consumer test fails immediately if a workflow, SHA pin, or contract is broken."""
    github_dir = tmp_path / ".github"
    workflows_dir = github_dir / "workflows"
    workflows_dir.mkdir(parents=True)

    shutil.copy2(_ROOT / ".github" / "ptbr-guard.json", github_dir / "ptbr-guard.json")
    shutil.copy2(
        _ROOT / ".github" / "PULL_REQUEST_TEMPLATE.md",
        github_dir / "PULL_REQUEST_TEMPLATE.md",
    )
    for contract in _EXPECTED_WORKFLOWS:
        shutil.copy2(
            _ROOT / ".github" / "workflows" / contract.filename,
            workflows_dir / contract.filename,
        )

    # Removing any required workflow must fail immediately.
    removed = _EXPECTED_WORKFLOWS[0]
    (workflows_dir / removed.filename).unlink()
    with pytest.raises(AssertionError, match="Missing required governance workflow"):
        _validate_workflow_file(tmp_path, removed)

    # Weakening a SHA pin to a mutable branch ref must fail immediately.
    mutated = _EXPECTED_WORKFLOWS[1]
    mutated_path = workflows_dir / mutated.filename
    mutated_text = mutated_path.read_text(encoding="utf-8").replace(
        f"@{_EXPECTED_HUB_SHA}", "@main"
    )
    mutated_path.write_text(mutated_text, encoding="utf-8")
    with pytest.raises(AssertionError, match="not a 40-char SHA"):
        _validate_workflow_file(tmp_path, mutated)

    # Removing .github/ptbr-guard.json must fail immediately.
    (github_dir / "ptbr-guard.json").unlink()
    with pytest.raises(AssertionError, match="Missing pt-BR guard contract"):
        _validate_ptbr_guard_contract(tmp_path)


def test_architecture_registry_guard_contract() -> None:
    """The architecture-registry-guard workflow exists and meets its contract."""
    _validate_architecture_registry_guard(_ROOT)


def test_architecture_registry_guard_fails_on_removal_or_drift(
    tmp_path: Path,
) -> None:
    """Consumer test fails if architecture-registry-guard.yml is deleted or drifts."""
    workflows_dir = tmp_path / ".github" / "workflows"
    workflows_dir.mkdir(parents=True)
    source_wf = _ROOT / ".github" / "workflows" / _ARCH_REGISTRY_WORKFLOW_FILE
    target_wf = workflows_dir / _ARCH_REGISTRY_WORKFLOW_FILE

    # Missing workflow must fail immediately.
    with pytest.raises(
        AssertionError, match="Missing required architecture registry guard workflow"
    ):
        _validate_architecture_registry_guard(tmp_path)

    shutil.copy2(source_wf, target_wf)
    original = target_wf.read_text(encoding="utf-8")

    # Weakening uses: SHA-40 pin to a mutable branch ref must fail immediately.
    target_wf.write_text(
        original.replace(f"@{_EXPECTED_ARCH_REGISTRY_SHA}", "@main"),
        encoding="utf-8",
    )
    with pytest.raises(AssertionError, match="not a 40-char SHA"):
        _validate_architecture_registry_guard(tmp_path)

    # Weakening with.registry_ref to a non-SHA-40 ref must fail immediately.
    target_wf.write_text(
        original.replace(
            f"registry_ref: {_EXPECTED_ARCH_REGISTRY_SHA}",
            "registry_ref: main",
        ),
        encoding="utf-8",
    )
    with pytest.raises(AssertionError, match="not a 40-char SHA"):
        _validate_architecture_registry_guard(tmp_path)

    # Diverging with.registry_ref from uses: SHA-40 pin must fail immediately.
    target_wf.write_text(
        original.replace(
            f"registry_ref: {_EXPECTED_ARCH_REGISTRY_SHA}",
            "registry_ref: " + ("0" * 40),
        ),
        encoding="utf-8",
    )
    with pytest.raises(AssertionError, match="must match uses SHA"):
        _validate_architecture_registry_guard(tmp_path)


def test_all_workflows_pin_external_actions_to_full_sha() -> None:
    """All workflows and composite actions pin external uses: refs to 40-char SHAs."""
    violations = _find_unpinned_external_uses(_ROOT)
    _require(
        not violations,
        "Unpinned external GitHub Actions references found:\n"
        + "\n".join(f"  - {item}" for item in violations),
    )


def test_all_workflows_declare_least_privilege_top_level_permissions() -> None:
    """Every workflow declares top-level permissions: with contents: read only."""
    violations: list[str] = []
    for path in _iter_workflow_files(_ROOT):
        lines = path.read_text(encoding="utf-8").splitlines()
        permissions_block = _extract_top_level_block(lines, "permissions")
        if not permissions_block:
            violations.append(f"{path.name}: missing top-level permissions block")
            continue
        if not any(entry == "contents: read" for entry in permissions_block):
            violations.append(
                f"{path.name}: top-level permissions must include 'contents: read'"
            )
        for entry in permissions_block:
            for forbidden in _FORBIDDEN_PERMISSIONS:
                if forbidden in entry:
                    violations.append(
                        f"{path.name}: forbidden top-level permission '{entry}'"
                    )
    _require(
        not violations,
        "Workflow least-privilege permission violations found:\n"
        + "\n".join(f"  - {item}" for item in violations),
    )


def test_all_workflows_checkout_disables_persist_credentials() -> None:
    """Every non-push actions/checkout step sets persist-credentials: false."""
    violations = _find_checkout_missing_persist_credentials(_ROOT)
    _require(
        not violations,
        "actions/checkout steps missing persist-credentials: false:\n"
        + "\n".join(f"  - {item}" for item in violations),
    )


def test_all_workflows_declare_top_level_concurrency() -> None:
    """Every workflow sets top-level concurrency with group and cancel-in-progress."""
    violations: list[str] = []
    for path in _iter_workflow_files(_ROOT):
        lines = path.read_text(encoding="utf-8").splitlines()
        concurrency_block = _extract_top_level_block(lines, "concurrency")
        has_group = any(entry.startswith("group:") for entry in concurrency_block)
        has_cancel = any(
            entry.startswith("cancel-in-progress:") for entry in concurrency_block
        )
        if not (has_group and has_cancel):
            violations.append(
                f"{path.name}: top-level concurrency must define 'group:' and "
                "'cancel-in-progress:'"
            )
    _require(
        not violations,
        "Workflow concurrency violations found:\n"
        + "\n".join(f"  - {item}" for item in violations),
    )


def test_supply_chain_lockfiles_and_dependabot_contract() -> None:
    """Enforce root uv.lock, hashed requirements, and multi-ecosystem dependabot."""
    uv_lock = _ROOT / "uv.lock"
    _require(uv_lock.is_file(), "Missing versioned root uv.lock (LANG-I06)")

    gitignore_lines = [
        line.strip()
        for line in (_ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()
    ]
    _require(
        "uv.lock" not in gitignore_lines,
        ".gitignore must not ignore root uv.lock",
    )

    for rel_req in _HASHED_REQUIREMENTS_FILES:
        req_text = (_ROOT / rel_req).read_text(encoding="utf-8")
        _require(
            "--hash=sha256:" in req_text,
            f"{rel_req}: must pin dependencies with --hash=sha256:",
        )

    dependabot_text = (_ROOT / ".github" / "dependabot.yml").read_text(encoding="utf-8")
    for ecosystem in _REQUIRED_DEPENDABOT_ECOSYSTEMS:
        _require(
            f'package-ecosystem: "{ecosystem}"' in dependabot_text
            or f"package-ecosystem: {ecosystem}" in dependabot_text,
            f".github/dependabot.yml: missing package-ecosystem '{ecosystem}'",
        )
    _require(
        "groups:" in dependabot_text and "patterns:" in dependabot_text,
        ".github/dependabot.yml: must declare weekly groups with non-empty patterns",
    )
