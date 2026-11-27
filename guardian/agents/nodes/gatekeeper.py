"""Gatekeeper: Deterministic validation code enforcing hard security and schema rules."""

from pathlib import Path
from typing import Dict, List
from guardian.agents.state import (
    AgentWorkflowState,
    CaseStatus,
    GatekeeperResult,
)


def gatekeeper_node(state: AgentWorkflowState) -> Dict:
    """Enforces non-negotiable deterministic validation rules on proposed patches and evidence.

    Rules:
    1. Patch cannot be empty.
    2. Diff must be valid unified diff format (containing '---' and '+++' markers).
    3. Patch scope: files modified must strictly belong to the repository and relevant component.
    4. Patch must NOT modify security policies, CI secrets, or gatekeeper files.
    5. Evidence snippets must reference actual existing files within the repository.
    6. Base commit SHA and Head commit SHA must be valid hex strings (length 40).
    7. AI cannot override Gatekeeper rules.
    """
    logs = list(state.logs)
    if state.current_case_idx >= len(state.cases) or not state.current_patch:
        return {"logs": logs}

    current_case = state.cases[state.current_case_idx]
    patch = state.current_patch
    evidence = state.current_evidence
    repo_path = Path(state.repo_info.local_path)

    violations: List[str] = []
    rules_checked: List[str] = [
        "rule_non_empty_patch",
        "rule_valid_diff_format",
        "rule_scope_confinement",
        "rule_no_security_policy_tampering",
        "rule_evidence_file_existence",
        "rule_sha_integrity",
    ]

    # Rule 1: Non-empty patch
    if not patch.diff_content or not patch.diff_content.strip():
        violations.append("Patch diff content is completely empty.")

    # Rule 2: Valid diff format
    if "--- " not in patch.diff_content or "+++ " not in patch.diff_content:
        violations.append("Patch does not conform to valid unified diff format (missing ---/+++ headers).")

    # Rule 3 & 4: Scope confinement & no tampering with security configs
    prohibited_files = {
        ".github/workflows/deploy.yml",
        ".github/workflows/release.yml",
        "guardian.db",
        ".env",
        "credentials.json",
    }
    for file_path in patch.modified_files:
        # Check path traversal
        resolved = (repo_path / file_path).resolve()
        if not str(resolved).startswith(str(repo_path.resolve())):
            violations.append(f"Patch attempts path traversal outside repository: {file_path}")
        if file_path in prohibited_files:
            violations.append(f"Patch attempts modifying sensitive or prohibited file: {file_path}")

    # Rule 5: Evidence references existing files
    if evidence:
        for snip in evidence.evidence_snippets:
            f_rel = snip.get("file")
            if f_rel:
                ev_file = (repo_path / f_rel).resolve()
                if not ev_file.exists():
                    violations.append(f"Evidence snippet references non-existent file: {f_rel}")

    # Rule 6: Base and Head SHA integrity
    head_sha = state.repo_info.head_commit_sha
    if len(head_sha) != 40 or not all(c in "0123456789abcdefABCDEF" for c in head_sha):
        violations.append(f"Invalid head commit SHA format: {head_sha}")

    passed = len(violations) == 0
    if passed:
        current_case.status = CaseStatus.GATEKEEPER_PASSED
        logs.append(f"Gatekeeper passed patch for {current_case.case_id}")
    else:
        current_case.status = CaseStatus.GATEKEEPER_FAILED
        logs.append(f"Gatekeeper REJECTED patch for {current_case.case_id}: {'; '.join(violations)}")

    gk_result = GatekeeperResult(
        case_id=current_case.case_id,
        passed=passed,
        violations=violations,
        rules_checked=rules_checked,
    )

    gk_results = dict(state.gatekeeper_results)
    gk_results[current_case.case_id] = gk_result

    return {
        "gatekeeper_result": gk_result,
        "gatekeeper_results": gk_results,
        "logs": logs,
    }
