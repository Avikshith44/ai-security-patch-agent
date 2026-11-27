"""Fixer agent: Generates minimal unified diff patch and patch hash."""

import hashlib
from typing import Dict
from guardian.agents.llm_service import LLMService
from guardian.agents.state import (
    AgentWorkflowState,
    CaseStatus,
    PatchProposal,
)


def fixer_node(state: AgentWorkflowState, llm: LLMService) -> Dict:
    """Proposes the smallest appropriate patch and computes patch hash."""
    logs = list(state.logs)
    if state.current_case_idx >= len(state.cases) or not state.current_evidence:
        return {"logs": logs}

    current_case = state.cases[state.current_case_idx]

    system_prompt = (
        "You are the Fixer agent. Your job is to propose the smallest appropriate fix for the verified vulnerability. "
        "Generate a single unified diff patch modifying only the relevant files (e.g. updating a dependency version). "
        "Explain the fix and identify potential regressions. "
        "Never claim the patch is verified without testing. Output valid JSON."
    )

    user_prompt = (
        f"Case: {current_case.case_id}\n"
        f"Findings: {[f.model_dump() for f in current_case.findings]}\n"
        f"Evidence: {state.current_evidence.model_dump()}\n"
        "Return JSON with: diff_content (valid unified diff text), modified_files (list of file paths), "
        "explanation (str), potential_regressions (list of strings)."
    )

    res = llm.invoke_structured(system_prompt, user_prompt)

    diff_content = res.get("diff_content", "")
    # Compute deterministic SHA-256 patch hash
    patch_hash = hashlib.sha256(diff_content.encode("utf-8")).hexdigest()

    patch = PatchProposal(
        case_id=current_case.case_id,
        diff_content=diff_content,
        patch_hash=patch_hash,
        modified_files=res.get("modified_files", []),
        explanation=res.get("explanation", "Minimal dependency version upgrade patch."),
        potential_regressions=res.get("potential_regressions", []),
        verified=False,  # Strictly False: cannot be claimed verified without sandbox testing
    )

    patches = dict(state.patches)
    patches[current_case.case_id] = patch
    current_case.status = CaseStatus.PATCH_GENERATED
    logs.append(f"Fixer generated patch for {current_case.case_id} (hash: {patch_hash[:10]}...)")

    return {
        "current_patch": patch,
        "patches": patches,
        "logs": logs,
    }
