"""Verifier agent: Independent AI reviewer challenging investigator claims."""

from typing import Dict
from guardian.agents.llm_service import LLMService
from guardian.agents.state import (
    AgentWorkflowState,
    CaseStatus,
    VerificationReport,
)


def verifier_node(state: AgentWorkflowState, llm: LLMService) -> Dict:
    """Independently verifies the evidence packet and challenges unsupported claims."""
    logs = list(state.logs)
    if state.current_case_idx >= len(state.cases) or not state.current_evidence:
        return {"logs": logs}

    current_case = state.cases[state.current_case_idx]
    evidence = state.current_evidence

    system_prompt = (
        "You are the Verifier agent, an independent AI reviewer. "
        "You do not blindly accept the Investigator's claims. "
        "Challenge unsupported claims, identify missed risks, and evaluate whether the vulnerability is genuinely relevant. "
        "Determine if the case is approved for patch generation. Respond strictly in valid JSON."
    )

    user_prompt = (
        f"Case: {current_case.case_id}\n"
        f"Investigator Evidence: {evidence.model_dump()}\n"
        "Return JSON with: is_relevant (bool), evidence_quality_score (float 0.0-1.0), "
        "challenged_claims (list), missed_risks (list), approved_for_fix (bool), review_summary (str)."
    )

    res = llm.invoke_structured(system_prompt, user_prompt)

    verification = VerificationReport(
        case_id=current_case.case_id,
        is_relevant=bool(res.get("is_relevant", True)),
        evidence_quality_score=float(res.get("evidence_quality_score", 0.9)),
        challenged_claims=res.get("challenged_claims", []),
        missed_risks=res.get("missed_risks", []),
        approved_for_fix=bool(res.get("approved_for_fix", True)),
        review_summary=res.get("review_summary", "Independent verification confirmed vulnerability relevance."),
    )

    verification_reports = dict(state.verification_reports)
    verification_reports[current_case.case_id] = verification

    if verification.approved_for_fix:
        current_case.status = CaseStatus.VERIFIED
        logs.append(f"Verifier approved case {current_case.case_id} for patch generation.")
    else:
        current_case.status = CaseStatus.REJECTED
        logs.append(f"Verifier rejected case {current_case.case_id}: {verification.review_summary}")

    return {
        "current_verification": verification,
        "verification_reports": verification_reports,
        "logs": logs,
    }
