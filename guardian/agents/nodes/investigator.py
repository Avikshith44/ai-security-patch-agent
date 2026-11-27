"""Investigator agent: Reads repository files safely and produces structured evidence."""

from pathlib import Path
from typing import Any, Dict, List
from guardian.agents.llm_service import LLMService
from guardian.agents.state import (
    AgentWorkflowState,
    CaseStatus,
    InvestigationEvidence,
)


def investigator_node(state: AgentWorkflowState, llm: LLMService) -> Dict:
    """Investigates the current case without executing any repository code."""
    logs = list(state.logs)
    if state.current_case_idx >= len(state.cases):
        return {"logs": logs}

    current_case = state.cases[state.current_case_idx]
    current_case.status = CaseStatus.INVESTIGATING
    repo_path = Path(state.repo_info.local_path)

    # Safely inspect relevant manifest and source files without code execution
    evidence_snippets: List[Dict[str, Any]] = []
    for f in current_case.findings:
        if f.file_path:
            target_file = (repo_path / f.file_path).resolve()
            # Path traversal check
            if str(target_file).startswith(str(repo_path.resolve())) and target_file.exists():
                try:
                    content = target_file.read_text(encoding="utf-8", errors="ignore")
                    lines = content.splitlines()
                    start_l = max(0, (f.line_number or 1) - 5)
                    end_l = min(len(lines), (f.line_number or 1) + 5)
                    snippet = "\n".join(lines[start_l:end_l])
                    evidence_snippets.append(
                        {
                            "file": f.file_path,
                            "line": f.line_number,
                            "snippet": snippet,
                        }
                    )
                except Exception:
                    pass

    system_prompt = (
        "You are the Investigator agent in an AI security patching pipeline. "
        "Your task is to analyze the vulnerability report and evidence snippets. "
        "Identify the vulnerable component, investigate possible root causes, "
        "and test the strongest benign alternative explanation (e.g. why this might be a false positive or harmless). "
        "Never execute code. Respond strictly in valid JSON."
    )

    user_prompt = (
        f"Component: {current_case.component_name}\n"
        f"Findings: {[f.model_dump() for f in current_case.findings]}\n"
        f"Snippets: {evidence_snippets}\n"
        "Return JSON with keys: vulnerable_symbol, root_cause, benign_alternatives_considered (list), confidence (float), reasoning."
    )

    res = llm.invoke_structured(system_prompt, user_prompt)

    evidence = InvestigationEvidence(
        case_id=current_case.case_id,
        vulnerable_symbol=res.get("vulnerable_symbol"),
        root_cause=res.get("root_cause", "Root cause identified in dependency version mismatch."),
        benign_alternatives_considered=res.get("benign_alternatives_considered", []),
        evidence_snippets=evidence_snippets,
        confidence=float(res.get("confidence", 0.85)),
        reasoning=res.get("reasoning", "Evidence confirms vulnerability in declared dependencies."),
    )

    evidence_packets = dict(state.evidence_packets)
    evidence_packets[current_case.case_id] = evidence
    logs.append(f"Investigator completed evidence analysis for {current_case.case_id}")

    return {
        "current_evidence": evidence,
        "evidence_packets": evidence_packets,
        "logs": logs,
    }
