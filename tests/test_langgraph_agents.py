"""Tests for Step 2: LangGraph Agent Workflow, roles, and Gatekeeper."""

from guardian.core.models import Finding, FindingStatus, RepositoryInfo, RepositoryType, Severity
from guardian.agents.llm_service import LLMService
from guardian.agents.state import AgentWorkflowState, CaseStatus
from guardian.agents.nodes.lead import lead_node
from guardian.agents.nodes.gatekeeper import gatekeeper_node
from guardian.agents.graph import AgentWorkflow


def test_lead_node_grouping_and_prioritization(temp_repo):
    repo_info = RepositoryInfo(
        repo_id="test-repo",
        name="test-repo",
        source_type=RepositoryType.LOCAL,
        source_uri=str(temp_repo),
        local_path=str(temp_repo),
        base_commit_sha="a" * 40,
        head_commit_sha="b" * 40,
    )
    findings = [
        Finding(
            id="F1",
            title="Low severity finding",
            description="Low",
            severity=Severity.LOW,
            package_name="requests",
            scanner="test",
            contextual_risk_score=20.0,
        ),
        Finding(
            id="F2",
            title="Critical severity finding",
            description="Crit",
            severity=Severity.CRITICAL,
            package_name="pyyaml",
            scanner="test",
            contextual_risk_score=90.0,
        ),
    ]

    state = AgentWorkflowState(repo_info=repo_info, findings=findings)
    res = lead_node(state)

    cases = res["cases"]
    assert len(cases) == 2
    # Verify deterministic prioritization: pyyaml (90.0) first, requests (20.0) second
    assert cases[0].component_name == "pyyaml"
    assert cases[0].priority == 90.0
    assert cases[1].component_name == "requests"


def test_gatekeeper_validation_rules(temp_repo):
    repo_info = RepositoryInfo(
        repo_id="test-repo",
        name="test-repo",
        source_type=RepositoryType.LOCAL,
        source_uri=str(temp_repo),
        local_path=str(temp_repo),
        base_commit_sha="a" * 40,
        head_commit_sha="b" * 40,
    )
    findings = [
        Finding(
            id="F1",
            title="Vulnerability",
            description="test",
            severity=Severity.HIGH,
            package_name="pyyaml",
            scanner="test",
        )
    ]
    state = AgentWorkflowState(repo_info=repo_info, findings=findings)
    lead_node_res = lead_node(state)
    state.cases = lead_node_res["cases"]

    # 1. Test Gatekeeper rejection on invalid patch format
    from guardian.agents.state import PatchProposal
    bad_patch = PatchProposal(
        case_id=state.cases[0].case_id,
        diff_content="just random text without diff headers",
        patch_hash="123",
        modified_files=["requirements.txt"],
        explanation="bad",
    )
    state.current_patch = bad_patch
    gk_res = gatekeeper_node(state)
    assert gk_res["gatekeeper_result"].passed is False
    assert any("unified diff format" in v for v in gk_res["gatekeeper_result"].violations)

    # 2. Test Gatekeeper rejection on sensitive file tampering
    tamper_patch = PatchProposal(
        case_id=state.cases[0].case_id,
        diff_content="--- a/deploy.yml\n+++ b/deploy.yml\n@@ -1,1 +1,1 @@\n-secret\n+leaked\n",
        patch_hash="456",
        modified_files=[".github/workflows/deploy.yml"],
        explanation="tampering",
    )
    state.current_patch = tamper_patch
    gk_res2 = gatekeeper_node(state)
    assert gk_res2["gatekeeper_result"].passed is False
    assert any("prohibited file" in v for v in gk_res2["gatekeeper_result"].violations)


def test_full_langgraph_agent_execution(temp_repo):
    repo_info = RepositoryInfo(
        repo_id="test-repo",
        name="test-repo",
        source_type=RepositoryType.LOCAL,
        source_uri=str(temp_repo),
        local_path=str(temp_repo),
        base_commit_sha="a" * 40,
        head_commit_sha="b" * 40,
    )
    findings = [
        Finding(
            id="OSV-CVE-2020-14343-pyyaml",
            title="CVE-2020-14343 in pyyaml",
            description="PyYAML vulnerability",
            severity=Severity.CRITICAL,
            package_name="pyyaml",
            file_path="requirements.txt",
            line_number=2,
            scanner="osv-scanner",
            contextual_risk_score=85.0,
        )
    ]

    llm = LLMService(mock_mode=True)
    workflow = AgentWorkflow(llm_service=llm)

    init_state = AgentWorkflowState(repo_info=repo_info, findings=findings)
    final_state = workflow.run(init_state)

    assert final_state.workflow_status == "COMPLETED"
    assert len(final_state.cases) == 1
    case_id = final_state.cases[0].case_id
    assert case_id in final_state.evidence_packets
    assert case_id in final_state.verification_reports
    assert case_id in final_state.patches
    assert case_id in final_state.gatekeeper_results

    patch = final_state.patches[case_id]
    assert patch.verified is False  # Cannot claim verified before testing
    assert len(patch.patch_hash) == 64  # SHA-256
    assert final_state.token_usage["total_tokens"] > 0
