"""Tests for Step 4: FastAPI endpoints, dashboard, reports, and GitHub integration."""

import json
from fastapi.testclient import TestClient
from guardian.api.app import app
from guardian.core.models import Finding, FindingStatus, PolicyVerdict, RepositoryInfo, RepositoryType, ScanReport, Severity
from guardian.integrations.github import GitHubIntegration
from guardian.integrations.reports import ReportGenerator

client = TestClient(app)


def test_api_workflow_end_to_end(temp_repo):
    # 1. Add Repository
    resp = client.post("/api/repositories", json={"source_type": "LOCAL", "path_or_url": str(temp_repo)})
    assert resp.status_code == 200
    repo_data = resp.json()
    repo_id = repo_data["repo_id"]

    # 2. Trigger Scan
    resp_scan = client.post(f"/api/scans?repo_id={repo_id}")
    assert resp_scan.status_code == 200
    scan_data = resp_scan.json()
    scan_id = scan_data["scan_id"]
    assert len(scan_data["findings"]) >= 2

    # 3. Filter findings
    resp_findings = client.get(f"/api/scans/{scan_id}/findings?severity=CRITICAL")
    assert resp_findings.status_code == 200
    crit_findings = resp_findings.json()
    assert all(f["severity"] == "CRITICAL" for f in crit_findings)

    # 4. Run LangGraph Agent workflow via API
    resp_agent = client.post(f"/api/agents/run?scan_id={scan_id}&mock_llm=true")
    assert resp_agent.status_code == 200
    ag_data = resp_agent.json()
    assert ag_data["status"] == "COMPLETED"
    assert len(ag_data["patches"]) >= 1
    assert len(ag_data["created_approvals"]) >= 1

    approval_id = ag_data["created_approvals"][0]
    case_id = list(ag_data["patches"].keys())[0]

    # 5. Approve patch via API
    resp_appr = client.post(
        f"/api/approvals/{approval_id}/decision",
        json={"decision": "APPROVE", "approver_id": "sec-team@corp.local", "reason": "LGTM"},
    )
    assert resp_appr.status_code == 200
    assert resp_appr.json()["status"] == "APPROVED"

    # 6. Run verification gate via API
    resp_gate = client.post(
        "/api/validation/run",
        json={"approval_id": approval_id, "scan_id": scan_id, "case_id": case_id},
    )
    assert resp_gate.status_code == 200
    gate_data = resp_gate.json()
    assert gate_data["approval_valid"] is True
    assert gate_data["test_suite_passed"] is True

    # 7. Reports
    resp_html = client.get(f"/api/reports/{scan_id}/html")
    assert resp_html.status_code == 200
    assert "Guardian Security Report" in resp_html.text

    resp_json = client.get(f"/api/reports/{scan_id}/json")
    assert resp_json.status_code == 200
    assert "scan_report" in resp_json.json()

    # 8. Dashboard HTML
    resp_dash = client.get("/")
    assert resp_dash.status_code == 200
    assert "Guardian AI Security Patch Agent" in resp_dash.text

    # 9. Audit trail
    resp_audit = client.get("/api/audit")
    assert resp_audit.status_code == 200
    assert len(resp_audit.json()) >= 4


def test_github_pr_comment_formatting(temp_repo):
    repo_info = RepositoryInfo(
        repo_id="test",
        name="test-repo",
        source_type=RepositoryType.LOCAL,
        source_uri=str(temp_repo),
        local_path=str(temp_repo),
        base_commit_sha="a" * 40,
        head_commit_sha="b" * 40,
    )
    finding = Finding(
        id="CVE-2020-14343",
        title="PyYAML RCE",
        description="RCE in yaml.load",
        severity=Severity.CRITICAL,
        package_name="pyyaml",
        scanner="osv-scanner",
        contextual_risk_score=92.5,
        kev_status=True,
    )
    scan_report = ScanReport(
        scan_id="scan-123",
        repo_info=repo_info,
        findings=[finding],
        verdict=PolicyVerdict.BLOCK,
        verdict_summary="Blocked by CVE-2020-14343",
    )

    comment = GitHubIntegration.create_pr_comment(scan_report)
    assert "BLOCKED" in comment
    assert "CVE-2020-14343" in comment
    assert "🚨 Active" in comment
    assert "never automatically merges or deploys patches" in comment.lower()
