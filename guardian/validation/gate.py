"""Deterministic verification gate combining approval, sandbox tests, and security scans."""

from pathlib import Path
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field
from guardian.core.models import Finding, FindingStatus, RepositoryInfo, SBOMReport
from guardian.agents.state import PatchProposal
from guardian.validation.approval import ApprovalService
from guardian.validation.sandbox import SandboxRunner, ValidationExecutionReport
from guardian.scanners.runner import ScannerRunner


class VerificationGateResult(BaseModel):
    case_id: str
    verified: bool  # True ONLY if both tests pass AND security fix verified
    approval_valid: bool
    approval_message: str
    patch_hash_matched: bool
    test_suite_passed: bool
    security_fix_verified: bool
    sbom_changes: List[str] = Field(default_factory=list)
    remediation_summary: str
    evidence_archive: Dict[str, Any] = Field(default_factory=dict)
    disclaimer: str = (
        "A passing test suite is not equivalent to a verified security fix. "
        "Both are evaluated and reported separately."
    )


class DeterministicVerificationGate:
    """Verifies that approval is cryptographically valid, tests pass, and vulnerability is eliminated."""

    def __init__(self, approval_service: ApprovalService, sandbox_runner: Optional[SandboxRunner] = None):
        self.approval_service = approval_service
        self.sandbox_runner = sandbox_runner or SandboxRunner()
        self.scanner_runner = ScannerRunner()

    def verify_patch(
        self,
        approval_id: str,
        repo_info: RepositoryInfo,
        patch: PatchProposal,
        validation_profile: str = "standard",
    ) -> VerificationGateResult:
        case_id = patch.case_id
        repo_path = Path(repo_info.local_path)

        # 1. Check Approval Validity FIRST
        approval_valid, approval_msg = self.approval_service.check_validity(
            approval_id=approval_id,
            current_patch_hash=patch.patch_hash,
            head_commit_sha=repo_info.head_commit_sha,
            base_commit_sha=repo_info.base_commit_sha,
            validation_profile=validation_profile,
        )

        if not approval_valid:
            # If approval is invalid or expired, candidate execution must NOT begin!
            return VerificationGateResult(
                case_id=case_id,
                verified=False,
                approval_valid=False,
                approval_message=approval_msg,
                patch_hash_matched=(approval_msg.find("Patch has changed") == -1),
                test_suite_passed=False,
                security_fix_verified=False,
                remediation_summary=f"Gate REJECTED: {approval_msg}",
            )

        # 2. Run Isolated Sandbox Validation (Baseline vs Candidate)
        exec_report = self.sandbox_runner.validate_patch(
            repo_path=repo_path,
            patch_diff=patch.diff_content,
        )

        # 3. Security Scan Rerun on Candidate Source to verify vulnerability elimination
        # We test candidate scanning inside temporary applied workspace
        import tempfile
        import shutil
        temp_cand = tempfile.mkdtemp(prefix="cand_scan_")
        cand_path = Path(temp_cand)
        try:
            shutil.copytree(repo_path, cand_path / "repo")
            cand_repo = cand_path / "repo"
            self.sandbox_runner._apply_patch(cand_repo, patch.diff_content)

            cand_info = repo_info.model_copy()
            cand_info.local_path = str(cand_repo)
            cand_scan_report = self.scanner_runner.run_scan(cand_info)

            # Check if any BLOCK or critical vulnerability on this component remains
            remaining_vulnerabilities = [
                f for f in cand_scan_report.findings
                if f.finding_status != FindingStatus.FIXED and (
                    (f.package_name and f.package_name in patch.modified_files) or 
                    any(f.package_name and f.package_name in m for m in patch.modified_files)
                )
            ]
            security_fix_verified = len(remaining_vulnerabilities) == 0

            # Record SBOM changes
            sbom_changes = []
            if cand_scan_report.sbom:
                for comp in cand_scan_report.sbom.components:
                    if any(comp.name in m for m in patch.modified_files):
                        sbom_changes.append(f"Component {comp.name} set to version {comp.version}")

        except Exception as e:
            security_fix_verified = False
            sbom_changes = [f"Candidate scan failed: {e}"]
        finally:
            shutil.rmtree(temp_cand, ignore_errors=True)

        test_passed = exec_report.test_suite_passed
        # Both must pass for overall verified status
        overall_verified = test_passed and security_fix_verified

        remediation_summary = (
            f"Verification Complete: Tests {'PASSED' if test_passed else 'FAILED'}; "
            f"Security Fix {'CONFIRMED ELIMINATED' if security_fix_verified else 'VULNERABILITY STILL DETECTED'}."
        )

        return VerificationGateResult(
            case_id=case_id,
            verified=overall_verified,
            approval_valid=True,
            approval_message=approval_msg,
            patch_hash_matched=True,
            test_suite_passed=test_passed,
            security_fix_verified=security_fix_verified,
            sbom_changes=sbom_changes,
            remediation_summary=remediation_summary,
            evidence_archive={
                "patch_hash": patch.patch_hash,
                "head_sha": repo_info.head_commit_sha,
                "exec_report": exec_report.model_dump(),
            },
        )
