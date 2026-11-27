"""Developer integration for GitHub PR comments, status checks, and summaries."""

from typing import Any, Dict, List, Optional
from guardian.core.models import Finding, FindingStatus, PolicyVerdict, ScanReport
from guardian.agents.state import PatchProposal
from guardian.validation.gate import VerificationGateResult


class GitHubIntegration:
    """Formats GitHub PR comments, status checks, and summaries without automatic merging."""

    @staticmethod
    def create_status_check(verdict: PolicyVerdict, verified: Optional[bool] = None) -> Dict[str, str]:
        """Generates GitHub Commit Status check payload."""
        context = "guardian/security-gate"
        if verdict == PolicyVerdict.BLOCK:
            return {
                "state": "failure",
                "context": context,
                "description": "Security Gate: BLOCKED by high-risk vulnerabilities.",
            }
        elif verdict == PolicyVerdict.REVIEW:
            state = "success" if (verified is True) else "pending"
            return {
                "state": state,
                "context": context,
                "description": "Security Gate: Pending human review or verification.",
            }
        return {
            "state": "success",
            "context": context,
            "description": "Security Gate: ALLOWED. All policies passed.",
        }

    @staticmethod
    def create_pr_comment(
        scan_report: ScanReport,
        patches: Optional[Dict[str, PatchProposal]] = None,
        verification_results: Optional[Dict[str, VerificationGateResult]] = None,
    ) -> str:
        """Generates a rich GitHub PR comment in Markdown format."""
        verdict_badge = {
            PolicyVerdict.ALLOW: "🟢 **ALLOWED**",
            PolicyVerdict.REVIEW: "🟡 **REQUIRES REVIEW**",
            PolicyVerdict.BLOCK: "🔴 **BLOCKED**",
        }.get(scan_report.verdict, "⚪ **UNKNOWN**")

        lines = [
            "## 🛡️ Guardian Security Patch Agent Report",
            f"**Policy Verdict:** {verdict_badge}",
            f"**Repository:** `{scan_report.repo_info.name}` | **Commit:** `{scan_report.repo_info.head_commit_sha[:8]}`",
            "",
            "### 📊 Scan Summary",
            f"- Total Findings: **{len(scan_report.findings)}**",
            f"- Policy Summary: {scan_report.verdict_summary}",
            "",
            "| ID | Severity | Component | Risk Score | KEV | Exposure | Status |",
            "|---|---|---|---|---|---|---|",
        ]

        for f in scan_report.findings[:15]:
            kev_str = "🚨 Active" if f.kev_status else "No"
            lines.append(
                f"| `{f.cve_id or f.id}` | `{f.severity.value}` | `{f.package_name or '-'}` | "
                f"**{f.contextual_risk_score}** | {kev_str} | {f.dependency_exposure} | {f.finding_status.value} |"
            )

        if patches:
            lines.extend(["", "### 🔧 Proposed Security Patches"])
            for case_id, patch in patches.items():
                verif_note = ""
                if verification_results and case_id in verification_results:
                    vr = verification_results[case_id]
                    verif_note = (
                        f" - **Gate:** {'✅ Verified' if vr.verified else '❌ Not Verified'} "
                        f"(Tests: {'Passed' if vr.test_suite_passed else 'Failed'}, "
                        f"Fix: {'Eliminated' if vr.security_fix_verified else 'Pending'})"
                    )

                lines.extend([
                    f"<details><summary><b>Patch for {case_id}</b> (SHA-256: <code>{patch.patch_hash[:12]}...</code>){verif_note}</summary>",
                    "",
                    f"**Explanation:** {patch.explanation}",
                    f"**Potential Regressions:** {', '.join(patch.potential_regressions) or 'None noted'}",
                    "",
                    "```diff",
                    patch.diff_content,
                    "```",
                    "</details>",
                ])

        lines.extend([
            "",
            "> ⚠️ **Security Policy:** Guardian never automatically merges or deploys patches. "
            "Patches require human review, approval, and isolated sandbox testing before landing.",
        ])

        return "\n".join(lines)
