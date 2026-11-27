"""zizmor integration for GitHub Actions workflow security checks."""

import json
import re
import shutil
import subprocess
from pathlib import Path
from typing import List, Tuple
from guardian.core.models import Finding, FindingStatus, SBOMReport, Severity
from guardian.scanners.base import BaseScanner


class ZizmorScanner(BaseScanner):
    """Scans GitHub Actions workflows for security misconfigurations using zizmor or fallback."""

    @property
    def name(self) -> str:
        return "zizmor"

    def is_available(self) -> bool:
        return shutil.which("zizmor") is not None

    def get_version(self) -> str:
        if self.is_available():
            try:
                res = subprocess.check_output(["zizmor", "--version"], text=True, timeout=5)
                return res.strip()
            except Exception:
                return "zizmor-cli"
        return "zizmor-fallback-v1"

    def scan(self, repo_path: Path) -> Tuple[List[Finding], List[SBOMReport]]:
        findings: List[Finding] = []

        if self.is_available():
            try:
                res = subprocess.run(
                    ["zizmor", "--format", "json", str(repo_path)],
                    capture_output=True,
                    text=True,
                    timeout=120,
                )
                data = json.loads(res.stdout) if res.stdout else {}
                for item in data.get("findings", []):
                    rule_id = item.get("ident", "gha-misconfig")
                    desc = item.get("desc", "GitHub Actions misconfiguration detected")
                    determ = item.get("determination", "medium").upper()
                    sev = getattr(Severity, determ, Severity.MEDIUM)
                    loc = item.get("location", {})

                    findings.append(
                        Finding(
                            id=f"ZIZMOR-{rule_id}-{loc.get('path', 'workflow')}",
                            title=f"GitHub Actions Security: {rule_id}",
                            description=desc,
                            severity=sev,
                            file_path=loc.get("path"),
                            line_number=loc.get("start_line"),
                            scanner="zizmor",
                            finding_status=FindingStatus.EXISTING,
                            evidence={"rule": rule_id, "url": item.get("url")},
                        )
                    )
                return findings, []
            except Exception:
                pass

        # Fallback Workflow Inspector for GitHub Actions
        findings = self._fallback_workflow_scan(repo_path)
        return findings, []

    def _fallback_workflow_scan(self, repo_path: Path) -> List[Finding]:
        findings: List[Finding] = []
        workflow_dir = repo_path / ".github" / "workflows"
        if not workflow_dir.exists():
            return findings

        for wf in workflow_dir.glob("*.y*ml"):
            try:
                content = wf.read_text(encoding="utf-8", errors="ignore")
                lines = content.splitlines()
                rel_path = str(wf.relative_to(repo_path))

                for idx, line in enumerate(lines, start=1):
                    # Check 1: Script injection in run steps (e.g. ${{ github.event.issue.title }})
                    if re.search(r"run:.*\$\{\{\s*github\.event\.(issue\.title|issue\.body|pull_request\.title|comment\.body)", line):
                        findings.append(
                            Finding(
                                id=f"ZIZMOR-script-injection-{wf.stem}-{idx}",
                                title="Potential Script Injection via untrusted github context",
                                description="Found direct expression interpolation in a shell run step, which may lead to command execution.",
                                severity=Severity.HIGH,
                                file_path=rel_path,
                                line_number=idx,
                                scanner="zizmor",
                                finding_status=FindingStatus.EXISTING,
                                evidence={"matched_line": line.strip(), "check": "script_injection"},
                            )
                        )

                    # Check 2: Unpinned 3rd-party GitHub Actions (e.g. uses: actions/checkout@main instead of SHA)
                    if re.search(r"uses:\s+([a-zA-Z0-9_-]+/[a-zA-Z0-9_-]+)@(main|master)\b", line):
                        action_match = re.search(r"uses:\s+([^\s]+)", line)
                        action_name = action_match.group(1) if action_match else "action"
                        findings.append(
                            Finding(
                                id=f"ZIZMOR-unpinned-action-{wf.stem}-{idx}",
                                title=f"Unpinned mutable action reference: {action_name}",
                                description="GitHub Actions should be pinned to a full-length commit SHA to prevent supply-chain attacks.",
                                severity=Severity.MEDIUM,
                                file_path=rel_path,
                                line_number=idx,
                                scanner="zizmor",
                                finding_status=FindingStatus.EXISTING,
                                evidence={"action": action_name, "check": "unpinned_action"},
                            )
                        )

                    # Check 3: pull_request_target trigger with checkout
                    if "pull_request_target" in line:
                        findings.append(
                            Finding(
                                id=f"ZIZMOR-pr-target-{wf.stem}-{idx}",
                                title="Usage of pull_request_target trigger",
                                description="pull_request_target runs in the context of the base repo and has access to repository secrets.",
                                severity=Severity.MEDIUM,
                                file_path=rel_path,
                                line_number=idx,
                                scanner="zizmor",
                                finding_status=FindingStatus.EXISTING,
                                evidence={"trigger": "pull_request_target"},
                            )
                        )
            except Exception:
                continue

        return findings
