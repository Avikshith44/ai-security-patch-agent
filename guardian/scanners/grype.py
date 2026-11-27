"""Grype integration for vulnerability scanning."""

import json
import shutil
import subprocess
from pathlib import Path
from typing import List, Tuple
from guardian.core.models import Finding, FindingStatus, SBOMReport, Severity
from guardian.scanners.base import BaseScanner


class GrypeScanner(BaseScanner):
    """Scans repository for vulnerabilities using Anchore Grype."""

    @property
    def name(self) -> str:
        return "grype"

    def is_available(self) -> bool:
        return shutil.which("grype") is not None

    def get_version(self) -> str:
        if self.is_available():
            try:
                res = subprocess.check_output(["grype", "version"], text=True, timeout=5)
                return res.splitlines()[0]
            except Exception:
                return "grype-cli"
        return "grype-fallback-v1"

    def scan(self, repo_path: Path) -> Tuple[List[Finding], List[SBOMReport]]:
        findings: List[Finding] = []

        if self.is_available():
            try:
                res = subprocess.run(
                    ["grype", f"dir:{repo_path}", "-o", "json"],
                    capture_output=True,
                    text=True,
                    timeout=120,
                    check=True,
                )
                data = json.loads(res.stdout)
                for match in data.get("matches", []):
                    vuln = match.get("vulnerability", {})
                    artifact = match.get("artifact", {})
                    pkg_name = artifact.get("name", "unknown")
                    pkg_ver = artifact.get("version", "unknown")
                    vuln_id = vuln.get("id", "UNKNOWN-GRYPE")
                    sev_str = vuln.get("severity", "Medium").upper()
                    sev = getattr(Severity, sev_str, Severity.MEDIUM)
                    fixed_vers = vuln.get("fix", {}).get("versions", [])

                    findings.append(
                        Finding(
                            id=f"GRYPE-{vuln_id}-{pkg_name}",
                            title=f"Grype: {vuln_id} in {pkg_name}",
                            description=vuln.get("description", f"Vulnerability {vuln_id} detected by Grype"),
                            severity=sev,
                            cve_id=vuln_id if vuln_id.startswith("CVE") else None,
                            cvss_score=self._extract_cvss(vuln),
                            package_name=pkg_name,
                            package_version=pkg_ver,
                            ecosystem=artifact.get("type", "unknown"),
                            scanner="grype",
                            finding_status=FindingStatus.EXISTING,
                            fixed_version=fixed_vers[0] if fixed_vers else None,
                            evidence={"grype_datasource": vuln.get("dataSource")},
                        )
                    )
                return findings, []
            except Exception:
                pass

        return findings, []

    def _extract_cvss(self, vuln: dict) -> float:
        cvss_list = vuln.get("cvss", [])
        if cvss_list and isinstance(cvss_list, list):
            try:
                metrics = cvss_list[0].get("metrics", {})
                score = metrics.get("baseScore")
                if score is not None:
                    return float(score)
            except Exception:
                pass
        return 5.0
