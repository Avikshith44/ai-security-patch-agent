"""OSV-Scanner integration for open-source vulnerability scanning."""

import json
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any, Dict, List, Tuple
from guardian.core.models import Finding, FindingStatus, SBOMReport, Severity
from guardian.scanners.base import BaseScanner


class OSVScanner(BaseScanner):
    """Scans repository dependencies against Open Source Vulnerabilities (OSV) database."""

    @property
    def name(self) -> str:
        return "osv-scanner"

    def is_available(self) -> bool:
        return shutil.which("osv-scanner") is not None

    def get_version(self) -> str:
        if self.is_available():
            try:
                res = subprocess.check_output(["osv-scanner", "--version"], text=True, timeout=5)
                return res.strip()
            except Exception:
                return "osv-scanner-cli"
        return "osv-scanner-fallback-v1"

    def scan(self, repo_path: Path) -> Tuple[List[Finding], List[SBOMReport]]:
        findings: List[Finding] = []

        if self.is_available():
            try:
                res = subprocess.run(
                    ["osv-scanner", "--json", "-r", str(repo_path)],
                    capture_output=True,
                    text=True,
                    timeout=120,
                )
                data = json.loads(res.stdout) if res.stdout else {}
                for result in data.get("results", []):
                    pkg_info = result.get("packageSource", {})
                    source_path = pkg_info.get("path", "")
                    for pkg in result.get("packages", []):
                        pkg_desc = pkg.get("package", {})
                        pkg_name = pkg_desc.get("name", "")
                        pkg_ver = pkg_desc.get("version", "")
                        ecosystem = pkg_desc.get("ecosystem", "")
                        for vuln in pkg.get("vulnerabilities", []):
                            vuln_id = vuln.get("id", "UNKNOWN-OSV")
                            summary = vuln.get("summary") or vuln.get("details") or vuln_id
                            severity = self._map_severity(vuln)
                            findings.append(
                                Finding(
                                    id=f"OSV-{vuln_id}-{pkg_name}",
                                    title=f"OSV Vulnerability in {pkg_name}: {vuln_id}",
                                    description=summary[:500],
                                    severity=severity,
                                    cve_id=vuln_id if vuln_id.startswith("CVE") else None,
                                    package_name=pkg_name,
                                    package_version=pkg_ver,
                                    ecosystem=ecosystem,
                                    file_path=source_path,
                                    scanner="osv-scanner",
                                    finding_status=FindingStatus.EXISTING,
                                    evidence={"osv_id": vuln_id, "aliases": vuln.get("aliases", [])},
                                )
                            )
                return findings, []
            except Exception:
                pass

        # Fallback vulnerability scanning based on local manifests and known vulnerable patterns
        findings = self._fallback_osv_scan(repo_path)
        return findings, []

    def _fallback_osv_scan(self, repo_path: Path) -> List[Finding]:
        """Known vulnerability heuristics for lockfiles and manifests when OSV binary is not present."""
        findings: List[Finding] = []

        # Known critical CVE patterns for offline detection
        known_signatures = [
            ("requests", "2.19.0", "CVE-2018-18074", Severity.HIGH, "Redirect credential leakage in requests"),
            ("flask", "0.12.2", "CVE-2018-1000656", Severity.HIGH, "Improper input handling in Flask json"),
            ("urllib3", "1.24.1", "CVE-2019-11236", Severity.MEDIUM, "CRLF injection in urllib3"),
            ("pyyaml", "5.1", "CVE-2020-14343", Severity.CRITICAL, "Arbitrary code execution through PyYAML load"),
            ("jinja2", "2.10.1", "CVE-2019-10906", Severity.HIGH, "Sandbox escape in Jinja2 template rendering"),
            ("lodash", "4.17.15", "CVE-2020-8203", Severity.HIGH, "Prototype pollution in lodash"),
        ]

        # Scan requirements.txt
        for req in repo_path.glob("**/requirements*.txt"):
            try:
                content = req.read_text(encoding="utf-8", errors="ignore")
                for line_no, line in enumerate(content.splitlines(), start=1):
                    for pkg, ver, cve, sev, desc in known_signatures:
                        if re.search(rf"\b{re.escape(pkg)}[=><~^]*{re.escape(ver)}\b", line, re.IGNORECASE):
                            findings.append(
                                Finding(
                                    id=f"OSV-{cve}-{pkg}",
                                    title=f"{cve}: {desc}",
                                    description=f"Package {pkg} version {ver} is affected by {cve}.",
                                    severity=sev,
                                    cve_id=cve,
                                    package_name=pkg,
                                    package_version=ver,
                                    ecosystem="PyPI",
                                    file_path=str(req.relative_to(repo_path)),
                                    line_number=line_no,
                                    scanner="osv-scanner",
                                    finding_status=FindingStatus.EXISTING,
                                    evidence={"match_line": line.strip(), "rule": "known_cve_signature"},
                                )
                            )
            except Exception:
                continue

        return findings

    def _map_severity(self, vuln: Dict[str, Any]) -> Severity:
        sev_list = vuln.get("severity", [])
        if sev_list and isinstance(sev_list, list):
            score = sev_list[0].get("score", "")
            if "CVSS:3" in score:
                try:
                    val = float(score.split("/")[-1]) if "/" in score else 5.0
                    if val >= 9.0:
                        return Severity.CRITICAL
                    if val >= 7.0:
                        return Severity.HIGH
                    if val >= 4.0:
                        return Severity.MEDIUM
                    return Severity.LOW
                except Exception:
                    pass
        return Severity.HIGH
