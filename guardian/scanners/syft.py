"""Syft integration for SBOM generation and package cataloging."""

import json
import re
import shutil
import subprocess
from pathlib import Path
from typing import List, Tuple
from guardian.core.models import Finding, SBOMComponent, SBOMReport
from guardian.scanners.base import BaseScanner


class SyftScanner(BaseScanner):
    """Generates Software Bill of Materials (SBOM) using Syft or fallback parser."""

    @property
    def name(self) -> str:
        return "syft"

    def is_available(self) -> bool:
        return shutil.which("syft") is not None

    def get_version(self) -> str:
        if self.is_available():
            try:
                res = subprocess.check_output(["syft", "version"], text=True, timeout=5)
                return res.splitlines()[0]
            except Exception:
                return "syft-cli"
        return "syft-fallback-v1"

    def scan(self, repo_path: Path) -> Tuple[List[Finding], List[SBOMReport]]:
        components: List[SBOMComponent] = []

        if self.is_available():
            try:
                res = subprocess.run(
                    ["syft", f"dir:{repo_path}", "-o", "cyclonedx-json"],
                    capture_output=True,
                    text=True,
                    timeout=120,
                    check=True,
                )
                data = json.loads(res.stdout)
                for comp in data.get("components", []):
                    components.append(
                        SBOMComponent(
                            name=comp.get("name", "unknown"),
                            version=comp.get("version", "unknown"),
                            type=comp.get("type", "library"),
                            purl=comp.get("purl"),
                            licenses=[
                                lic.get("license", {}).get("id") or lic.get("license", {}).get("name", "")
                                for lic in comp.get("licenses", [])
                                if isinstance(lic, dict)
                            ],
                        )
                    )
                report = SBOMReport(
                    format="CycloneDX-JSON",
                    tool="syft-cli",
                    components=components,
                )
                return [], [report]
            except Exception:
                # Gracefully fall back to builtin manifest parser
                pass

        # Builtin Fallback Cataloger for python/js/etc.
        components = self._fallback_catalog(repo_path)
        report = SBOMReport(
            format="CycloneDX-JSON-Fallback",
            tool="syft-fallback",
            components=components,
        )
        return [], [report]

    def _fallback_catalog(self, repo_path: Path) -> List[SBOMComponent]:
        comps: List[SBOMComponent] = []

        # 1. Python requirements.txt
        for req_file in repo_path.glob("**/requirements*.txt"):
            try:
                content = req_file.read_text(encoding="utf-8", errors="ignore")
                for line in content.splitlines():
                    line = line.strip()
                    if line and not line.startswith("#"):
                        match = re.match(r"^([A-Za-z0-9_.-]+)[=~><^!]=*([A-Za-z0-9_.-]+)?", line)
                        if match:
                            pkg, ver = match.groups()
                            comps.append(
                                SBOMComponent(
                                    name=pkg,
                                    version=ver or "latest",
                                    type="python-package",
                                    purl=f"pkg:pypi/{pkg}@{ver or 'latest'}",
                                    file_paths=[str(req_file.relative_to(repo_path))],
                                )
                            )
            except Exception:
                continue

        # 2. Node package.json
        for pkg_json in repo_path.glob("**/package.json"):
            if "node_modules" in pkg_json.parts:
                continue
            try:
                data = json.loads(pkg_json.read_text(encoding="utf-8", errors="ignore"))
                deps = {**data.get("dependencies", {}), **data.get("devDependencies", {})}
                for pkg, ver in deps.items():
                    clean_ver = re.sub(r"[\^~>=<]", "", ver)
                    comps.append(
                        SBOMComponent(
                            name=pkg,
                            version=clean_ver,
                            type="npm-package",
                            purl=f"pkg:npm/{pkg}@{clean_ver}",
                            file_paths=[str(pkg_json.relative_to(repo_path))],
                        )
                    )
            except Exception:
                continue

        return comps
