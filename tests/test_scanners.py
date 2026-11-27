"""Tests for Syft, OSV, Grype, and Zizmor scanners and the scanner runner."""

from pathlib import Path
from guardian.core.models import FindingStatus, Severity
from guardian.ingestion.repository import RepositoryIngestion
from guardian.scanners.runner import ScannerRunner
from guardian.scanners.syft import SyftScanner
from guardian.scanners.osv import OSVScanner
from guardian.scanners.zizmor import ZizmorScanner


def test_syft_sbom_generation(temp_repo):
    scanner = SyftScanner()
    findings, sboms = scanner.scan(temp_repo)

    assert len(sboms) == 1
    sbom = sboms[0]
    component_names = [c.name for c in sbom.components]
    assert "requests" in component_names
    assert "pyyaml" in component_names


def test_osv_vulnerability_detection(temp_repo):
    scanner = OSVScanner()
    findings, _ = scanner.scan(temp_repo)

    cves = [f.cve_id for f in findings if f.cve_id]
    assert "CVE-2018-18074" in cves or "CVE-2020-14343" in cves


def test_zizmor_workflow_checks(temp_repo):
    scanner = ZizmorScanner()
    findings, _ = scanner.scan(temp_repo)

    # Checks for unpinned action
    unpinned = [f for f in findings if "unpinned" in f.id.lower() or "action" in f.title.lower()]
    assert len(unpinned) >= 1


def test_scanner_runner_diff_classification(temp_repo):
    ingestor = RepositoryIngestion()
    repo_info = ingestor.ingest_local(str(temp_repo))

    runner = ScannerRunner()
    report = runner.run_scan(repo_info)

    assert report.scan_id.startswith("scan-")
    assert report.sbom is not None
    assert len(report.findings) >= 2

    # Check static import detection
    pyyaml_finding = next((f for f in report.findings if f.package_name == "pyyaml"), None)
    if pyyaml_finding:
        assert pyyaml_finding.static_usage_evidence is True
        assert pyyaml_finding.dependency_exposure == "direct"
