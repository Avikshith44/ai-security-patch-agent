"""Tests for Contextual Risk Engine and Policy Engine."""

from guardian.core.models import Finding, FindingStatus, PolicyVerdict, Severity
from guardian.risk.engine import RiskEngine
from guardian.risk.policy import PolicyEngine


def test_contextual_risk_scoring_weights():
    engine = RiskEngine()

    # 1. Base Low finding
    low_finding = Finding(
        id="LOW-1",
        title="Minor info leak",
        description="Low severity",
        severity=Severity.LOW,
        scanner="test",
        dependency_exposure="transitive",
    )
    engine.score_finding(low_finding)
    assert low_finding.contextual_risk_score < 30.0

    # 2. Critical weaponized KEV finding with static usage
    crit_finding = Finding(
        id="CRIT-1",
        title="Remote code execution in PyYAML",
        description="Critical code execution",
        severity=Severity.CRITICAL,
        cve_id="CVE-2020-14343",  # In KEV list
        scanner="test",
        dependency_exposure="direct",
        static_usage_evidence=True,
    )
    engine.score_finding(crit_finding)

    # 40 (base) + 25 (KEV) + EPSS (0.88 * 20 = 17.6) + 15 (usage) = ~97.6
    assert crit_finding.contextual_risk_score >= 80.0
    assert crit_finding.kev_status is True


def test_policy_engine_verdicts():
    policy = PolicyEngine(block_threshold=70.0, review_threshold=35.0)

    # Block verdict
    crit = Finding(
        id="F-BLOCK",
        title="Critical RCE",
        description="Block this",
        severity=Severity.CRITICAL,
        scanner="test",
        contextual_risk_score=85.0,
        dependency_exposure="direct",
    )
    assert policy.evaluate_finding(crit) == PolicyVerdict.BLOCK

    # Review verdict
    med = Finding(
        id="F-REV",
        title="Medium vuln",
        description="Review this",
        severity=Severity.HIGH,
        scanner="test",
        contextual_risk_score=45.0,
    )
    assert policy.evaluate_finding(med) == PolicyVerdict.REVIEW

    # Allow verdict
    low = Finding(
        id="F-ALLOW",
        title="Minor doc warning",
        description="Allowed",
        severity=Severity.LOW,
        scanner="test",
        contextual_risk_score=10.0,
    )
    assert policy.evaluate_finding(low) == PolicyVerdict.ALLOW
