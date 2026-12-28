"""Unit tests for Phase 5: Findings Engine (Normalization, Classification, Deduplication)."""

from webscope.findings.models import Finding, Severity, Confidence
from webscope.findings.classifier import FindingClassifier
from webscope.findings.deduplicator import FindingDeduplicator


def test_finding_classifier_nuclei():
    classifier = FindingClassifier()
    raw = {
        "id": "test-vuln",
        "name": "Test Vulnerability",
        "severity": "medium",
        "matched": "http://example.com/vuln",
        "info": {"description": "A test issue", "tags": ["test", "vuln"]},
    }
    finding = classifier.classify("nuclei", raw, "example.com")
    assert finding is not None
    assert finding.id == "nuclei:test-vuln"
    assert finding.severity == Severity.MEDIUM
    assert finding.confidence == Confidence.HIGH
    assert finding.target == "example.com"
    assert "test" in finding.tags


def test_finding_deduplicator():
    dedup = FindingDeduplicator()
    f1 = Finding(
        id="nuclei:vuln-1",
        tool="nuclei",
        target="example.com",
        title="Vuln 1",
        description="Desc",
        severity=Severity.LOW,
        confidence=Confidence.HIGH,
        evidence=[{"a": 1}],
    )
    f2 = Finding(
        id="nuclei:vuln-1",
        tool="nuclei",
        target="example.com",
        title="Vuln 1 duplicate",
        description="Desc",
        severity=Severity.LOW,
        confidence=Confidence.HIGH,
        evidence=[{"b": 2}],
    )

    results = dedup.deduplicate([f1, f2])
    assert len(results) == 1
    assert len(results[0].evidence) == 2
