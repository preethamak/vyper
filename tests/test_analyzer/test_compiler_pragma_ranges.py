"""Compiler exposure from a source constraint is not deployed-compiler identity."""

import pytest

from guardian.analyzer.ast_parser import parse_vyper_source
from guardian.analyzer.compiler_check import check_compiler_version, collapse_compiler_findings
from guardian.analyzer.static import StaticAnalyzer
from guardian.models import Confidence

LOCK_ADVISORY = "GHSA-7f92-rr6w-cq64"


def _source(pragma):
    return f'# @version {pragma}\n@external\n@nonreentrant("lock")\ndef x():\n    pass\n'


@pytest.mark.parametrize(
    "pragma",
    [
        ">=0.2.12,<0.2.15",
        ">=0.2.12,<=0.2.13",
        ">0.2.12,<0.2.15",
        "^0.2.12",
        ">=0.2.12,<0.2.15,!=0.2.13",
    ],
)
def test_range_admits_affected_versions(pragma):
    result = check_compiler_version(parse_vyper_source(_source(pragma)))
    finding = next(item for item in result if LOCK_ADVISORY in item.title)
    assert finding.confidence == Confidence.MEDIUM
    assert "version_evidence:possible_pragma_range" in finding.evidence
    assert "actual compiler may differ" in finding.description


@pytest.mark.parametrize(
    "pragma",
    [
        ">=0.2.15,<0.3.0",
        ">=0.2.12,<0.2.13",
        ">=0.2.12,<0.2.15,!=0.2.13,!=0.2.14",
        ">0.2.14",
        "0.2.15",
    ],
)
def test_range_excludes_affected_versions(pragma):
    assert not any(
        LOCK_ADVISORY in item.title
        for item in check_compiler_version(parse_vyper_source(_source(pragma)))
    )


@pytest.mark.parametrize("pragma", ["0.2.13", "==0.2.14", "v0.2.13"])
def test_literal_source_pin_is_not_deployment_proof(pragma):
    finding = next(
        item
        for item in check_compiler_version(parse_vyper_source(_source(pragma)))
        if LOCK_ADVISORY in item.title
    )
    assert "version_evidence:declared_exact_pin" in finding.evidence
    assert "not verification" in finding.description
    assert finding.confidence == Confidence.HIGH


@pytest.mark.parametrize("pragma", [">=0.2.13,<0.2.13", "0.2.13b1", "^0.2.12 || ^0.4.0"])
def test_unknown_or_empty_constraints_are_reported_indeterminate(pragma):
    findings = check_compiler_version(parse_vyper_source(_source(pragma)))
    assert len(findings) == 1
    assert "version_evidence:indeterminate" in findings[0].evidence


def test_range_uncertainty_survives_static_analysis_confidence_calibration():
    report = StaticAnalyzer(
        enabled_detectors=["missing_nonreentrant"], semantic_mode="source"
    ).analyze_source(_source(">=0.2.12,<0.2.15"))
    finding = next(item for item in report.findings if LOCK_ADVISORY in item.title)
    assert finding.confidence == Confidence.MEDIUM
    assert "version_evidence:possible_pragma_range" in finding.evidence


def test_collapsed_findings_preserve_possible_exposure_evidence():
    source = (
        "# @version >=0.2.12,<0.3.0\nlarge_array: address[2**64 + 1]\n"
        + _source(">=0.2.12,<0.3.0").split("\n", 1)[1]
    )
    findings = check_compiler_version(parse_vyper_source(source))
    assert len(findings) >= 2
    (summary,) = collapse_compiler_findings(findings)
    assert "version_evidence:possible_pragma_range" in summary.evidence
    assert "not verification" in summary.description
    assert summary.confidence == Confidence.MEDIUM
