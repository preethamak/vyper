"""Fail-closed analysis configuration and required-coverage CLI regressions."""

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from guardian.analyzer.semantic import _SEMANTIC_CACHE
from guardian.analyzer.static import StaticAnalyzer
from guardian.analyzer.vyper_detector import DETECTOR_MAP
from guardian.cli import app

runner = CliRunner()
SOURCE = "# pragma version 0.4.3\n@external\n@view\ndef ping() -> bool:\n    return True\n"


@pytest.mark.parametrize(
    "enabled,disabled",
    [
        ([], []),
        (["not_a_detector"], []),
        (["all", "not_a_detector"], []),
        (["missing_nonreentrant"], ["missing_nonreentrant"]),
        (["all"], ["not_a_detector"]),
    ],
)
def test_invalid_selection_rejected_before_analysis(enabled, disabled):
    with pytest.raises(ValueError, match=r"Unknown detector|No vulnerability detectors"):
        StaticAnalyzer(enabled_detectors=enabled, disabled_detectors=disabled)


@pytest.mark.parametrize("selection", ["", "not_a_detector", "all,not_a_detector"])
def test_invalid_detector_cli_is_usage_error(selection):
    with runner.isolated_filesystem():
        Path("safe.vy").write_text(SOURCE)
        result = runner.invoke(
            app, ["analyze", "safe.vy", "--detectors", selection, "--format", "json", "--ci"]
        )
        assert result.exit_code == 2
        assert "Unknown detector" in result.output
        assert '"security_score": 100' not in result.output


@pytest.mark.parametrize("directory", [False, True])
def test_required_compiler_fallback_fails_ci_but_reports_evidence(monkeypatch, directory):
    monkeypatch.setattr(
        "guardian.analyzer.semantic._build_compiler_summary",
        lambda _: (None, "fixture compiler unavailable"),
    )
    _SEMANTIC_CACHE.clear()
    try:
        with runner.isolated_filesystem():
            Path("contracts").mkdir()
            target = Path("contracts/safe.vy")
            target.write_text(SOURCE)
            args = [
                "analyze",
                "contracts" if directory else str(target),
                "--detectors",
                "missing_nonreentrant",
                "--semantic-mode",
                "compiler",
                "--format",
                "json",
            ]
            result = runner.invoke(app, [*args, "--ci"])
            assert result.exit_code == 1
            payload = json.loads(result.output)
            report = payload["reports"][0] if directory else payload
            assert not report["findings"]
            context = report["analysis_context"]
            assert context["semantic_requested_mode"] == "compiler"
            assert context["semantic_engine"] == "source"
            assert context["semantic_requirement_met"] is False
            assert context["semantic_fallback_reason"] == "fixture compiler unavailable"
            assert runner.invoke(app, args).exit_code == 0
            args[args.index("compiler")] = "source"
            assert runner.invoke(app, [*args, "--ci"]).exit_code == 0
    finally:
        _SEMANTIC_CACHE.clear()


def test_crashed_detector_cannot_be_baselined_to_green(monkeypatch):
    class BrokenDetector:
        NAME = "missing_nonreentrant"

        def detect(self, contract):
            raise RuntimeError("fixture crash")

    monkeypatch.setitem(DETECTOR_MAP, BrokenDetector.NAME, BrokenDetector)
    with runner.isolated_filesystem():
        Path("safe.vy").write_text(SOURCE)
        args = [
            "analyze",
            "safe.vy",
            "--detectors",
            BrokenDetector.NAME,
            "--semantic-mode",
            "source",
            "--format",
            "json",
            "--baseline-file",
            "baseline.json",
            "--output",
            "report.json",
        ]
        initial = runner.invoke(app, [*args, "--update-baseline"])
        assert initial.exit_code == 0
        result = runner.invoke(app, [*args, "--ci"])
        assert result.exit_code == 1
        report = json.loads(Path("report.json").read_text())
        assert report["failed_detectors"] == [BrokenDetector.NAME]
        assert report["findings"][0]["detector"] == "detector_runtime_failure"


@pytest.mark.parametrize("pragma", [">=0.2.12 <0.2.15", "0.2.13b1", "^0.2.12 || ^0.4.0"])
def test_unresolved_pragma_remains_indeterminate_below_severity_threshold(monkeypatch, pragma):
    monkeypatch.setattr(
        "guardian.analyzer.semantic._build_compiler_summary",
        lambda _: (None, "fixture compiler unavailable"),
    )
    _SEMANTIC_CACHE.clear()
    try:
        with runner.isolated_filesystem():
            Path("safe.vy").write_text(SOURCE.replace("0.4.3", pragma))
            args = [
                "analyze",
                "safe.vy",
                "--detectors",
                "missing_nonreentrant",
                "--semantic-mode",
                "compiler",
                "--severity-threshold",
                "CRITICAL",
                "--format",
                "json",
                "--ci",
            ]
            result = runner.invoke(app, args)
            assert result.exit_code == 1
            report = json.loads(result.output)
            assert not report["findings"]  # INFO advisory hidden by presentation filter
            assert report["analysis_context"]["compiler_advisory_status"] == "indeterminate"
            assert report["analysis_context"]["semantic_compiler_identity_known"] is False
            args[args.index("compiler")] = "source"
            assert runner.invoke(app, args).exit_code == 0
    finally:
        _SEMANTIC_CACHE.clear()


@pytest.mark.parametrize("compiler_version", [None, "unknown"])
def test_compiler_ast_without_version_identity_cannot_satisfy_required_mode(
    monkeypatch, compiler_version
):
    from guardian.analyzer.semantic import SemanticSummary

    monkeypatch.setattr(
        "guardian.analyzer.semantic._build_compiler_summary",
        lambda _: (
            SemanticSummary({}, False, engine="compiler-python", compiler_version=compiler_version),
            None,
        ),
    )
    _SEMANTIC_CACHE.clear()
    try:
        with runner.isolated_filesystem():
            Path("safe.vy").write_text(SOURCE)
            result = runner.invoke(
                app,
                [
                    "analyze",
                    "safe.vy",
                    "--detectors",
                    "missing_nonreentrant",
                    "--semantic-mode",
                    "compiler",
                    "--format",
                    "json",
                    "--ci",
                ],
            )
            assert result.exit_code == 1
            context = json.loads(result.output)["analysis_context"]
            assert context["semantic_engine"] == "compiler-python"
            assert context["semantic_compiler_identity_known"] is False
            assert context["semantic_requirement_met"] is False
            assert context["analysis_trust"]["level"] == "low"
    finally:
        _SEMANTIC_CACHE.clear()


@pytest.mark.parametrize("pragma,expected_exit", [("0.4.3", 0), ("==0.4.*", 1)])
def test_known_compiler_ast_does_not_certify_unsupported_advisory_range(
    monkeypatch, pragma, expected_exit
):
    from guardian.analyzer.semantic import SemanticSummary

    monkeypatch.setattr(
        "guardian.analyzer.semantic._build_compiler_summary",
        lambda _: (
            SemanticSummary({}, False, engine="compiler-python", compiler_version="0.4.3"),
            None,
        ),
    )
    _SEMANTIC_CACHE.clear()
    try:
        with runner.isolated_filesystem():
            Path("safe.vy").write_text(SOURCE.replace("0.4.3", pragma))
            result = runner.invoke(
                app,
                [
                    "analyze",
                    "safe.vy",
                    "--detectors",
                    "missing_nonreentrant",
                    "--semantic-mode",
                    "compiler",
                    "--severity-threshold",
                    "CRITICAL",
                    "--format",
                    "json",
                    "--ci",
                ],
            )
            assert result.exit_code == expected_exit
            context = json.loads(result.output)["analysis_context"]
            assert context["semantic_compiler_version"] == "0.4.3"
            assert context["semantic_compiler_identity_known"] is True
            assert context["semantic_requirement_met"] is True
            assert context["compiler_advisory_status"] == (
                "evaluated_declared_pragma" if expected_exit == 0 else "indeterminate"
            )
            trust = context["analysis_trust"]
            if expected_exit == 1:
                assert trust["level"] == "low"
                assert trust["compiler_advisory_status"] == "indeterminate"
                assert any(
                    "advisory coverage is indeterminate" in reason
                    for reason in trust["degradation_reasons"]
                )
            else:
                assert trust["compiler_advisory_status"] == "evaluated_declared_pragma"
                assert not any(
                    "advisory coverage is indeterminate" in reason
                    for reason in trust["degradation_reasons"]
                )
    finally:
        _SEMANTIC_CACHE.clear()
