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
