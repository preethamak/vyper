"""Static analysis orchestrator.

This is the top-level entry point for analysing a Vyper contract.  It:

1. Loads the source file.
2. Parses it into a ``ContractInfo`` (no compiler needed for default mode).
3. Runs the compiler-version checker.
4. Runs every enabled detector.
5. Computes the security score.
6. Returns an ``AnalysisReport``.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from pathlib import Path

from guardian.analyzer.ast_parser import parse_vyper_source
from guardian.analyzer.compiler_check import check_compiler_version, collapse_compiler_findings
from guardian.analyzer.compiler_resolver import discover_compilers
from guardian.analyzer.confidence import calibrate_confidence
from guardian.analyzer.exploit_verifier import attach_exploit_verification
from guardian.analyzer.metrics import compute_contract_complexity
from guardian.analyzer.semantic import build_semantic_summary, check_vyper_available
from guardian.analyzer.triage import build_triage_summary
from guardian.analyzer.vyper_detector import (
    ALL_DETECTORS,
    DETECTOR_MAP,
    DETECTOR_MATURITY,
    RECOMMENDED_DETECTORS,
    BaseDetector,
)
from guardian.models import (
    AnalysisReport,
    Confidence,
    ContractInfo,
    DetectorResult,
    SecurityGrade,
    Severity,
    VulnerabilityType,
)
from guardian.utils.helpers import load_vyper_source
from guardian.utils.logger import get_logger

log = get_logger("analyzer.static")


class StaticAnalyzer:
    """Configurable static-analysis pipeline for ``.vy`` contracts.

    Args:
        enabled_detectors: List of detector names to run.  ``["all"]`` (the
            default) enables every registered detector.
        disabled_detectors: Detector names to skip even when *enabled_detectors*
            is ``["all"]``.
        severity_threshold: Minimum severity to include in the report.
    """

    def __init__(
        self,
        enabled_detectors: Sequence[str] = ("all",),
        disabled_detectors: Sequence[str] = (),
        severity_threshold: Severity = Severity.INFO,
        semantic_mode: str = "auto",
    ) -> None:
        self._detectors = self._resolve_detectors(enabled_detectors, disabled_detectors)
        self._severity_threshold = severity_threshold
        self._requested_semantic_mode = semantic_mode.strip().lower()
        self._semantic_mode = self._normalize_semantic_mode(semantic_mode)

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def analyze_file(self, file_path: str | Path) -> AnalysisReport:
        """Analyse a single ``.vy`` file end-to-end.

        Args:
            file_path: Path to the Vyper contract source.

        Returns:
            A complete ``AnalysisReport``.

        Raises:
            FileLoadError: If the file cannot be loaded.
            AnalysisError: If something goes wrong during analysis.
        """
        path = Path(file_path).resolve()
        source = load_vyper_source(path)
        contract = parse_vyper_source(source, str(path))
        contract = contract.model_copy(update={"semantic_mode": self._semantic_mode})
        return self.analyze_contract(contract)

    def analyze_source(self, source: str, file_path: str = "<stdin>") -> AnalysisReport:
        """Analyse raw Vyper source code (useful for testing)."""
        contract = parse_vyper_source(source, file_path)
        contract = contract.model_copy(update={"semantic_mode": self._semantic_mode})
        return self.analyze_contract(contract)

    def analyze_contract(self, contract: ContractInfo) -> AnalysisReport:
        """Run all detectors against an already-parsed ``ContractInfo``."""
        if contract.semantic_mode != self._semantic_mode:
            contract = contract.model_copy(update={"semantic_mode": self._semantic_mode})
        semantic_summary = build_semantic_summary(contract)
        actual_semantic_mode = (
            "compiler" if semantic_summary.engine.startswith("compiler-") else "source"
        )
        compiler_identity_known = (
            actual_semantic_mode == "compiler"
            and re.search(r"(?<!\d)\d+\.\d+\.\d+(?!\d)", semantic_summary.compiler_version or "")
            is not None
        )
        if contract.semantic_mode != actual_semantic_mode:
            contract = contract.model_copy(update={"semantic_mode": actual_semantic_mode})
        all_findings: list[DetectorResult] = []
        detector_names_run: list[str] = []
        failed_detectors: list[str] = []
        detector_errors: dict[str, str] = {}

        # 1. Compiler-version check (always runs).
        version_findings = collapse_compiler_findings(check_compiler_version(contract))
        compiler_advisory_status = (
            "indeterminate"
            if not contract.pragma_version
            or any(
                "version_evidence:indeterminate" in finding.evidence for finding in version_findings
            )
            else "evaluated_declared_pragma"
        )
        all_findings.extend(version_findings)
        detector_names_run.append("compiler_version_check")

        # 2. Run each detector.
        for detector_cls in self._detectors:
            detector = detector_cls()
            detector_names_run.append(detector.NAME)
            try:
                findings = detector.detect(contract)
                all_findings.extend(findings)
            except Exception as exc:
                log.warning("Detector %s failed: %s", detector.NAME, exc)
                failed_detectors.append(detector.NAME)
                detector_errors[detector.NAME] = str(exc)
                all_findings.append(
                    DetectorResult(
                        detector_name="detector_runtime_failure",
                        severity=Severity.CRITICAL,
                        confidence=Confidence.HIGH,
                        vulnerability_type=VulnerabilityType.CODE_QUALITY,
                        title=f"Detector execution failed: {detector.NAME}",
                        description=(
                            f"Detector ``{detector.NAME}`` crashed during analysis. "
                            "Results may be incomplete and should not be treated as fully trusted "
                            "until the detector failure is resolved."
                        ),
                        line_number=None,
                        source_snippet=None,
                        fix_suggestion=(
                            "Re-run with --verbose and inspect logs. Consider reporting this as a bug "
                            "with a minimal reproducer contract."
                        ),
                        why_flagged="A detector crashed; this analysis is partially degraded.",
                        evidence=[f"detector={detector.NAME}", f"error={exc}"],
                        why_not_suppressed="Detector runtime failures are never suppressed.",
                    )
                )

        # 3. Filter by severity threshold.
        severity_order = list(Severity)
        threshold_idx = severity_order.index(self._severity_threshold)
        filtered = [f for f in all_findings if severity_order.index(f.severity) <= threshold_idx]
        calibrate_confidence(filtered)
        _attach_semantic_context(filtered, contract)
        attach_exploit_verification(filtered, contract)

        # 4. Compute score.
        score = _compute_score(filtered)
        score = _apply_failed_detector_penalty(score, len(failed_detectors))
        grade = SecurityGrade.from_score(score)
        complexity = compute_contract_complexity(contract)
        trust = _build_trust_context(
            semantic_summary.engine,
            detector_names_run,
            failed_detectors,
            compiler_identity_known,
            compiler_advisory_status,
        )

        report = AnalysisReport(
            file_path=contract.file_path,
            vyper_version=contract.pragma_version,
            analysis_context={
                "semantic_mode": contract.semantic_mode,
                "semantic_requested_mode": self._requested_semantic_mode,
                "semantic_requirement_met": (
                    self._requested_semantic_mode != "compiler" or compiler_identity_known
                ),
                "compiler_advisory_status": compiler_advisory_status,
                "semantic_compiler_identity_known": compiler_identity_known,
                "semantic_engine": semantic_summary.engine,
                "semantic_compiler_version": (
                    semantic_summary.compiler_version
                    if actual_semantic_mode == "compiler"
                    else None
                ),
                "semantic_attempted_compiler_version": (
                    semantic_summary.compiler_version if actual_semantic_mode == "source" else None
                ),
                "semantic_fallback_reason": (
                    semantic_summary.fallback_reason
                    or (
                        "Compiler AST obtained but compiler version identity could not be verified."
                        if actual_semantic_mode == "compiler" and not compiler_identity_known
                        else None
                    )
                ),
                "complexity_metrics": complexity.as_dict(),
                "score_kind": "heuristic_risk_indicator",
                "analysis_trust": trust,
            },
            findings=filtered,
            detectors_run=detector_names_run,
            failed_detectors=failed_detectors,
            detector_errors=detector_errors,
            security_score=score,
            grade=grade,
        )
        report.analysis_context["triage_summary"] = build_triage_summary(report)
        return report

    # ------------------------------------------------------------------
    # Internal
    # ------------------------------------------------------------------

    @staticmethod
    def _resolve_detectors(
        enabled: Sequence[str],
        disabled: Sequence[str],
    ) -> list[type[BaseDetector]]:
        """Build the final list of detector classes to run."""
        disabled_set = set(disabled)
        unknown = (set(enabled) - {"all", "recommended"} - DETECTOR_MAP.keys()) | (
            disabled_set - DETECTOR_MAP.keys()
        )
        if unknown:
            raise ValueError(
                f"Unknown detector(s): {', '.join(sorted(repr(name) for name in unknown))}"
            )
        if "all" in enabled:
            expanded = [detector.NAME for detector in ALL_DETECTORS]
        else:
            expanded = [name for name in enabled if name != "recommended"]
            if "recommended" in enabled:
                expanded.extend(RECOMMENDED_DETECTORS)
        resolved = [
            DETECTOR_MAP[name] for name in dict.fromkeys(expanded) if name not in disabled_set
        ]
        if not resolved:
            raise ValueError("No vulnerability detectors selected. Select at least one detector.")
        return resolved

    @staticmethod
    def _normalize_semantic_mode(mode: str) -> str:
        normalized = mode.strip().lower()
        if normalized == "auto":
            return (
                "compiler"
                if check_vyper_available() is not None or discover_compilers()
                else "source"
            )
        if normalized not in {"source", "compiler"}:
            raise ValueError(f"Unsupported semantic mode: {mode}")
        return normalized


# Maximum total deduction allowed per severity tier.
# This prevents many LOW findings from destroying the score.
_TIER_CAPS: dict[Severity, int] = {
    Severity.CRITICAL: 50,
    Severity.HIGH: 40,
    Severity.MEDIUM: 20,
    Severity.LOW: 10,
    Severity.INFO: 5,
}

# Additional trust penalty when detector execution failed.
# This applies on top of finding-based deductions so reports with
# runtime detector crashes cannot appear deceptively healthy.
_FAILED_DETECTOR_PENALTY = 10
_FAILED_DETECTOR_PENALTY_CAP = 30


def _compute_score(findings: list[DetectorResult]) -> int:
    """Compute a 0-100 security score from findings.

    Scoring logic:
      Base score = 100
      Per-finding penalties: CRITICAL -40, HIGH -20, MEDIUM -8, LOW -3, INFO -1
      Per-tier caps limit total deduction from any one severity level.
      Floor is 0.
    """
    tier_totals: dict[Severity, int] = {s: 0 for s in Severity}
    for f in findings:
        tier_totals[f.severity] += f.severity.score_penalty

    total_deduction = 0
    for sev, raw in tier_totals.items():
        total_deduction += min(raw, _TIER_CAPS[sev])

    return max(0, 100 - total_deduction)


def _apply_failed_detector_penalty(score: int, failed_count: int) -> int:
    """Reduce score for detector runtime failures.

    This is a trust/degradation penalty independent of vulnerability findings.
    """
    if failed_count <= 0:
        return score
    penalty = min(_FAILED_DETECTOR_PENALTY_CAP, failed_count * _FAILED_DETECTOR_PENALTY)
    return max(0, score - penalty)


def _build_trust_context(
    semantic_engine: str,
    detectors_run: list[str],
    failed_detectors: list[str],
    compiler_identity_known: bool,
    compiler_advisory_status: str,
) -> dict[str, object]:
    """Describe analysis coverage separately from finding-based risk scoring."""
    maturity_counts = {"supported": 0, "beta": 0, "experimental": 0}
    for name in detectors_run:
        if name == "compiler_version_check":
            continue
        maturity = DETECTOR_MATURITY.get(name, "experimental")
        maturity_counts[maturity] = maturity_counts.get(maturity, 0) + 1

    compiler_backed = semantic_engine.startswith("compiler-")
    reasons: list[str] = []
    if not compiler_backed:
        reasons.append("Compiler AST semantics were unavailable; source heuristics were used.")
    if compiler_backed and not compiler_identity_known:
        reasons.append("Compiler AST version identity was unavailable.")
    if compiler_advisory_status == "indeterminate":
        reasons.append("Compiler advisory coverage is indeterminate for the declared pragma.")
    if failed_detectors:
        reasons.append(f"{len(failed_detectors)} detector(s) failed at runtime.")
    if maturity_counts["experimental"]:
        reasons.append(
            f"{maturity_counts['experimental']} experimental detector(s) contributed coverage."
        )

    if (
        compiler_backed
        and compiler_identity_known
        and compiler_advisory_status != "indeterminate"
        and not failed_detectors
        and maturity_counts["experimental"] == 0
    ):
        level = "high" if maturity_counts["beta"] == 0 else "medium"
    else:
        level = "low"

    return {
        "level": level,
        "compiler_backed": compiler_backed,
        "compiler_advisory_status": compiler_advisory_status,
        "detector_maturity": maturity_counts,
        "degradation_reasons": reasons,
        "limitations": [
            "A low risk indicator does not prove absence of vulnerabilities.",
            "Economic invariants and multi-transaction protocol behavior require review.",
            "Unreviewed detector output is not an independent security label.",
        ],
    }


def _attach_semantic_context(findings: list[DetectorResult], contract: ContractInfo) -> None:
    """Attach semantic summary snippets to findings when a containing function is known."""
    summary = build_semantic_summary(contract)

    for finding in findings:
        if finding.line_number is None:
            continue

        func = next(
            (f for f in contract.functions if f.start_line <= finding.line_number <= f.end_line),
            None,
        )
        if func is None:
            continue

        sem = summary.functions.get(func.name)
        if sem is None:
            continue

        finding.semantic_context = {
            "function": sem.name,
            "state_reads": sorted(sem.state_reads),
            "state_writes": sorted(sem.state_writes),
            "external_calls": sem.external_calls,
            "external_calls_in_loop": sem.external_calls_in_loop,
            "emits_event": sem.emits_event,
            "uses_delegatecall": sem.uses_delegatecall,
        }
