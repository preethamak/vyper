"""Vyper compiler version vulnerability checker.

Checks the contract's ``# pragma version`` against a database of known
vulnerable Vyper compiler versions and emits findings when a contract
targets a version with documented security issues.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from guardian.models import (
    Confidence,
    ContractInfo,
    DetectorResult,
    Severity,
    VulnerabilityType,
)

# ---------------------------------------------------------------------------
# Known vulnerable Vyper version ranges
# ---------------------------------------------------------------------------

# Each entry: (description, affected_range, severity, advisory_id, pattern_check_fn_name)
# pattern_check_fn_name: if set, a function that checks whether the contract
# actually uses the affected pattern. If the function returns False, the
# advisory is suppressed (the contract is not affected even if the compiler
# version is vulnerable).
_KNOWN_VULNERABILITIES: list[tuple[str, str, Severity, str, str | None]] = [
    (
        "Vyper <=0.3.7 can underallocate storage for extremely large arrays.",
        "<0.3.8",
        Severity.HIGH,
        "GHSA-6m97-7527-mh74",
        "_uses_extremely_large_array",
    ),
    (
        "Vyper <0.3.8 incorrectly orders omitted defaults in calls to internal "
        "functions with more than one default argument.",
        "<0.3.8",
        Severity.HIGH,
        "GHSA-ph9x-4vc9-m39g",
        "_uses_multiple_internal_defaults",
    ),
]

# Range-based advisories where only specific windows are affected.
# Each entry: (description, min_version_inclusive, max_version_inclusive, severity, advisory)
_RANGED_VULNERABILITIES: list[
    tuple[str, tuple[int, int, int], tuple[int, int, int], Severity, str, str | None]
] = [
    (
        "Vyper 0.2.13-0.2.14 can allocate @nonreentrant locks over contract storage.",
        (0, 2, 13),
        (0, 2, 14),
        Severity.HIGH,
        "GHSA-7f92-rr6w-cq64",
        "_uses_nonreentrant",
    ),
    (
        "Vyper 0.2.15, 0.2.16, and 0.3.0 allocate named reentrancy locks "
        "incorrectly. Review cross-function lock protection against "
        "GHSA-5824-cm3x-3c38 (CVE-2023-39363). The source feature "
        "gate is a coarse exposure check, not proof that all advisory conditions hold.",
        (0, 2, 15),
        (0, 3, 0),
        Severity.CRITICAL,
        "vyper-2023-07-reentrancy",
        "_uses_external_call_with_state",
    ),
]


Version = tuple[int, int, int]
_TERM_RE = re.compile(r"(==|!=|>=|<=|~=|>|<|\^|~)?\s*v?(\d+)\.(\d+)\.(\d+)")


def _next_patch(version: Version) -> Version:
    return version[0], version[1], version[2] + 1


@dataclass(frozen=True)
class _PragmaRange:
    lower: Version
    upper: Version | None
    excluded: frozenset[Version]
    exact_pin: Version | None

    def intersects(self, lower: Version, upper: Version) -> bool:
        candidate = max(lower, self.lower)
        stop = min(upper, self.upper) if self.upper is not None else upper
        while candidate < stop and candidate in self.excluded:
            candidate = _next_patch(candidate)
        return candidate < stop


def _parse_pragma_range(source: str) -> _PragmaRange | None:
    """Resolve supported stable-release pragma conjunctions instead of guessing a version.

    Bounds are inclusive lower/exclusive upper over discrete major.minor.patch
    releases. Modern Vyper caret syntax is translated to compatible release
    semantics (next minor upper bound). Unsupported syntax, prerelease/build
    suffixes, or an empty conjunction report indeterminate rather than trusted.
    """
    lower: Version = (0, 0, 0)
    upper: Version | None = None
    excluded: set[Version] = set()
    terms = source.split(",")
    exact_pin: Version | None = None
    for term in terms:
        parsed = _TERM_RE.fullmatch(term.strip())
        if parsed is None:
            return None
        op = parsed.group(1) or "=="
        value: Version = (int(parsed.group(2)), int(parsed.group(3)), int(parsed.group(4)))
        if op == "!=":
            excluded.add(value)
            continue
        if op in {"==", ">=", ">", "^", "~", "~="}:
            lower = max(lower, _next_patch(value) if op == ">" else value)
        if op in {"==", "<=", "<", "^", "~", "~="}:
            if op == "<":
                stop = value
            elif op in {"==", "<="}:
                stop = _next_patch(value)
            else:
                stop = (value[0], value[1] + 1, 0)
            upper = min(upper, stop) if upper is not None else stop
        if len(terms) == 1 and op == "==":
            exact_pin = value

    candidate = lower
    while candidate in excluded:
        candidate = _next_patch(candidate)
    if upper is not None and candidate >= upper:
        return None
    return _PragmaRange(lower, upper, frozenset(excluded), exact_pin)


def _find_pragma_source(contract: ContractInfo) -> tuple[int, str]:
    """Return (1-based line number, actual source text) of the version pragma."""
    for i, line in enumerate(contract.lines):
        s = line.strip()
        lowered = s.lower()
        if not lowered.startswith("#"):
            continue
        if lowered.startswith("# pragma version") or lowered.startswith("#pragma version"):
            return i + 1, s
        if lowered.startswith("# @pragma") or lowered.startswith("# @version"):
            return i + 1, s
    return 1, ""


# ---------------------------------------------------------------------------
# Pattern-check functions
# ---------------------------------------------------------------------------


def _uses_nonreentrant(contract: ContractInfo) -> bool:
    return any(func.is_nonreentrant for func in contract.functions)


def _uses_external_call_with_state(contract: ContractInfo) -> bool:
    """True when any function both makes an external call and mutates storage.

    This is the feature gate for the 2023-07 reentrancy advisory: contracts
    that never combine external calls with state writes are not exploitable
    through the miscompiled cleanup path.
    """
    external_call_re = re.compile(
        r"\b(send|raw_call|create_minimal_proxy_to|create_copy_of)\s*\("
        r"|\b[A-Za-z_]\w*\s*\([^()\n]*\)\s*\.\s*[A-Za-z_]\w*\s*\("
    )
    state_write_re = re.compile(
        r"\bself\.\w+(?:\[.*?\])*(?:\.\w+)*\s*(?:(?:<<|>>|[+\-*/%&|^])?=)(?!=)"
    )
    for func in contract.functions:
        if func.is_view or func.is_pure:
            continue
        has_external_call = False
        has_state_write = False
        for line in func.body_lines:
            code = line.split("#", 1)[0]
            if not has_external_call and external_call_re.search(code):
                has_external_call = True
            if not has_state_write and state_write_re.search(code):
                has_state_write = True
            if has_external_call and has_state_write:
                return True
    return False


def _uses_extremely_large_array(contract: ContractInfo) -> bool:
    return any(
        int(match.group(1)) >= 46
        for match in re.finditer(r"\[\s*2\s*\*\*\s*(\d+)\s*(?:\+\s*1)?\s*\]", contract.source_code)
    )


def _uses_multiple_internal_defaults(contract: ContractInfo) -> bool:
    return any(func.is_internal and func.args.count("=") > 1 for func in contract.functions)


_PATTERN_CHECKS: dict[str, object] = {
    "_uses_nonreentrant": _uses_nonreentrant,
    "_uses_extremely_large_array": _uses_extremely_large_array,
    "_uses_multiple_internal_defaults": _uses_multiple_internal_defaults,
    "_uses_external_call_with_state": _uses_external_call_with_state,
}


def check_compiler_version(contract: ContractInfo) -> list[DetectorResult]:
    """Check the contract's pragma version against known vulnerabilities.

    Args:
        contract: A parsed ``ContractInfo``.

    Returns:
        A list of ``DetectorResult`` findings (may be empty).
    """
    results: list[DetectorResult] = []

    if not contract.pragma_version:
        results.append(
            DetectorResult(
                detector_name="compiler_version_check",
                severity=Severity.INFO,
                confidence=Confidence.HIGH,
                vulnerability_type=VulnerabilityType.COMPILER_BUG,
                title="Missing version pragma",
                description=(
                    "The contract does not declare a ``# pragma version``. "
                    "It is strongly recommended to pin the Vyper compiler version "
                    "to avoid compiling with a vulnerable release."
                ),
                line_number=1,
                fix_suggestion="# pragma version ^0.4.0",
                why_flagged="Missing `# pragma version` makes compiler safety posture ambiguous.",
                evidence=["pragma:missing", "line:1"],
                why_not_suppressed="No pragma pin found, so suppression rules do not apply.",
            )
        )
        return results

    parsed = _parse_pragma_range(contract.pragma_version)
    if parsed is None:
        results.append(
            DetectorResult(
                detector_name="compiler_version_check",
                severity=Severity.INFO,
                confidence=Confidence.LOW,
                vulnerability_type=VulnerabilityType.COMPILER_BUG,
                title="Unparseable version pragma",
                description=(
                    f"Could not resolve the supported stable version range: ``{contract.pragma_version}``."
                ),
                line_number=1,
                why_flagged="Pragma constraints are unsupported or have no admitted stable version; advisory exposure is indeterminate.",
                evidence=[
                    f"pragma:{contract.pragma_version}",
                    "version_evidence:indeterminate",
                    "line:1",
                ],
                why_not_suppressed="Version range resolution failed before advisory suppression could run.",
            )
        )
        return results

    pragma_lineno, pragma_text = _find_pragma_source(contract)
    pinned = parsed.exact_pin is not None
    evidence_kind = "declared_exact_pin" if pinned else "possible_pragma_range"
    title_prefix = "Vulnerable declared compiler pin" if pinned else "Possible compiler exposure"
    confidence = Confidence.HIGH if pinned else Confidence.MEDIUM
    evidence_explanation = (
        "This is a declared source pin, not verification of the executable or deployed bytecode."
        if pinned
        else "The declared range admits an affected stable release; the actual compiler may differ."
    )

    for desc, affected_range, severity, advisory, pattern_check_name in _KNOWN_VULNERABILITIES:
        # ``affected_range`` is always in the form ``<X.Y.Z``.
        parts = affected_range.lstrip("<").split(".")
        threshold = (int(parts[0]), int(parts[1]), int(parts[2]))
        if parsed.intersects((0, 0, 0), threshold):
            # If a pattern check is specified, only flag if the contract
            # actually uses the affected pattern.
            if pattern_check_name is not None:
                check_fn = _PATTERN_CHECKS.get(pattern_check_name)
                if check_fn and not check_fn(contract):
                    continue
            results.append(
                DetectorResult(
                    detector_name="compiler_version_check",
                    severity=severity,
                    confidence=confidence,
                    vulnerability_type=VulnerabilityType.COMPILER_BUG,
                    title=f"{title_prefix} ({advisory})",
                    description=f"{desc} {evidence_explanation}",
                    line_number=pragma_lineno,
                    source_snippet=pragma_text or None,
                    fix_suggestion="Pin a verified compatible patched compiler and re-test before migrating.",
                    why_flagged=(
                        f"Pragma version `{contract.pragma_version}` intersects advisory range "
                        f"`{affected_range}` for {advisory}."
                    ),
                    evidence=[
                        f"advisory:{advisory}",
                        f"affected_range:{affected_range}",
                        f"pragma:{contract.pragma_version}",
                        f"version_evidence:{evidence_kind}",
                        f"line:{pragma_lineno}",
                    ],
                    why_not_suppressed=(
                        "Pattern gate satisfied."
                        if pattern_check_name is not None
                        else "Advisory applies unconditionally for matching versions."
                    ),
                )
            )

    for desc, vmin, vmax, severity, advisory, pattern_check_name in _RANGED_VULNERABILITIES:
        if not parsed.intersects(vmin, _next_patch(vmax)):
            continue
        if pattern_check_name is not None:
            check_fn = _PATTERN_CHECKS.get(pattern_check_name)
            if check_fn and not check_fn(contract):
                continue
        results.append(
            DetectorResult(
                detector_name="compiler_version_check",
                severity=severity,
                confidence=confidence,
                vulnerability_type=VulnerabilityType.COMPILER_BUG,
                title=f"{title_prefix} ({advisory})",
                description=f"{desc} {evidence_explanation}",
                line_number=pragma_lineno,
                source_snippet=pragma_text or None,
                fix_suggestion="Pin a verified compatible patched compiler and re-test before migrating.",
                why_flagged=(
                    f"Pragma version `{contract.pragma_version}` intersects affected range "
                    f"`{vmin[0]}.{vmin[1]}.{vmin[2]}..{vmax[0]}.{vmax[1]}.{vmax[2]}` "
                    f"for {advisory}."
                ),
                evidence=[
                    f"advisory:{advisory}",
                    f"affected_range:{vmin[0]}.{vmin[1]}.{vmin[2]}..{vmax[0]}.{vmax[1]}.{vmax[2]}",
                    f"pragma:{contract.pragma_version}",
                    f"version_evidence:{evidence_kind}",
                    *(
                        ["official_advisory:GHSA-5824-cm3x-3c38"]
                        if advisory == "vyper-2023-07-reentrancy"
                        else []
                    ),
                    f"line:{pragma_lineno}",
                ],
                why_not_suppressed=(
                    "Advisory range and feature gate match."
                    if pattern_check_name
                    else "Advisory range match."
                ),
            )
        )

    return results


def collapse_compiler_findings(findings: list[DetectorResult]) -> list[DetectorResult]:
    """Collapse applicable compiler advisories into one auditable exposure summary."""
    if len(findings) <= 1:
        return findings
    severity_rank = {severity: index for index, severity in enumerate(reversed(list(Severity)))}
    highest = max(findings, key=lambda item: severity_rank[item.severity])
    advisories = sorted(
        {
            evidence.split(":", 1)[1]
            for finding in findings
            for evidence in finding.evidence
            if evidence.startswith("advisory:")
        }
    )
    pragma = next(
        (
            evidence.split(":", 1)[1]
            for finding in findings
            for evidence in finding.evidence
            if evidence.startswith("pragma:")
        ),
        "unknown",
    )
    triggers: list[str] = []
    if any("reentr" in finding.description.lower() for finding in findings):
        triggers.append("nonreentrant")
    if any("dynamic arrays as mapping" in finding.description.lower() for finding in findings):
        triggers.append("dynarray_mapping")
    evidence = [f"pragma:{pragma}"]
    evidence.extend(f"advisory:{advisory}" for advisory in advisories)
    evidence.extend(f"trigger:{trigger}" for trigger in sorted(set(triggers)))
    evidence.extend(
        sorted(
            {
                item
                for finding in findings
                for item in finding.evidence
                if item.startswith(("version_evidence:", "affected_range:", "official_advisory:"))
            }
        )
    )
    evidence.append(f"applicable_advisories:{len(findings)}")
    return [
        DetectorResult(
            detector_name="compiler_version_check",
            severity=highest.severity,
            confidence=max((item.confidence for item in findings), key=list(Confidence).index),
            vulnerability_type=VulnerabilityType.COMPILER_BUG,
            title=f"Compiler exposure summary ({len(findings)} applicable advisories)",
            description=(
                f"The declared Vyper version `{pragma}` intersects {len(findings)} applicable "
                f"compiler advisories: {', '.join(advisories) or 'unversioned advisory'}. "
                "Applicability is filtered by detected language features where supported. "
                "This is source-pragma evidence, not verification of the actual compiler or deployed bytecode."
            ),
            line_number=highest.line_number,
            source_snippet=highest.source_snippet,
            fix_suggestion=(
                "Reproduce the deployed bytecode with its original compiler, review each "
                "applicable advisory, and migrate through a separately audited deployment."
            ),
            why_flagged="The pragma and detected language features match known advisories.",
            evidence=evidence,
            why_not_suppressed=("At least one advisory remained applicable after feature checks."),
        )
    ]
