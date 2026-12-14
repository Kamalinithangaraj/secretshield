

"""Combined SecretShield scanner.

Runs the custom scanner and Gitleaks, then merges duplicate findings.
"""

from dataclasses import replace
from pathlib import Path

from .scanner import Finding, scan_path
from .gitleaks_engine import GitleaksError, scan_with_gitleaks


RISK_ORDER = {"low": 1, "medium": 2, "high": 3}
CONFIDENCE_ORDER = {"low": 1, "medium": 2, "high": 3}


def _identity(item: Finding) -> tuple:
    """Identify duplicate findings across both scanning engines."""
    file_key = Path(item.file).as_posix().casefold()
    kind = item.secret_type.lower()

    if kind == "private_key" or (
        kind.startswith("gitleaks_") and "private-key" in kind
    ):
        return (file_key, item.line, "private_key")

    return (file_key, item.line, item.masked_value)


def merge_findings(
    custom: list[Finding],
    gitleaks: list[Finding],
) -> list[Finding]:
    """Merge duplicates without losing stronger risk or confidence."""
    merged = list(custom)
    index: dict[tuple, int] = {}

    for position, item in enumerate(merged):
        index.setdefault(_identity(item), position)

    for item in gitleaks:
        key = _identity(item)

        if key not in index:
            index[key] = len(merged)
            merged.append(item)
            continue

        position = index[key]
        existing = merged[position]

        existing_risk = RISK_ORDER.get(existing.risk.lower(), 0)
        incoming_risk = RISK_ORDER.get(item.risk.lower(), 0)

        existing_confidence = CONFIDENCE_ORDER.get(
            existing.confidence.lower(), 0
        )
        incoming_confidence = CONFIDENCE_ORDER.get(
            item.confidence.lower(), 0
        )

        highest_risk = (
            item.risk if incoming_risk > existing_risk else existing.risk
        )

        highest_confidence = (
            item.confidence
            if incoming_confidence > existing_confidence
            else existing.confidence
        )

        if (
            highest_risk != existing.risk
            or highest_confidence != existing.confidence
        ):
            merged[position] = replace(
                existing,
                risk=highest_risk,
                confidence=highest_confidence,
            )

    return merged


def scan_project(path: str | Path) -> tuple[list[Finding], list[str]]:
    """Run both engines and return findings plus any engine warnings."""
    target = Path(path).expanduser().resolve()
    findings = scan_path(target)
    warnings: list[str] = []

    try:
        gitleaks_findings = scan_with_gitleaks(target)
    except GitleaksError:
        warnings.append(
            "Gitleaks could not complete. Results contain custom-scanner findings only."
        )
        return findings, warnings

    return merge_findings(findings, gitleaks_findings), warnings
