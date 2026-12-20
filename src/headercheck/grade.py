"""Turn findings into a 0-100 score and a letter grade."""

from __future__ import annotations

from dataclasses import dataclass

from .checks import Finding

GRADES = ("A+", "A", "B", "C", "D", "F")
_THRESHOLDS = (("A", 90), ("B", 80), ("C", 70), ("D", 60))


@dataclass(frozen=True)
class Grade:
    score: int
    letter: str
    capped: bool = False


def grade(findings: list[Finding]) -> Grade:
    score = max(0, 100 - sum(f.penalty for f in findings))
    if any(f.severity == "critical" for f in findings):
        return Grade(score, "F", capped=True)
    if score >= 95 and not any(f.severity in ("low", "medium", "high") for f in findings):
        return Grade(score, "A+")
    for letter, minimum in _THRESHOLDS:
        if score >= minimum:
            return Grade(score, letter)
    return Grade(score, "F")


def at_least(letter: str, minimum: str) -> bool:
    """True if `letter` is as good as `minimum` or better."""
    return GRADES.index(letter) <= GRADES.index(minimum)
