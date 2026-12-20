"""Output formats: coloured text, JSON and Markdown."""

from __future__ import annotations

import json
from dataclasses import dataclass, field

from . import __version__
from .checks import Finding
from .grade import Grade
from .scanner import Scan


@dataclass
class Result:
    target: str
    scan: Scan | None = None
    findings: list[Finding] = field(default_factory=list)
    grade: Grade | None = None
    error: str | None = None

    @property
    def issues(self) -> list[Finding]:
        found = [f for f in self.findings if f.severity != "pass"]
        return sorted(found, key=lambda f: (-f.rank, -f.penalty))

    @property
    def passes(self) -> list[Finding]:
        return [f for f in self.findings if f.severity == "pass"]


# --------------------------------------------------------------------------- text

_COLORS = {
    "critical": "\033[1;97;41m",
    "high": "\033[1;91m",
    "medium": "\033[93m",
    "low": "\033[96m",
    "info": "\033[90m",
    "pass": "\033[92m",
    "A+": "\033[1;92m",
    "A": "\033[1;92m",
    "B": "\033[1;32m",
    "C": "\033[1;93m",
    "D": "\033[1;33m",
    "F": "\033[1;91m",
    "dim": "\033[90m",
    "bold": "\033[1m",
}
_RESET = "\033[0m"


def _summary_lines(result: Result) -> list[tuple[str, str]]:
    scan = result.scan
    assert scan is not None
    rows = []
    hops = len(scan.chain) - 1
    final = scan.final.url
    if final != scan.target or hops:
        rows.append(("Final URL", f"{final}  ({hops} redirect{'s' if hops != 1 else ''})"))
    tls = scan.final.tls
    if tls is not None:
        parts = [tls.version or "TLS"]
        if tls.cipher:
            parts.append(tls.cipher)
        if not tls.verified:
            parts.append("certificate NOT trusted")
        elif tls.not_after:
            parts.append(f"expires {tls.not_after:%Y-%m-%d}")
        if tls.issuer:
            parts.append(tls.issuer)
        rows.append(("TLS", ", ".join(parts)))
    server = scan.final.get("server")
    if server:
        rows.append(("Server", server))
    return rows


def _plural(n: int, word: str) -> str:
    return f"{n} {word}{'' if n == 1 else 's'}"


def render_text(results: list[Result], *, color: bool, verbose: bool) -> str:
    def c(key: str, text: str) -> str:
        return f"{_COLORS[key]}{text}{_RESET}" if color else text

    blocks = []
    for result in results:
        lines = []
        if result.error or result.grade is None:
            lines.append(f"{c('bold', result.target)}  {c('F', 'ERROR')}  {result.error}")
            blocks.append("\n".join(lines))
            continue

        g = result.grade
        letter = c(g.letter, f"Grade {g.letter}")
        lines.append(f"{c('bold', result.target)}  {letter}  {c('dim', f'({g.score}/100)')}")
        for label, value in _summary_lines(result):
            lines.append(f"  {c('dim', f'{label:<10}')} {value}")
        lines.append("")

        issues = [f for f in result.issues if verbose or f.severity != "info"]
        for f in issues:
            tag = c(f.severity, f"{f.severity.upper():<8}")
            penalty = c("dim", f"  -{f.penalty}") if f.penalty else ""
            lines.append(f"  {tag} {f.title}{penalty}")
            if f.detail:
                lines.append(f"           {c('dim', f.detail)}")
            if f.fix:
                lines.append(f"           {c('dim', 'fix:')} {f.fix}")
        hidden = len(result.issues) - len(issues)

        if verbose:
            for f in result.passes:
                lines.append(f"  {c('pass', 'OK      ')} {f.title}")
        else:
            notes = []
            if result.passes:
                notes.append(_plural(len(result.passes), "check") + " passed")
            if hidden:
                notes.append(_plural(hidden, "informational note"))
            if notes:
                lines.append(c("dim", f"  {' and '.join(notes)} (use -v to list them)"))
        if not issues and not verbose:
            lines.insert(-1, f"  {c('pass', 'No problems found.')}")
        blocks.append("\n".join(lines))
    return "\n\n".join(blocks) + "\n"


# --------------------------------------------------------------------------- JSON


def _finding_dict(f: Finding) -> dict:
    return {
        "id": f.id,
        "category": f.category,
        "severity": f.severity,
        "title": f.title,
        "detail": f.detail,
        "fix": f.fix,
        "penalty": f.penalty,
    }


def render_json(results: list[Result]) -> str:
    out = []
    for r in results:
        item: dict = {"target": r.target}
        if r.error or r.grade is None or r.scan is None:
            item["error"] = r.error
        else:
            tls = r.scan.final.tls
            item.update(
                {
                    "grade": r.grade.letter,
                    "score": r.grade.score,
                    "final_url": r.scan.final.url,
                    "status": r.scan.final.status,
                    "redirects": [resp.url for resp in r.scan.chain[:-1]],
                    "tls": None
                    if tls is None
                    else {
                        "version": tls.version,
                        "cipher": tls.cipher,
                        "trusted": tls.verified,
                        "expires": tls.not_after.isoformat() if tls.not_after else None,
                        "issuer": tls.issuer,
                    },
                    "findings": [_finding_dict(f) for f in r.issues + r.passes],
                }
            )
        out.append(item)
    return json.dumps({"tool": "headercheck", "version": __version__, "results": out}, indent=2)


# --------------------------------------------------------------------------- Markdown

_ICONS = {
    "critical": "🛑",
    "high": "🔴",
    "medium": "🟠",
    "low": "🟡",
    "info": "ℹ️",
    "pass": "✅",
}


def _md(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


def render_markdown(results: list[Result]) -> str:
    lines = [
        "## headercheck",
        "",
        "| Target | Grade | Score | Issues |",
        "| --- | --- | --- | --- |",
    ]
    for r in results:
        if r.error or r.grade is None:
            lines.append(f"| {_md(r.target)} | ❌ error | – | {_md(r.error or '')} |")
        else:
            counted = [f for f in r.issues if f.severity != "info"]
            lines.append(
                f"| {_md(r.target)} | **{r.grade.letter}** | {r.grade.score} | {len(counted)} |"
            )
    for r in results:
        if r.error or r.grade is None:
            continue
        lines += ["", f"### {r.target} — {r.grade.letter} ({r.grade.score}/100)", ""]
        if not r.issues:
            lines.append("No problems found.")
            continue
        lines += ["| | Finding | Fix |", "| --- | --- | --- |"]
        for f in r.issues:
            title = _md(f.title) + (f"<br><sub>{_md(f.detail)}</sub>" if f.detail else "")
            lines.append(f"| {_ICONS[f.severity]} | {title} | {_md(f.fix)} |")
    return "\n".join(lines) + "\n"
