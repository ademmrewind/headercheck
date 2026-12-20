"""Command-line interface."""

from __future__ import annotations

import argparse
import os
import sys
from concurrent.futures import ThreadPoolExecutor

from . import __version__
from .checks import run_all
from .grade import GRADES, at_least, grade
from .report import Result, render_json, render_markdown, render_text
from .scanner import ScanError, scan

EXIT_OK, EXIT_BELOW, EXIT_ERROR = 0, 1, 2


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="headercheck",
        description="Grade a website's HTTPS setup, TLS certificate, security headers and cookies.",
        epilog="Exit codes: 0 = OK, 1 = a site graded below --fail-under, 2 = a site could not "
        "be scanned.",
    )
    p.add_argument("targets", nargs="+", metavar="URL", help="sites to check, e.g. example.com")
    p.add_argument(
        "-f",
        "--format",
        choices=("text", "json", "markdown"),
        default="text",
        help="output format (default: text)",
    )
    p.add_argument(
        "--fail-under",
        metavar="GRADE",
        type=str.upper,
        choices=GRADES,
        help="exit with code 1 if any site grades worse than this (e.g. B)",
    )
    p.add_argument(
        "--probe",
        action="store_true",
        help="also look for leaked files such as /.git/HEAD and /.env "
        "(only on sites you own or may test)",
    )
    p.add_argument(
        "--skip",
        action="append",
        default=[],
        metavar="ID",
        help="ignore a finding by id or id prefix (repeatable), e.g. --skip csp",
    )
    p.add_argument("--timeout", type=float, default=10.0, help="seconds per request (default: 10)")
    p.add_argument("-o", "--output", metavar="FILE", help="write the report to a file")
    p.add_argument(
        "--save",
        action="append",
        default=[],
        metavar="FILE",
        help="also save a copy as .json, .md or .txt, chosen by extension (repeatable)",
    )
    p.add_argument("-v", "--verbose", action="store_true", help="also list passed checks and notes")
    p.add_argument("--no-color", action="store_true", help="disable coloured output")
    p.add_argument("--version", action="version", version=f"headercheck {__version__}")
    return p


def check_one(target: str, *, timeout: float, probe: bool, skip: list[str]) -> Result:
    try:
        s = scan(target, timeout=timeout, probe=probe)
    except ScanError as exc:
        return Result(target=target, error=str(exc))
    findings = [
        f
        for f in run_all(s)
        if not any(f.id == p or f.id.startswith(p + ".") or f.id.startswith(p + ":") for p in skip)
    ]
    return Result(target=s.target, scan=s, findings=findings, grade=grade(findings))


def _use_color(args: argparse.Namespace) -> bool:
    if args.no_color or args.output or os.environ.get("NO_COLOR"):
        return False
    if not sys.stdout.isatty():
        return False
    if sys.platform == "win32":
        os.system("")  # enables ANSI escape handling in the classic Windows console
    return True


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if hasattr(sys.stdout, "reconfigure"):
        if sys.stdout.isatty():
            sys.stdout.reconfigure(errors="replace")
        else:  # piped or redirected: write UTF-8 whatever the console code page is
            sys.stdout.reconfigure(encoding="utf-8")

    with ThreadPoolExecutor(max_workers=min(8, len(args.targets))) as pool:
        results = list(
            pool.map(
                lambda t: check_one(t, timeout=args.timeout, probe=args.probe, skip=args.skip),
                args.targets,
            )
        )

    def render(fmt: str, color: bool = False) -> str:
        if fmt == "json":
            return render_json(results) + "\n"
        if fmt == "markdown":
            return render_markdown(results)
        return render_text(results, color=color, verbose=args.verbose)

    for path in args.save:
        ext = os.path.splitext(path)[1].lower()
        fmt = {".json": "json", ".md": "markdown", ".markdown": "markdown"}.get(ext, "text")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(render(fmt))

    text = render(args.format, color=_use_color(args))

    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(text)
    else:
        sys.stdout.write(text)

    if any(r.error for r in results):
        return EXIT_ERROR
    if args.fail_under and any(
        r.grade and not at_least(r.grade.letter, args.fail_under) for r in results
    ):
        return EXIT_BELOW
    return EXIT_OK
