"""Command line interface: ``python -m logsentinel analyze <logfile>``."""

import argparse
import logging
import os
import sys
from typing import List, Optional

from logsentinel.analyzer import analyze, to_markdown
from logsentinel.detectors import Thresholds
from logsentinel.models import Severity
from logsentinel.triage import ClaudeTriage, RuleTriage, TriageError


def _build_triage(args):
    if args.no_llm:
        return RuleTriage()
    try:
        return ClaudeTriage(model=args.model, effort=args.effort)
    except ImportError:
        logging.warning("anthropic SDK not installed; using rule-based triage")
        return RuleTriage()


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="logsentinel", description="AI-assisted security log analysis")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("analyze", help="analyse a log file ('-' for stdin)")
    p.add_argument("logfile")
    p.add_argument("--type", choices=["auto", "auth", "http"], default="auto")
    p.add_argument("--format", choices=["markdown", "json"], default="markdown")
    p.add_argument("--no-llm", action="store_true", help="offline rule-based report, no API calls")
    p.add_argument("--model", default=os.getenv("LOGSENTINEL_MODEL", "claude-opus-5-5"))
    p.add_argument("--effort", choices=["low", "medium", "high", "xhigh", "max"], default="medium")
    p.add_argument("--year", type=int, help="year for syslog timestamps, which omit it (default: current)")
    p.add_argument("--brute-force-threshold", type=int, default=Thresholds.brute_force_failures)
    p.add_argument(
        "--fail-on",
        choices=[s.value for s in Severity],
        help="exit with code 2 if the overall severity reaches this level (for CI / cron alerting)",
    )
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.WARNING, format="%(levelname)s: %(message)s")

    try:
        if args.logfile == "-":
            lines = sys.stdin.readlines()
        else:
            with open(args.logfile, encoding="utf-8", errors="replace") as fh:
                lines = fh.readlines()
    except OSError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1

    thresholds = Thresholds(brute_force_failures=args.brute_force_threshold)
    try:
        result = analyze(lines, args.type, _build_triage(args), thresholds, year=args.year)
    except TriageError as e:
        logging.warning("LLM triage failed (%s); falling back to rule-based triage", e)
        result = analyze(lines, args.type, RuleTriage(), thresholds, year=args.year)
    except ValueError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1

    print(result.model_dump_json(indent=2) if args.format == "json" else to_markdown(result))

    if args.fail_on and result.report and result.report.overall_severity.rank >= Severity(args.fail_on).rank:
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
