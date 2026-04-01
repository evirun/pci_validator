#!/usr/bin/env python3
"""
pci-validator — PCI DSS v4.0 Requirement 1 Segmentation Validation Tool
========================================================================
Validates AWS Security Group configurations against PCI DSS v4.0 Requirement 1.
Detects direct and indirect (transitive) segmentation violations and produces
audit-ready CLI and HTML output.

Usage
-----
  python main.py                            # Rich CLI summary
  python main.py --html report.html         # + self-contained HTML report
  python main.py --redact-ips --html out.html   # CIDR-redacted output
  python main.py --fail-on-high             # exit 1 if HIGH violations exist
  python main.py --score-only               # print score and exit (CI)
  python main.py --max-hops 4               # deeper transitive analysis
  python main.py --verbose                  # debug logging
"""
from __future__ import annotations

import argparse
import json
import logging
import sys
from pathlib import Path

from pci_validator.loaders   import load_security_groups, load_justifications
from pci_validator.validator import PCISegmentationValidator, InputValidationError
from pci_validator.reporter  import print_cli_report, generate_html_report


def _configure_logging(verbose: bool) -> None:
    logging.basicConfig(
        level=logging.DEBUG if verbose else logging.WARNING,
        format="%(levelname)s [%(name)s] %(message)s",
    )


def _parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(
        prog="pci-validator",
        description="PCI DSS v4.0 Req 1 — Network Segmentation Validator",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
examples:
  python main.py
  python main.py --html report.html
  python main.py --redact-ips --html redacted_report.html
  python main.py --sg custom.json --jtf custom_jtf.json --html out.html
  python main.py --score-only --fail-on-high     # CI gate
  python main.py --max-hops 4                    # deeper transitive analysis
  python main.py --rules data/rules_config.json  # custom rule config
""",
    )
    p.add_argument(
        "--sg", default="data/security_groups.json", metavar="FILE",
        help="AWS Security Groups JSON (default: data/security_groups.json)",
    )
    p.add_argument(
        "--jtf", default="data/justifications.json", metavar="FILE",
        help="Justification register JSON (default: data/justifications.json)",
    )
    p.add_argument(
        "--rules", default="data/rules_config.json", metavar="FILE",
        help="Rule engine config JSON (default: data/rules_config.json)",
    )
    p.add_argument(
        "--html", nargs="?", const="report.html", metavar="FILE",
        help="Write self-contained HTML report (default filename: report.html)",
    )
    p.add_argument(
        "--redact-ips", action="store_true",
        help="Replace CIDR/IP strings with <redacted-cidr> in all output",
    )
    p.add_argument(
        "--max-hops", type=int, default=3, metavar="N",
        help="BFS depth cap for transitive path analysis (default: 3)",
    )
    p.add_argument(
        "--score-only", action="store_true",
        help="Print the segmentation score to stdout and exit",
    )
    p.add_argument(
        "--fail-on-high", action="store_true",
        help="Exit with code 1 when HIGH NON_COMPLIANT violations are detected",
    )
    p.add_argument(
        "--verbose", "-v", action="store_true",
        help="Enable debug logging",
    )
    return p.parse_args()


def main() -> None:
    args = _parse_args()
    _configure_logging(args.verbose)

    # ── Load inputs ───────────────────────────────────────────────────────────
    sg_path  = Path(args.sg)
    jtf_path = Path(args.jtf)
    if not sg_path.exists():
        sys.exit(f"[ERROR] Security groups file not found: {sg_path}")
    if not jtf_path.exists():
        sys.exit(f"[ERROR] Justifications file not found: {jtf_path}")

    try:
        security_groups = load_security_groups(sg_path)
        justifications  = load_justifications(jtf_path)
    except json.JSONDecodeError as exc:
        sys.exit(f"[ERROR] Failed to parse input file: {exc}")

    # ── Validate ──────────────────────────────────────────────────────────────
    try:
        validator = PCISegmentationValidator(
            justifications    = justifications,
            rules_config_path = args.rules,
            redact_ips        = args.redact_ips,
            max_hops          = args.max_hops,
        )
        result = validator.validate(security_groups)
    except InputValidationError as exc:
        sys.exit(f"[ERROR] Input schema validation failed:\n  {exc}")
    except FileNotFoundError as exc:
        sys.exit(f"[ERROR] {exc}")

    # ── Score-only mode (CI) ──────────────────────────────────────────────────
    if args.score_only:
        try:
            print(result.segmentation_score)
            sys.exit(1 if (args.fail_on_high and result.high_nc_count > 0) else 0)
        except AttributeError as exc:
            sys.exit(f"[ERROR] Validation result is missing expected fields: {exc}")

    # ── Full CLI report ───────────────────────────────────────────────────────
    print_cli_report(result)

    # ── HTML report ───────────────────────────────────────────────────────────
    if args.html:
        try:
            out = generate_html_report(result, args.html)
            print(f"\n[+] HTML report written → {out}")
        except OSError as exc:
            sys.exit(f"[ERROR] Failed to write HTML report: {exc}")

    # ── CI gate ───────────────────────────────────────────────────────────────
    if args.fail_on_high and result.high_nc_count > 0:
        sys.exit(1)


if __name__ == "__main__":
    main()
