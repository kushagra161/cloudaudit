"""cloudaudit CLI.

cloudaudit --regions ap-south-1 us-east-1 --html report.html --json report.json
cloudaudit --fix            # show safe fixes (dry run)
cloudaudit --fix --apply    # apply them
cloudaudit --fail-on HIGH   # non-zero exit for CI pipelines
"""
import argparse
import json
import sys
from pathlib import Path

import boto3

from .checks import SEVERITY_WEIGHT
from .report import to_console, to_html
from .scanner import remediate, scan


def main(argv=None):
    ap = argparse.ArgumentParser(prog="cloudaudit", description="CIS-mapped AWS security scanner")
    ap.add_argument("--profile")
    ap.add_argument("--regions", nargs="+")
    ap.add_argument("--json")
    ap.add_argument("--html")
    ap.add_argument("--fix", action="store_true", help="list safe auto-remediations")
    ap.add_argument("--apply", action="store_true", help="actually apply --fix actions")
    ap.add_argument("--fail-on", choices=list(SEVERITY_WEIGHT), help="exit 1 if a finding at this level or worse")
    args = ap.parse_args(argv)

    session = boto3.Session(profile_name=args.profile) if args.profile else boto3.Session()
    report = scan(session, args.regions)
    print(to_console(report))
    if args.json:
        Path(args.json).write_text(json.dumps(report, indent=2))
    if args.html:
        Path(args.html).write_text(to_html(report), encoding="utf-8")
        print(f"\nHTML report: {args.html}")
    if args.fix:
        print("\nRemediation:")
        for a in remediate(report, session, dry_run=not args.apply) or ["nothing auto-fixable"]:
            print("  " + a)
    if args.fail_on:
        order = list(SEVERITY_WEIGHT)
        bad = order[: order.index(args.fail_on) + 1]
        if any(f["severity"] in bad for f in report["findings"]):
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
