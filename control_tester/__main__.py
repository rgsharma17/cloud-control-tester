"""Test a folder of AWS evidence and write an audit report."""
import argparse
import json
import sys
from datetime import date
from pathlib import Path

from .checks import Evidence, EvidenceError
from .evaluate import FAIL, NOT_TESTED, evaluate, load_exceptions
from .report import render

CONTROLS = Path(__file__).resolve().parent.parent / "controls.json"


def main(argv=None):
    parser = argparse.ArgumentParser(prog="control_tester", description=__doc__)
    parser.add_argument("evidence", help="folder created by collect_evidence.sh")
    parser.add_argument("--exceptions", help="JSON register of approved exceptions")
    parser.add_argument("--as-of", type=date.fromisoformat, metavar="YYYY-MM-DD",
                        help="date for ages and exception expiry (default: collection date)")
    parser.add_argument("--output", help="write the report here instead of the screen")
    args = parser.parse_args(argv)

    evidence = Evidence(args.evidence)
    try:
        scope = evidence.json("scope.json")
        as_of = args.as_of or date.fromisoformat(scope["collected_at"][:10])
        exceptions = load_exceptions(args.exceptions) if args.exceptions else {}
        controls = json.loads(CONTROLS.read_text(encoding="utf-8"))
        results = evaluate(controls, evidence, as_of, exceptions)
        report = render(results, scope, as_of, evidence.hashes)
        if args.output:
            Path(args.output).write_text(report, encoding="utf-8")
        else:
            print(report, end="")
    except (EvidenceError, OSError, ValueError, KeyError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2

    statuses = {r["status"] for r in results}
    for r in results:
        print(f"{r['status']:<16}{r['control']['id']}  {r['control']['title']}", file=sys.stderr)
    return 1 if FAIL in statuses else 2 if NOT_TESTED in statuses else 0


if __name__ == "__main__":
    sys.exit(main())
