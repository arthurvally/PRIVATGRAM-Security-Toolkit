#!/usr/bin/env python3
"""Run selected fixture verifiers and require identical results with no failures."""
import argparse
import json
import subprocess
import sys
from pathlib import Path

from verify import load_suite

ROOT = Path(__file__).resolve().parent
COMMANDS = {
    "python": [sys.executable, str(ROOT / "verify.py")],
    "node": ["node", str(ROOT / "verify.mjs")],
    "java": [sys.executable, str(ROOT / "verify_native.py"), "java"],
    "swift": [sys.executable, str(ROOT / "verify_native.py"), "swift"],
}


def check_report(report, ids, exit_code):
    if not isinstance(report, dict) or set(report) != {"schema", "total", "passed", "failed", "results"}:
        raise ValueError("wrong report fields")
    if report["schema"] != "pst-report-v1" or type(report["results"]) is not list:
        raise ValueError("wrong report schema")
    results = report["results"]
    if len(results) != len(ids):
        raise ValueError("wrong result count")
    for expected, item in zip(ids, results):
        if (not isinstance(item, dict) or set(item) != {"id", "pass"} or
                item["id"] != expected or type(item["pass"]) is not bool):
            raise ValueError("invalid case result")
    passed = sum(item["pass"] for item in results)
    counts = {"total": len(ids), "passed": passed, "failed": len(ids)-passed}
    if any(type(report[k]) is not int or report[k] != v for k, v in counts.items()):
        raise ValueError("inconsistent report counts")
    if exit_code != int(passed != len(ids)):
        raise ValueError("inconsistent process exit status")
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("fixture", type=Path)
    parser.add_argument("--runners", nargs="+", choices=COMMANDS, default=["python", "node"])
    parser.add_argument("--output", type=Path, help="write JSON cross-runtime report")
    args = parser.parse_args()
    if len(set(args.runners)) != len(args.runners) or len(args.runners) < 2:
        parser.error("choose at least two distinct runners")
    try:
        cases = load_suite(args.fixture)
        ids = [c["id"] for c in cases]
        reports = {}
        for name in args.runners:
            result = subprocess.run(COMMANDS[name] + [str(args.fixture), "--json"],
                                    capture_output=True, text=True, timeout=260)
            if result.returncode not in (0, 1):
                raise RuntimeError(f"{name} runner failed: {result.stderr[:2000].strip()}")
            reports[name] = check_report(json.loads(result.stdout), ids, result.returncode)
            print(f"{name}: {reports[name]['passed']}/{len(ids)} cases passed")
        baseline = reports[args.runners[0]]["results"]
        differences = [
            {"id": id_, "results": {name: report["results"][i]["pass"] for name, report in reports.items()}}
            for i, id_ in enumerate(ids)
            if any(report["results"][i]["pass"] != baseline[i]["pass"] for report in reports.values())
        ]
        for diff in differences:
            print(f"DIFF {diff['id']}: {diff['results']}")
        passed = not differences and all(report["failed"] == 0 for report in reports.values())
        if args.output:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(json.dumps({"schema": "pst-comparison-v1",
                "pass": passed, "differences": differences, "runners": reports},
                indent=2) + "\n", encoding="utf-8")
        print("All reports agree and pass." if passed else "Comparison failed.")
        return int(not passed)
    except (OSError, ValueError, TypeError, RuntimeError, RecursionError,
            subprocess.SubprocessError) as error:
        print(f"Comparison error: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
