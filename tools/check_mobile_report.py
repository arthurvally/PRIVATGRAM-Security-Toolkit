#!/usr/bin/env python3
"""Validate mobile report provenance, complete ordered IDs and reference agreement."""
import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from tools.prepare_mobile import build_inputs
from verify import unique_object, reject_constant, verify_case

FIELDS = {"schema", "version", "fixture_sha256", "platform", "environment",
          "os_version", "provider", "total", "passed", "failed", "errors", "results"}


def check_report(report, platform=None, environment=None, api_level=None):
    if not isinstance(report, dict):
        raise ValueError("report must be an object")
    cases, _, manifest = build_inputs()
    required = FIELDS | ({"api_level"} if report.get("platform") == "android" else set())
    if set(report) != required or report.get("schema") != "pst-mobile-report-v1":
        raise ValueError("unexpected report schema or fields")
    if report["platform"] not in ("android", "ios") or (platform and report["platform"] != platform):
        raise ValueError("platform mismatch")
    allowed = {"android": {"emulator", "device-reported"}, "ios": {"simulator", "device-reported"}}
    if report["environment"] not in allowed[report["platform"]] or (environment and report["environment"] != environment):
        raise ValueError("environment mismatch")
    if report["platform"] == "android" and (type(report["api_level"]) is not int or report["api_level"] < 26):
        raise ValueError("invalid Android API level")
    if api_level is not None and (report["platform"] != "android" or report.get("api_level") != api_level):
        raise ValueError("Android API level mismatch")
    if report["provider"] == "provider initialization failed":
        raise ValueError("provider initialization failed")
    for field in ("os_version", "provider"):
        if not isinstance(report[field], str) or not 0 < len(report[field]) <= 256:
            raise ValueError(f"invalid {field}")
    if report["version"] != manifest["version"] or report["fixture_sha256"] != manifest["fixture_sha256"]:
        raise ValueError("version or corpus hash mismatch")
    if type(report["total"]) is not int or report["total"] != len(cases):
        raise ValueError("wrong total")
    results = report["results"]
    if not isinstance(results, list) or len(results) != len(cases):
        raise ValueError("missing or extra case results")
    counts = {"pass": 0, "fail": 0, "error": 0}
    for case, result in zip(cases, results):
        if (not isinstance(result, dict) or set(result) != {"id", "status"} or
                result["id"] != case["id"] or result["status"] not in counts):
            raise ValueError("invalid, missing, or reordered mobile case")
        counts[result["status"]] += 1
        # Independently recompute the reference expectation on the host.
        if not verify_case(case):
            raise ValueError(f"reference computation failed: {case['id']}")
    for key, status in (("passed", "pass"), ("failed", "fail"), ("errors", "error")):
        if type(report[key]) is not int or report[key] != counts[status]:
            raise ValueError(f"inconsistent {key}")
    if counts["fail"] or counts["error"]:
        raise ValueError(f"mobile mismatches: {counts['fail']}; backend errors: {counts['error']}")
    return len(cases)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path)
    parser.add_argument("--platform", choices=["android", "ios"])
    parser.add_argument("--environment", choices=["emulator", "simulator", "device-reported"])
    parser.add_argument("--api-level", type=int)
    args = parser.parse_args()
    try:
        with args.report.open("rb") as handle:
            raw = handle.read(1024*1024+1)
        if len(raw) > 1024*1024:
            raise ValueError("report exceeds 1 MiB")
        report = json.loads(raw, object_pairs_hook=unique_object, parse_constant=reject_constant)
        n = check_report(report, args.platform, args.environment, args.api_level)
        print(f"{report['platform']} ({report['environment']}): {n}/{n} cases agree with Python reference")
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError) as exc:
        parser.exit(1, f"Mobile report rejected: {exc}\n")


if __name__ == "__main__":
    main()
