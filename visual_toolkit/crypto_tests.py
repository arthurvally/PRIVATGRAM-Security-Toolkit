"""Adapters for the repository's public classical and PQC tests, not a new
cryptography implementation. No custom fixture, secret, or command inputs.
"""
from contextlib import redirect_stdout
import hashlib
import html
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys

from .bundle import root, external_runtime

ROOT = root()
SUITES = {
    "baseline": ("fixtures/v1.json", 12, "45ab6a5a2f25cbec2a7ae0e46fa038da0155c0893e2f6da1db10756128315e36"),
    "edge": ("fixtures/edge-cases.json", 132, "c31c2c5ce5b092c1bbc8c7714dfe7de02cbc503cc34c03b90ffccefd412da849"),
    "wycheproof_aes": ("fixtures/reference/wycheproof-aes-gcm.json", 66, "a72c667541a7d3e6ea1c7b4f81400660e5967a0d0942df786edb8addafc3d44d"),
    "wycheproof_hkdf": ("fixtures/reference/wycheproof-hkdf-sha256.json", 82, "2e06deff114caaedf4ed331bac75da8281104e0d6bfbc13184646cba26a930cd"),
}
BACKENDS = ("python", "node", "java", "swift")
NIST_MANIFEST_SHA256 = "336189a88575dba6d9279eaa127c1a2afd0732b911ed8ef4857ba0d3c896eb31"
NIST_REV = "3adf0837732eab0f801b387692b2db2166687208"
NIST_CASES = (
    ("ML-DSA-44", 1, 1, "verify"), ("ML-DSA-44", 1, 2, "verify"),
    ("ML-KEM-1024", 6, 96, "decapsulate"), ("ML-KEM-1024", 6, 97, "decapsulate"),
    ("ML-KEM-512", 4, 76, "decapsulate"), ("ML-KEM-512", 4, 77, "decapsulate"),
    ("ML-KEM-768", 5, 86, "decapsulate"), ("ML-KEM-768", 5, 87, "decapsulate"),
    ("SLH-DSA-SHA2-128f", 1, 1, "verify"), ("SLH-DSA-SHA2-128f", 1, 2, "verify"),
)
GENERATED = tuple((n, "generated-roundtrip-and-implicit-rejection") for n in
                  ("ml-kem-512", "ml-kem-768", "ml-kem-1024")) + tuple(
    (n, "generated-sign-verify-and-negative") for n in ("ml-dsa-44", "ml-dsa-65", "ml-dsa-87", "slh-dsa-sha2-128f"))
INTEROP = tuple((n, "bidirectional_encap_decap") for n in ("MLKEM768PrivateKey", "MLKEM1024PrivateKey")) + tuple(
    (n, "bidirectional_sign_verify") for n in ("MLDSA44PrivateKey", "MLDSA65PrivateKey", "MLDSA87PrivateKey"))


def checked_options(module, options):
    if not isinstance(options, dict) or set(options) != {"suite", "runtimes"}:
        raise ValueError("invalid test selection")
    suite, runtimes = options["suite"], options["runtimes"]
    if not isinstance(runtimes, dict) or not set(runtimes) <= {"node", "java", "swift"}:
        raise ValueError("invalid runtime selection")
    if module == "pqc":
        if suite != "all" or set(runtimes) != {"node"}:
            raise ValueError("PQC needs explicit Node.js")
    elif module != "crypto" or not isinstance(suite, str) or suite not in ("all", *SUITES):
        raise ValueError("unknown suite")
    normalized = {}
    for key, value in runtimes.items():
        if not isinstance(value, (Path, str)):
            raise ValueError("invalid runtime path")
        path = Path(value)
        name = "swiftc" if key == "swift" else key
        if (not path.is_absolute() or path.name.lower() != name + (".exe" if os.name == "nt" else "")
                or not path.is_file() or not os.access(path, os.X_OK)
                or (key == "swift" and sys.platform != "darwin")):
            raise ValueError("missing or unsupported trusted runtime")
        normalized[key] = str(path)
    return {"suite": suite, "runtimes": normalized}


def run_tool(command, timeout=120, allow_mismatch=False):
    """Fixed trusted commands only; keep raw stdout/stderr out of logs."""
    from inspector.android import bounded_process
    # bounded_process uses the same minimal worker environment; no shell.
    with external_runtime():
        code, output = bounded_process([str(arg) for arg in command], Path.cwd(), dict(os.environ), timeout=timeout)
    if code not in ((0, 1) if allow_mismatch else (0,)):
        raise ValueError("runtime execution failed")
    return code, output


def version_metadata(runtimes):
    import cryptography
    from cryptography.hazmat.backends.openssl.backend import backend
    versions = {"python": {"runtime": sys.version.split()[0], "library": cryptography.__version__,
                           "provider": backend.openssl_version_text()}}
    for key, path in runtimes.items():
        if key == "node":
            _, output = run_tool([path, "-p", "JSON.stringify({runtime:process.version,provider:process.versions.openssl})"], 15)
            data = json.loads(output)
            if not isinstance(data, dict) or set(data) != {"runtime", "provider"}:
                raise ValueError("invalid Node version")
            versions[key] = data
        else:
            _, output = run_tool([path, "--version"], 15)
            versions[key] = {"runtime": "\n".join(output.splitlines()).strip()[:512]}
    return versions


def classical(options, work):
    from compare import check_report
    from verify import load_suite, verify_cases
    from verify_native import run_backend
    from .reports import read_regular
    runtimes = options["runtimes"]
    backends = [b for b in BACKENDS if b == "python" or b in runtimes]
    versions = version_metadata(runtimes)
    groups = []
    for key in SUITES if options["suite"] == "all" else (options["suite"],):
        relative, count, digest = SUITES[key]
        raw = read_regular(ROOT / relative, 1024 * 1024)
        if hashlib.sha256(raw).hexdigest() != digest:
            raise ValueError("bundled classical fixture digest mismatch")
        snapshot = work / (key + ".json")
        snapshot.write_bytes(raw)
        cases = load_suite(snapshot)
        if len(cases) != count:
            raise ValueError("unexpected bundled suite count")
        ids = [c["id"] for c in cases]
        result = verify_cases(cases)
        reports = {"python": check_report(result, ids, int(result["failed"] > 0))}
        for name in backends[1:]:
            if name == "node":
                code, output = run_tool([runtimes[name], ROOT / "verify.mjs", snapshot, "--json"], allow_mismatch=True)
                reports[name] = check_report(json.loads(output), ids, code)
            else:
                with external_runtime():
                    result = run_backend(cases, name, executable=runtimes[name])
                reports[name] = check_report(result, ids, int(result["failed"] > 0))
        groups.append({"id": key, "sha256": hashlib.sha256(raw).hexdigest(),
                       "cases": [{k: c[k] for k in ("id", "algorithm", "operation")} for c in cases],
                       "reports": reports})
    report = {"schema": "pst-visual-classical-v1", "suite": options["suite"], "backends": backends,
              "versions": versions, "suites": groups, "certification": "not_assessed",
              "implementation_independence": "not_established"}
    report.update(classical_counts(report))
    return validate_classical(report)


def classical_counts(report):
    groups, backends = report["suites"], report["backends"]
    cases = sum(len(g["cases"]) for g in groups)
    passed = sum(r["pass"] for g in groups for b in backends for r in g["reports"][b]["results"])
    disagreements = sum(len({g["reports"][b]["results"][i]["pass"] for b in backends}) > 1
                        for g in groups for i in range(len(g["cases"])))
    return {"case_count": cases, "execution_count": cases * len(backends), "passed": passed,
            "failed": cases * len(backends) - passed, "disagreements": disagreements}


def pqc(options):
    from tools.check_pqc_sources import checked
    from tools import pqc_interop
    node = options["runtimes"]["node"]
    versions = version_metadata({"node": node})
    m = re.fullmatch(r"v24\.(\d+)\.\d+", versions["node"]["runtime"])
    if not m or int(m.group(1)) < 8:
        raise ValueError("PQC requires Node.js 24.8+ within the 24 series")
    from .reports import read_regular
    if hashlib.sha256(read_regular(ROOT / "fixtures/pqc/manifest.json", 1024 * 1024)).hexdigest() != NIST_MANIFEST_SHA256:
        raise ValueError("bundled PQC manifest digest mismatch")
    source_cases = checked()
    code, output = run_tool([node, ROOT / "tools/pqc_vectors.mjs"], allow_mismatch=True)
    vectors = json.loads(output)
    buffer = io.StringIO()
    with external_runtime(), redirect_stdout(buffer):
        interop_code = pqc_interop.main(node=node)
    interop = json.loads(buffer.getvalue())
    report = {"schema": "pst-visual-pqc-v1", "source_cases": source_cases,
              "vectors": vectors, "interop": interop, "versions": versions,
              "total": len(vectors["results"]) + len(interop["results"]),
              "passed": vectors["passed"] + sum(r["pass"] for r in interop["results"]),
              "certification": "not_assessed", "implementation_independence": "not_established"}
    report["failed"] = report["total"] - report["passed"]
    validate_pqc(report)
    if code != int(vectors["passed"] != vectors["total"]) or interop_code != int(not all(r["pass"] for r in interop["results"])):
        raise ValueError("inconsistent PQC exit status")
    return report


def _match(obj, keys):
    if not isinstance(obj, dict) or set(obj) != set(keys):
        raise ValueError("invalid test report fields")


def _string(value):
    return isinstance(value, str) and 0 < len(value) <= 512 and all(ord(c) >= 32 or c in "\n\t" for c in value)


def _counts(report, counts):
    if any(type(report.get(k)) is not int or report[k] != value for k, value in counts.items()):
        raise ValueError("inconsistent test counts")


def _versions(versions, backends):
    _match(versions, backends)
    for key, value in versions.items():
        _match(value, {"python": ("runtime", "library", "provider"), "node": ("runtime", "provider")}.get(key, ("runtime",)))
        if not all(_string(v) for v in value.values()):
            raise ValueError("invalid runtime metadata")


def validate_classical(report):
    _match(report, ("schema", "suite", "backends", "versions", "suites", "certification",
                    "implementation_independence", "case_count", "execution_count", "passed", "failed", "disagreements"))
    if report["schema"] != "pst-visual-classical-v1" or report["certification"] != "not_assessed" or report["implementation_independence"] != "not_established":
        raise ValueError("invalid classical report")
    backends = report["backends"]
    if (not isinstance(backends, list) or not backends or backends[0] != "python"
            or backends != [b for b in BACKENDS if b in backends]):
        raise ValueError("invalid backends")
    _versions(report["versions"], backends)
    suite = report["suite"]
    if not isinstance(suite, str) or suite not in ("all", *SUITES):
        raise ValueError("invalid suite")
    expected = list(SUITES) if suite == "all" else [suite]
    groups = report["suites"]
    if not isinstance(groups, list) or len(groups) != len(expected):
        raise ValueError("invalid suite groups")
    for key, group in zip(expected, groups):
        _match(group, ("id", "sha256", "cases", "reports"))
        if group["id"] != key or group["sha256"] != SUITES[key][2]:
            raise ValueError("invalid suite digest")
        cases = group["cases"]
        if not isinstance(cases, list) or len(cases) != SUITES[key][1]:
            raise ValueError("invalid case count")
        ids = []
        for case in cases:
            _match(case, ("id", "algorithm", "operation"))
            if not isinstance(case["id"], str) or not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,79}", case["id"]):
                raise ValueError("invalid test ID")
            if (case["algorithm"], case["operation"]) not in (("aes-256-gcm", "roundtrip"), ("aes-256-gcm", "reject"), ("hkdf-sha256", "derive")):
                raise ValueError("invalid operation")
            ids.append(case["id"])
        if len(set(ids)) != len(ids):
            raise ValueError("duplicate test ID")
        _match(group["reports"], backends)
        for raw in group["reports"].values():
            _match(raw, ("schema", "total", "passed", "failed", "results"))
            results = raw["results"]
            if raw["schema"] != "pst-report-v1" or not isinstance(results, list) or len(results) != len(ids):
                raise ValueError("invalid core report")
            for identifier, row in zip(ids, results):
                _match(row, ("id", "pass"))
                if row["id"] != identifier or type(row["pass"]) is not bool:
                    raise ValueError("invalid test result")
            passed = sum(r["pass"] for r in results)
            _counts(raw, {"total": len(ids), "passed": passed, "failed": len(ids)-passed})
    _counts(report, classical_counts(report))
    return report


def validate_pqc(report):
    _match(report, ("schema", "source_cases", "vectors", "interop", "versions", "total", "passed", "failed",
                    "certification", "implementation_independence"))
    if report["schema"] != "pst-visual-pqc-v1" or report["certification"] != "not_assessed" or report["implementation_independence"] != "not_established":
        raise ValueError("invalid PQC report")
    _counts(report, {"source_cases": 10})
    _versions(report["versions"], ("python", "node"))
    v, i = report["vectors"], report["interop"]
    _match(v, ("schema", "sourceRevision", "node", "openssl", "results", "passed", "total", "notAssessed", "certification", "implementationIndependence"))
    _match(i, ("schema", "python", "python_provider", "node", "node_provider", "implementation_independence", "results"))
    if (v["schema"] != "pst-pqc-result-v1" or v["sourceRevision"] != NIST_REV or v["certification"] != "not_assessed"
            or v["implementationIndependence"] != "not_established" or i["schema"] != "pst-pqc-interop-v1"
            or i["implementation_independence"] != "not_established"
            or v["notAssessed"] != ["hybrid_protocol_vectors", "all_parameter_sets_and_modes", "physical_devices"]
            or not all(_string(x) for x in (v["node"], v["openssl"], i["python"], i["python_provider"], i["node"], i["node_provider"]))):
        raise ValueError("invalid PQC metadata")
    if (v["node"] != i["node"] or v["node"] != report["versions"]["node"]["runtime"]
            or v["openssl"] != i["node_provider"] or v["openssl"] != report["versions"]["node"]["provider"]
            or i["python"] != report["versions"]["python"]["runtime"] or i["python_provider"] != report["versions"]["python"]["provider"]):
        raise ValueError("inconsistent provider metadata")
    if not isinstance(v["results"], list) or len(v["results"]) != 17 or not isinstance(i["results"], list) or len(i["results"]) != 5:
        raise ValueError("invalid PQC result count")
    for row, expected in zip(v["results"][:10], NIST_CASES):
        _match(row, ("parameterSet", "tgId", "tcId", "operation", "status"))
        if (row["parameterSet"], row["tgId"], row["tcId"], row["operation"]) != expected or type(row["tgId"]) is not int or type(row["tcId"]) is not int or row["status"] not in ("pass", "mismatch"):
            raise ValueError("invalid NIST result")
    for row, expected in zip(v["results"][10:], GENERATED):
        _match(row, ("parameterSet", "operation", "status"))
        if (row["parameterSet"], row["operation"]) != expected or row["status"] not in ("pass", "mismatch"):
            raise ValueError("invalid generated result")
    for row, expected in zip(i["results"], INTEROP):
        _match(row, ("algorithm", "operation", "pass"))
        if (row["algorithm"], row["operation"]) != expected or type(row["pass"]) is not bool:
            raise ValueError("invalid interop result")
    passed = sum(r["status"] == "pass" for r in v["results"])
    _counts(v, {"total": 17, "passed": passed})
    passed += sum(r["pass"] for r in i["results"])
    _counts(report, {"total": 22, "passed": passed, "failed": 22-passed})
    return report


def html_report(data):
    # JSON contains only case metadata, booleans and runtime versions, never key material.
    return ('<!doctype html><html lang="en"><meta charset="utf-8">'
            '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'">'
            '<title>PRIVATGRAM test report</title><style>body{font:16px system-ui;margin:2rem}pre{white-space:pre-wrap;overflow-wrap:anywhere}</style>'
            '<h1>PRIVATGRAM interoperability tests</h1><p>Selected public tests only; not a security certification.</p>'
            '<p>Passed: ' + str(data["passed"]) + ' / ' + str(data.get("execution_count", data.get("total"))) +
            '</p><p>Failed: ' + str(data["failed"]) + '</p><pre>' +
            html.escape(json.dumps(data, indent=2, ensure_ascii=True)) + '</pre></html>\n')
