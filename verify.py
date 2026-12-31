#!/usr/bin/env python3
"""Validate public synthetic cryptographic interoperability fixtures."""
import argparse
import json
import re
import sys
from pathlib import Path

from cryptography.exceptions import InvalidTag, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

MAX_FILE = 1024 * 1024
COMMON = {"id", "algorithm", "operation"}
GCM = COMMON | {"key", "nonce", "aad", "ciphertext", "tag", "plaintext"}
HKDF_FIELDS = COMMON | {"ikm", "salt", "info", "length", "okm"}
ID_PATTERN = re.compile(r"[a-z0-9][a-z0-9_-]{0,79}\Z")
HEX_PATTERN = re.compile(r"(?:[0-9a-fA-F]{2})*\Z")


def require_fields(obj, keys):
    if not isinstance(obj, dict) or set(obj) != keys:
        raise ValueError(f"expected exactly fields {sorted(keys)}")


def hex_bytes(value, name, size=None):
    if not isinstance(value, str) or not HEX_PATTERN.fullmatch(value):
        raise ValueError(f"{name}: expected even-length hexadecimal string")
    result = bytes.fromhex(value)
    if size is not None and len(result) != size:
        raise ValueError(f"{name}: expected {size} bytes")
    return result


def validate_case(case):
    if not isinstance(case, dict):
        raise ValueError("case must be an object")
    name = case.get("id")
    if not isinstance(name, str) or not ID_PATTERN.fullmatch(name):
        raise ValueError("invalid case id")
    if case.get("algorithm") == "aes-256-gcm":
        op = case.get("operation")
        if op not in ("roundtrip", "reject"):
            raise ValueError("unsupported AES-GCM operation")
        require_fields(case, GCM if op == "roundtrip" else GCM - {"plaintext"})
        hex_bytes(case["key"], "key", 32)
        hex_bytes(case["nonce"], "nonce", 12)
        hex_bytes(case["tag"], "tag", 16)
        for key in ("aad", "ciphertext"):
            hex_bytes(case[key], key)
        if op == "roundtrip":
            hex_bytes(case["plaintext"], "plaintext")
    elif case.get("algorithm") == "hkdf-sha256":
        require_fields(case, HKDF_FIELDS)
        if case["operation"] != "derive":
            raise ValueError("unsupported HKDF operation")
        n = case["length"]
        if type(n) not in (int, float) or not 1 <= n <= 8160 or n != int(n):
            raise ValueError("length must be an integer 1..8160")
        for key in ("ikm", "salt", "info"):
            hex_bytes(case[key], key)
        if len(hex_bytes(case["info"], "info")) > 1024:
            raise ValueError("info exceeds 1024 bytes")
        hex_bytes(case["okm"], "okm", int(n))
    else:
        raise ValueError("unsupported algorithm")


def unique_object(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON object member")
        obj[key] = value
    return obj


def reject_constant(value):
    raise ValueError("non-JSON numeric constant")


def load_suite(path):
    with Path(path).open("rb") as handle:
        raw = handle.read(MAX_FILE + 1)
    if len(raw) > MAX_FILE:
        raise ValueError("fixture exceeds 1 MiB")
    doc = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object,
                     parse_constant=reject_constant)
    require_fields(doc, {"schema", "cases"})
    if doc["schema"] != "pst-fixtures-v1":
        raise ValueError("unsupported schema")
    if not isinstance(doc["cases"], list) or not 1 <= len(doc["cases"]) <= 1000:
        raise ValueError("expected 1..1000 cases")
    ids = set()
    for case in doc["cases"]:
        validate_case(case)
        if case["id"] in ids:
            raise ValueError(f"duplicate case id: {case['id']}")
        ids.add(case["id"])
    return doc["cases"]


def verify_case(c):
    """Return True only if the selected computation matches the fixture."""
    if c["algorithm"] == "hkdf-sha256":
        actual = HKDF(algorithm=hashes.SHA256(), length=int(c["length"]),
                      salt=bytes.fromhex(c["salt"]), info=bytes.fromhex(c["info"])
                      ).derive(bytes.fromhex(c["ikm"]))
        return actual == bytes.fromhex(c["okm"])
    get = lambda k: bytes.fromhex(c[k])
    aes = AESGCM(get("key"))
    combined = get("ciphertext") + get("tag")
    if c["operation"] == "reject":
        try:
            aes.decrypt(get("nonce"), combined, get("aad"))
        except InvalidTag:
            return True
        return False
    encrypted = aes.encrypt(get("nonce"), get("plaintext"), get("aad"))
    if encrypted != combined:
        return False
    try:
        return aes.decrypt(get("nonce"), combined, get("aad")) == get("plaintext")
    except InvalidTag:
        return False


def verify(path):
    return verify_cases(load_suite(path))


def verify_cases(cases):
    results = [{"id": c["id"], "pass": verify_case(c)} for c in cases]
    failed = sum(not r["pass"] for r in results)
    return {"schema": "pst-report-v1", "total": len(results),
            "passed": len(results) - failed, "failed": failed, "results": results}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("fixture", type=Path)
    parser.add_argument("--json", action="store_true", help="machine-readable report")
    args = parser.parse_args()
    try:
        cases = load_suite(args.fixture)
    except (OSError, ValueError, TypeError, RecursionError) as error:
        print(f"Invalid fixture: {error}", file=sys.stderr)
        return 2
    try:
        report = verify_cases(cases)
    except (UnsupportedAlgorithm, OSError, RuntimeError, ValueError, TypeError) as error:
        print(f"Backend error: {error}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(report, separators=(",", ":")))
    else:
        for result in report["results"]:
            print(f"{'PASS' if result['pass'] else 'FAIL'} {result['id']}")
        print(f"{report['passed']}/{report['total']} cases passed")
    return int(report["failed"] > 0)


if __name__ == "__main__":
    sys.exit(main())
