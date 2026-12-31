#!/usr/bin/env python3
"""Convert a pinned, licensed Wycheproof snapshot into the toolkit's v1 schema.

No network or cryptographic generation is required. Unsupported source cases
are counted and described, never relabeled as passing cases.
"""
import argparse
from collections import Counter
import gzip
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "third_party/wycheproof"
OUTPUT = ROOT / "fixtures/reference"
REVISION = "cb2308fa39a7451e03405ef4796d62dc9924d82d"
UPSTREAM = "https://github.com/C2SP/wycheproof"
SOURCES = {
    "aes_gcm_test.json": {
        "sha256": "985e5ecc172e181eaf49e89508b9470dcf478002eb7e8559c707eb42dc97dfe7",
        "git_blob": "223f53cad33d78013ed635d94889836c036e1d58",
        "size": 213177,
    },
    "hkdf_sha256_test.json": {
        "sha256": "bb2b462a38b251cb52a2aede706d6d4b62b26864f4e80c95497507ddb07c5f1e",
        "git_blob": "5486a4d9d12c0b6f08c2dcc9edf10266a5ca806d",
        "size": 92505,
    },
}
LICENSE_SHA1 = "7a4a3ea2424c09fbe48d455aed1eaa94d9124835"


def git_blob_sha(data):
    return hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest()


def read_source(name, source=SOURCE):
    metadata = SOURCES[name]
    with gzip.open(source / (name + ".gz"), "rb") as handle:
        raw = handle.read(metadata["size"] + 1)
    if (len(raw) != metadata["size"] or
            hashlib.sha256(raw).hexdigest() != metadata["sha256"] or
            git_blob_sha(raw) != metadata["git_blob"]):
        raise ValueError(f"source checksum mismatch: {name}")
    return json.loads(raw)


def fingerprint(case):
    """Content identity independent of display ID and hexadecimal casing."""
    item = {k: v.lower() if isinstance(v, str) else v
            for k, v in case.items() if k != "id"}
    return json.dumps(item, sort_keys=True, separators=(",", ":"))


def existing_cases():
    return {
        fingerprint(case)
        for name in ("v1.json", "edge-cases.json")
        for case in json.loads((ROOT / "fixtures" / name).read_text())["cases"]
    }


def convert(doc, algorithm, seen):
    selected, excluded = [], []
    inspected = 0
    tc_ids = set()
    for group in doc["testGroups"]:
        for test in group["tests"]:
            inspected += 1
            tcid = test["tcId"]
            if type(tcid) is not int or tcid in tc_ids:
                raise ValueError("invalid or duplicate upstream test ID")
            tc_ids.add(tcid)
            reason = None
            if algorithm == "aes":
                if (group["keySize"], group["ivSize"], group["tagSize"]) != (256, 96, 128):
                    reason = "out-of-scope-key-nonce-or-tag-size"
                elif test["result"] not in ("valid", "invalid"):
                    reason = "ambiguous-source-expectation"
                elif tuple(len(bytes.fromhex(test[k])) for k in ("key", "iv", "tag")) != (32, 12, 16):
                    reason = "out-of-scope-actual-key-nonce-or-tag-size"
                else:
                    case = dict(id=f"wych-aes-gcm-{tcid}", algorithm="aes-256-gcm",
                                operation="roundtrip" if test["result"] == "valid" else "reject",
                                key=test["key"], nonce=test["iv"], aad=test["aad"],
                                ciphertext=test["ct"], tag=test["tag"])
                    if test["result"] == "valid":
                        case["plaintext"] = test["msg"]
            else:
                if test["result"] != "valid":
                    reason = "invalid-hkdf-not-expressible-in-v1"
                elif (not 1 <= test["size"] <= 8160 or
                      len(bytes.fromhex(test["info"])) > 1024 or
                      len(bytes.fromhex(test["okm"])) != test["size"]):
                    reason = "out-of-scope-hkdf-parameters"
                else:
                    case = dict(id=f"wych-hkdf-sha256-{tcid}", algorithm="hkdf-sha256",
                                operation="derive", ikm=test["ikm"], salt=test["salt"],
                                info=test["info"], length=test["size"], okm=test["okm"])
            if reason is None:
                identity = fingerprint(case)
                if identity in seen:
                    reason = "duplicate-case-content"
                else:
                    seen.add(identity)
                    selected.append(case)
            if reason is not None:
                excluded.append({"tcId": tcid, "reason": reason})
    if inspected != doc["numberOfTests"]:
        raise ValueError("upstream test count mismatch")
    return selected, excluded


def generate():
    if git_blob_sha((SOURCE / "LICENSE").read_bytes()) != LICENSE_SHA1:
        raise ValueError("upstream license checksum mismatch")
    seen = existing_cases()
    files, records = {}, []
    for name, algorithm, dest in (
        ("aes_gcm_test.json", "aes", "wycheproof-aes-gcm.json"),
        ("hkdf_sha256_test.json", "hkdf", "wycheproof-hkdf-sha256.json"),
    ):
        doc = read_source(name)
        expected = "AES-GCM" if algorithm == "aes" else "HKDF-SHA-256"
        if doc["algorithm"] != expected:
            raise ValueError("upstream algorithm mismatch")
        selected, excluded = convert(doc, algorithm, seen)
        files[dest] = {"schema": "pst-fixtures-v1", "cases": selected}
        records.append({
            "source": f"{UPSTREAM}/blob/{REVISION}/testvectors_v1/{name}",
            **SOURCES[name],
            "fixture": dest,
            "upstream_cases": doc["numberOfTests"],
            "included": len(selected),
            "included_by_operation": dict(Counter(c["operation"] for c in selected)),
            "excluded_by_reason": dict(Counter(e["reason"] for e in excluded)),
            "excluded": excluded,
        })
    files["manifest.json"] = {
        "schema": "pst-reference-provenance-v1",
        "upstream": UPSTREAM,
        "revision": REVISION,
        "license": "Apache-2.0",
        "license_path": "third_party/wycheproof/LICENSE",
        "sources": records,
    }
    return {name: (json.dumps(value, indent=2) + "\n").encode()
            for name, value in files.items()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    try:
        for name, content in generate().items():
            path = OUTPUT / name
            if args.check:
                if path.read_bytes() != content:
                    raise ValueError(f"reference fixture regeneration mismatch: {name}")
            else:
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(content)
        print("Reference fixture provenance and deterministic conversion verified.")
    except (OSError, ValueError, TypeError, KeyError) as err:
        parser.exit(1, f"Reference import error: {err}\n")


if __name__ == "__main__":
    main()
