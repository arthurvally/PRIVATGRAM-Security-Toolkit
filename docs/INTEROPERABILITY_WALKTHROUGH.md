# Reproduce a cryptographic interoperability check

This walkthrough demonstrates how to verify **synthetic** byte-level fixtures, how an actual mismatch is reported, and how to run the same check in CI. It uses the published v0.3.0 release, not a private protocol or production key.

## 1. Run the reference fixture suites

With Python 3.11+ and Node.js 22+ installed, run:

```sh
git clone https://github.com/arthurvally/PRIVATGRAM-Security-Toolkit.git
cd PRIVATGRAM-Security-Toolkit
git checkout v0.3.0
python -m venv .venv
# Linux/macOS:
source .venv/bin/activate
python -m pip install -r requirements.txt
python compare.py fixtures/v1.json
python compare.py fixtures/edge-cases.json --output reports/edge.json
```

On Windows PowerShell, activate the environment with `.venv\Scripts\Activate.ps1` instead of `source`. The Python/Node comparison works without any device SDK. The reference outputs for the extended suite are:

```text
python: 132/132 cases passed
node: 132/132 cases passed
All reports agree and pass.
```

The baseline contains 12 vectors; the edge suite contains 132. In v0.3.0, also run
`python compare.py fixtures/reference/wycheproof-aes-gcm.json` (66 cases) and
`python compare.py fixtures/reference/wycheproof-hkdf-sha256.json` (82 cases).
The independent expectations and exclusions are recorded in
[the provenance manifest](../fixtures/reference/manifest.json). The additional
Java/JCA and Swift/CryptoKit runners perform independent crypto operations
via a shared Python JSON gateway. See [CI runs](https://github.com/arthurvally/PRIVATGRAM-Security-Toolkit/actions)
for actual job and report status.

## 2. Prove the comparison detects a mismatch

A passing comparison is only useful if it also fails when an expected value is wrong. Save a separate synthetic fixture from the baseline; the following macOS/Linux command changes the first expected tag without touching the original corpus.

```sh
python - <<'PY'
import json
from pathlib import Path
doc = json.loads(Path("fixtures/v1.json").read_text())
doc["cases"][0]["tag"] = "00" * 16
Path("reports").mkdir(exist_ok=True)
Path("reports/mismatch.json").write_text(json.dumps(doc))
PY
python compare.py reports/mismatch.json --output reports/mismatch-result.json
```

Expected: each runner reports 11/12 passing, the comparator exits with code 1, and the JSON result has `"pass": false`. Even though both runners agree, the expected cryptographic result was wrong. This is a correctness failure, not an invalid input error. A fixture with a malformed tag length, duplicated JSON object key, or unsupported schema fails validation (exit code 2).

The same distinction matters for negative AES-GCM cases: a valid-length changed tag must be rejected by authenticated decryption. A parser failure or a missing crypto provider is not a successful negative test.

## 3. Compare other platform APIs

```sh
# With JDK 17+:
python compare.py fixtures/edge-cases.json --runners python node java
# On macOS with the Swift compiler and CryptoKit:
python compare.py fixtures/edge-cases.json --runners python node swift
```

Each successful runner reports the same ordered case IDs and booleans. These reference checks do not establish compatibility on Android or iOS devices; real device/provider reproducibility is the next step.

## 4. Embed the check in your own CI

Use the versioned composite Action in your repository. For a complete workflow see [examples/ci-workflow.yml](../examples/ci-workflow.yml). Supply your own synthetic fixture format (see [FIXTURE_FORMAT.md](../FIXTURE_FORMAT.md)):

```yaml
- id: crypto-tests
  uses: arthurvally/PRIVATGRAM-Security-Toolkit@v0.3.0
  with:
    fixture: tests/crypto-fixtures.json
```

The action checks Python and Node in the caller's CI. You can upload the resulting report using its `report` output. Never include live keys, customer records or production message data in fixtures or artifacts.

## 5. Report an independent reproduction

[Community testing issue #4](https://github.com/arthurvally/PRIVATGRAM-Security-Toolkit/issues/4) accepts pass results, failures and installation blockers. Include OS and version, runtime versions, release commit, command and synthetic reproduction. Device testing is open in [Android #2](https://github.com/arthurvally/PRIVATGRAM-Security-Toolkit/issues/2) and [iOS #3](https://github.com/arthurvally/PRIVATGRAM-Security-Toolkit/issues/3).

This project complements broader cryptographic test corpora. It is not an exhaustive security audit, production encryption library or proof of application security. All sample values are public test material.
