# PRIVATGRAM Security Toolkit

![Illustration of four runtime test inputs feeding a shared verifier and result reports](docs/assets/community-testing-banner.jpg)

[![Interoperability CI](https://github.com/arthurvally/PRIVATGRAM-Security-Toolkit/actions/workflows/ci.yml/badge.svg)](https://github.com/arthurvally/PRIVATGRAM-Security-Toolkit/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**Find cryptographic interoperability regressions before they reach your app.**

A small, portable fixture suite for developers building secure cross-platform
applications. Run the same synthetic AES-256-GCM and HKDF-SHA-256 vectors across
different runtime APIs and compare structured results. Useful for catching
differences in byte encoding, authentication tags, AAD or key derivation.

[Download v0.2.1](https://github.com/arthurvally/PRIVATGRAM-Security-Toolkit/releases/tag/v0.2.1) · [Try it and share independent test results](https://github.com/arthurvally/PRIVATGRAM-Security-Toolkit/issues/4) · [Integration example](examples/ci-workflow.yml)

| Runner | Crypto API | Environment |
|---|---|---|
| Python | cryptography | Python 3.11+ |
| Node.js | native crypto | Node 22+ |
| Java | JCA AES-GCM / HmacSHA256 | JDK 17+ (CI uses 21) |
| Swift | Apple CryptoKit | macOS with Swift compiler (v0.2.0 verified) |

Java and Swift adapters perform their own primitive computations; they share
the Python strict JSON gateway. Python and Node parse JSON independently.
Swift's macOS reference runner passed all 144 vectors and 32 regression tests
on the exact v0.2.0 release commit. The v0.2.1 patch passed all 144 vectors
and 36 regression tests in [macOS CI before merge](https://github.com/arthurvally/PRIVATGRAM-Security-Toolkit/actions/runs/53012842044).
Native adapters are reference tools; Android and iOS device integration is
not yet established. Some runners can use the same underlying crypto provider.

## Quick start

Install Python's dependency in a virtual environment. Node has no external
npm dependencies. These commands reproducibly check the released version:

```sh
git clone https://github.com/arthurvally/PRIVATGRAM-Security-Toolkit.git
cd PRIVATGRAM-Security-Toolkit
git checkout v0.2.1
python -m venv .venv
# Linux/macOS: source .venv/bin/activate
# Windows PowerShell: .venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python compare.py fixtures/v1.json
python compare.py fixtures/edge-cases.json --output reports/edge.json
```

Expected results: 12 baseline cases and 132 generated edge cases pass per runner.
The comparison returns failure if any case fails or runtimes disagree.
Add other installed runtime backends:

```sh
python compare.py fixtures/edge-cases.json --runners python node java
# macOS with Xcode command line tools / Swift:
python compare.py fixtures/edge-cases.json --runners python node swift
```

Individual machine-readable reports use the original CLI contract:

```sh
python verify.py fixtures/v1.json --json
node verify.mjs fixtures/v1.json --json
python verify_native.py java fixtures/v1.json --json
python verify_native.py swift fixtures/v1.json --json
```

Exit codes: **0** all cases pass; **1** mismatch, unexpected authentication
success or report disagreement; **2** invalid fixture, usage or backend error.
Reports cannot overwrite the input fixture, including through a hard link or
symlink. Output reports are replaced atomically.

## Fixtures and reproducibility

- `fixtures/v1.json`: 12 original known-output and tampering examples,
  including RFC 5869 Appendix A.1.
- `fixtures/edge-cases.json`: 132 reproducible synthetic examples:
  24 AES-GCM positives (payload lengths 0, 1, 15, 16, 17, 31, 32, 257;
  AAD lengths 0, 1, 33), 96 single-field authentication mutations and 12 HKDF
  cases covering empty inputs, output/block boundaries, long HMAC salt
  and maximum 8160-byte output.
- `python tools/generate_fixtures.py --check`: independently regenerate the
  committed corpus with Python cryptography and compare bytes. Generated
  expectations are cross-checked with Node and the native adapters; they are
  not an exhaustive third-party cryptographic test corpus.
- All fixture parsers reject duplicate JSON object members, unknown fields,
  invalid lengths, malformed hex, duplicate IDs and oversized files.

See [fixture format](FIXTURE_FORMAT.md) for custom fixtures and report schema.
Follow the [reproducible walkthrough](docs/INTEROPERABILITY_WALKTHROUGH.md)
to see an intentional mismatch fail and integrate the checks into CI.

**Never supply production keys, customer data, live user messages or real
service details.** Included keys and nonces are deterministic public values for
isolated tests only. Do not reuse them for live encryption.

## Add to your CI

Copy the [example workflow](examples/ci-workflow.yml) to your repository,
point it at a custom synthetic fixture and use the composite Action:

```yaml
- uses: arthurvally/PRIVATGRAM-Security-Toolkit@v0.2.1
  with:
    fixture: tests/crypto-fixtures.json
```

This version reference requires the published release tag. The Action supports
Linux/macOS with GitHub-hosted Python/Node setup; the repository tests its
integration on Linux. See [integration examples](examples/README.md).

## Validation

```sh
python -m unittest discover -s tests -v
PST_TEST_NATIVE=java python -m unittest discover -s tests -v
# On macOS: PST_TEST_NATIVE=swift python -m unittest discover -s tests -v
```

The v0.2.0 release workflow requires all six Python/Node configurations,
the JDK job, and the integration example to pass before publishing. Swift
preview has a [separate macOS workflow](https://github.com/arthurvally/PRIVATGRAM-Security-Toolkit/actions/workflows/swift-preview.yml);
it passed on the v0.2.0 release commit, after the release was published.
The current release gate does not require macOS; device validation is still pending.
Check the [Actions tab](https://github.com/arthurvally/PRIVATGRAM-Security-Toolkit/actions)
for actual run status and downloadable comparison reports.

## Scope and roadmap

This is an early-stage interoperability testing tool, **not** a messaging
application, implementation of a proprietary protocol, production encryption
library, security audit or comprehensive test suite. It does not establish real
mobile device compatibility, external adoption or production security.

The next milestone is independent reference fixtures and CI hardening, followed
by Android and iOS integrations and package distribution. If you reproduce the current suite on your environment,
please share pass/fail results or setup blockers in [community testing #4](https://github.com/arthurvally/PRIVATGRAM-Security-Toolkit/issues/4).
See [ROADMAP.md](ROADMAP.md) and
[CONTRIBUTING.md](CONTRIBUTING.md). Feedback and reproducible use cases are welcome.

## References and license

- [RFC 5869: HKDF](https://www.rfc-editor.org/rfc/rfc5869)
- [NIST SP 800-38D: GCM](https://csrc.nist.gov/pubs/sp/800/38/d/final)
- [Project Wycheproof](https://github.com/C2SP/wycheproof) — complementary
  comprehensive cryptographic library test vectors; no Wycheproof data bundled.

MIT — see [LICENSE](LICENSE). The license applies to this public toolkit only,
not to any separately maintained software.
