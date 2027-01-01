# PRIVATGRAM Security Toolkit

![Illustration of four runtime test inputs feeding a shared verifier and result reports](docs/assets/community-testing-banner.jpg)

[![Interoperability CI](https://github.com/arthurvally/PRIVATGRAM-Security-Toolkit/actions/workflows/ci.yml/badge.svg)](https://github.com/arthurvally/PRIVATGRAM-Security-Toolkit/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**Find cryptographic interoperability regressions and review Android privacy declarations.**

A small, portable fixture suite for developers building secure cross-platform
applications. Run the same synthetic AES-256-GCM and HKDF-SHA-256 vectors across
different runtime APIs and compare structured results. Useful for catching
differences in byte encoding, authentication tags, AAD or key derivation.

[Download latest stable release](https://github.com/arthurvally/PRIVATGRAM-Security-Toolkit/releases/latest) · [Try it and share independent test results](https://github.com/arthurvally/PRIVATGRAM-Security-Toolkit/issues/4) · [Integration example](examples/ci-workflow.yml)

| Runner | Crypto API | Environment |
|---|---|---|
| Python | cryptography | Python 3.11+ |
| Node.js | native crypto | Node 22+ |
| Java | JCA AES-GCM / HmacSHA256 | JDK 17+ (CI uses 21) |
| Swift | Apple CryptoKit | macOS with Swift compiler |

Java and Swift adapters perform their own primitive computations; they share
the Python strict JSON gateway. Python and Node parse JSON independently.
Native desktop adapters are reference tools; mobile companion apps exercise platform APIs.
Some runners can use the same underlying crypto provider.

## Mobile companion apps

Run all 292 public fixtures **inside** Android (JCA) and iOS (CryptoKit).
The standalone apps run offline and export portable per-case JSON with
platform/provider metadata. The release gate includes Android API 29 and
35 emulators and an iPhone simulator. Download the tested Android debug APK
from the release; iOS requires building the Xcode project with your own team
for a physical iPhone. See [mobile setup, report validation and physical-device
testing](mobile/README.md). Physical-device results remain independently
reported; emulators/simulators do not prove real-phone compatibility.

## Android Mobile App Inspector (v0.5.0)

A separate local static APK inventory: verified signer fingerprints, declared permissions,
limited SDK indicators and offline HTML/JSON review reports. No app execution,
store download, behavioral verdict, publisher identity verification or certification.
Use trusted Android SDK tools on Linux, macOS and Windows; see [Inspector usage and limits](docs/MOBILE_INSPECTOR.md).
The Android debug APK release asset remains the crypto test companion, not an Inspector app.

## Quick start

Install Python's dependency in a virtual environment. Node has no external
npm dependencies. These commands reproducibly check the released version:

```sh
git clone https://github.com/arthurvally/PRIVATGRAM-Security-Toolkit.git
cd PRIVATGRAM-Security-Toolkit
git checkout v0.5.0
python -m venv .venv
# Linux/macOS: source .venv/bin/activate
# Windows PowerShell: .venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python compare.py fixtures/v1.json
python compare.py fixtures/edge-cases.json --output reports/edge.json
python compare.py fixtures/reference/wycheproof-aes-gcm.json
python compare.py fixtures/reference/wycheproof-hkdf-sha256.json
```

Expected results: 12 baseline, 132 generated edge, 66 independent AES-GCM and
82 independent HKDF cases pass per runner (292 total).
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
- `fixtures/reference/wycheproof-aes-gcm.json`: 66 independent AES-GCM cases
  (39 known-answer roundtrips, 27 expected rejections).
- `fixtures/reference/wycheproof-hkdf-sha256.json`: 82 independent HKDF known-answer
  cases. One duplicate and three unsupported invalid-output cases excluded.
- `python tools/import_wycheproof.py --check`: verify pinned upstream bytes and
  deterministic adaptation. The [manifest](fixtures/reference/manifest.json)
  accounts for every upstream case and includes source URLs, revision and hashes.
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
- uses: arthurvally/PRIVATGRAM-Security-Toolkit@v0.4.0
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

The release workflow requires six Python/Node configurations, JDK, macOS
Swift/CryptoKit, composite Action integration, a dependency audit, Android
API 29 and 35 emulator jobs and an iPhone simulator job. All
external Actions are pinned to commit SHAs. A standalone Windows smoke workflow checks Python/Node and input integrity on PRs; publication on main requires the same reusable Windows job. Separate required Inspector jobs on Linux, macOS and Windows examine the exact tested Android APK using the genuine SDK and reject a tampered copy. The direct runtime dependency is
version-pinned; dependency resolution is not a full platform-specific hash
lock. The audit checks resolved Python runtime packages against the advisory
service (with no ignored findings); it does not scan every OS, bundled
OpenSSL, JDK, Swift or Node runtime component. Reports include resolved
dependency versions and audit JSON. Dependabot opens weekly update PRs.
Check the [Actions tab](https://github.com/arthurvally/PRIVATGRAM-Security-Toolkit/actions)
for actual run status and downloadable comparison reports.

## Scope and roadmap

This is an early-stage interoperability testing tool, **not** a messaging
application, implementation of a proprietary protocol, production encryption
library, security audit or comprehensive test suite. It does not establish physical mobile device compatibility, external adoption or production security.

Package distribution and one-command installation remain planned; the new Inspector roadmap also covers iOS privacy report import and local reports. If you reproduce the current suite on your environment,
please share pass/fail results or setup blockers in [community testing #4](https://github.com/arthurvally/PRIVATGRAM-Security-Toolkit/issues/4).
See [ROADMAP.md](ROADMAP.md) and
[CONTRIBUTING.md](CONTRIBUTING.md). Feedback and reproducible use cases are welcome.

## References and license

- [RFC 5869: HKDF](https://www.rfc-editor.org/rfc/rfc5869)
- [NIST SP 800-38D: GCM](https://csrc.nist.gov/pubs/sp/800/38/d/final)
- [Project Wycheproof](https://github.com/C2SP/wycheproof) — independently sourced subset
  bundled under Apache-2.0; see [provenance and scope](third_party/wycheproof/README.md).

Original toolkit code: MIT — see [LICENSE](LICENSE). Wycheproof upstream
data and adapted fixtures: Apache-2.0 — see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
These licenses do not apply to any separately maintained software.
