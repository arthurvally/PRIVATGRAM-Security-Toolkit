# PRIVATGRAM Security Toolkit

<p align="center"><img src="docs/assets/pst-banner-v0.9.png" alt="PRIVATGRAM Security Toolkit — cryptographic interoperability and evidence-based inspection" width="100%"></p>

[![Release](https://img.shields.io/github/v/release/arthurvally/PRIVATGRAM-Security-Toolkit?label=release)](https://github.com/arthurvally/PRIVATGRAM-Security-Toolkit/releases/latest)
[![Interoperability CI](https://github.com/arthurvally/PRIVATGRAM-Security-Toolkit/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/arthurvally/PRIVATGRAM-Security-Toolkit/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Core fixtures: 292](https://img.shields.io/badge/core%20fixtures-292-0E7490.svg)](#fixtures-and-reproducibility)
[![Inspector hosts](https://img.shields.io/badge/inspector%20hosts-Linux%20%7C%20macOS%20%7C%20Windows-334155.svg)](#capabilities)

**Reproduce cryptographic interoperability tests and review local security evidence.**

An open-source developer toolkit for cross-runtime cryptographic fixtures, limited static inspection of Android and desktop applications, and offline aggregation of explicitly supplied behavioral events.

[Release v0.9.0](https://github.com/arthurvally/PRIVATGRAM-Security-Toolkit/releases/tag/v0.9.0) · [Quick start](#quick-start) · [Download Android companion](#mobile-companion-apps) · [Documentation](#documentation) · [Community testing](https://github.com/arthurvally/PRIVATGRAM-Security-Toolkit/issues/4)

> **v0.9.0 — Behavioral Security Inspector.** Offline normalized event analysis now reports destination-port counts, lexical DNS telemetry hints, resource categories and process activity (schema v2). JSON and standalone escaped HTML output; no live monitoring. [Release notes](release-notes/v0.9.0.md).

## Capabilities

| Module | What it actually does | Environment / guide |
|---|---|---|
| Classical interoperability | AES-256-GCM and HKDF-SHA-256; 292 public fixtures; structured comparison | Python, Node.js, Java, Swift · [Walkthrough](docs/INTEROPERABILITY_WALKTHROUGH.md) |
| Mobile companions | Run the same 292 fixtures using Android JCA and iOS CryptoKit; export per-case JSON | Android API 26+, iOS 16+ · [Mobile guide](mobile/README.md) |
| Android Inspector + Crypto Intelligence | Local standalone APK signature verification, manifest declarations, limited SDK and DEX crypto identifier inventory, SHA-256 and JSON/HTML reports | Linux, macOS, Windows with trusted Android SDK · [Guide](docs/MOBILE_INSPECTOR.md) |
| Post-quantum interoperability | Selected NIST ACVP cases for ML-KEM, ML-DSA, SLH-DSA, plus generated and Python/Node checks | Desktop Python 3.12 and Node.js 24.8+ within 24.x · [Guide](docs/PQC_TESTING.md) |
| Desktop Inspector | Bounded PE, ELF and Mach-O metadata inventory, selected library/API indicators, SHA-256 and JSON/HTML | Linux, macOS, Windows · [Guide](docs/DESKTOP_INSPECTOR.md) |
| Behavioral Inspector | Aggregate caller-supplied DNS, connection, resource and process event metadata; report schema v2 | Python 3.11+; Linux, macOS, Windows · [Guide](docs/BEHAVIORAL_INSPECTOR.md) |

**These are separate tools, not a single live-monitoring application.** Findings and identifiers are review evidence, not detections or security verdicts.

## Interfaces and platform coverage

The mobile companions provide native interfaces for running classical tests and sharing a JSON report. The Android activity and iOS SwiftUI view do not include the static or behavioral inspectors.

![Source-based illustrations of the Android and iOS companion interfaces](docs/assets/pst-mobile-ui.png)

*Illustrations based on the released [Android activity](mobile/android/app/src/main/java/org/privatgram/toolkit/MainActivity.java) and [iOS SwiftUI view](mobile/ios/App/PSTMobileApp.swift); not screenshots from actual devices. The colors and device frames are illustrative.*

Windows, Linux and macOS run the inspectors through a command-line interface. Static desktop and Android inspection produce standalone HTML and JSON reports; Behavioral Inspector can emit an HTML report as well. **There is no unified native desktop GUI in v0.9.0.**

![Illustrative excerpts of desktop inspector reports for PE, ELF and Mach-O synthetic fixtures](docs/assets/pst-desktop-reports.png)

*Illustrative excerpts of actual reports generated with the released parser and renderer on synthetic repository test fixtures; not screenshots of a native desktop app and not analysis of real third-party applications.*

Open the complete, unmodified HTML examples (download and open locally if GitHub displays source):

- [Windows PE fixture report](docs/assets/examples/windows-pe-report.html)
- [Linux ELF fixture report](docs/assets/examples/linux-elf-report.html)
- [macOS Mach-O fixture report](docs/assets/examples/macos-mach-o-report.html)
- [Behavioral Inspector synthetic-event report](docs/assets/examples/behavioral-report.html)

The desktop reports share the same renderer on all three hosts; the examples demonstrate file formats, not separate graphical desktop applications. [Desktop guide](docs/DESKTOP_INSPECTOR.md) · [Behavioral guide](docs/BEHAVIORAL_INSPECTOR.md).

## Architecture

![Six separate processing paths with local inputs and reports](docs/assets/pst-architecture.svg)

Java and Swift adapters perform their own primitive computations but share the Python strict JSON gateway; Python and Node parse JSON independently. Some runtimes can share an underlying cryptographic provider. Mobile and PQC tests are separate: mobile companions currently run classical fixtures only.

## Quick start

Use Python 3.11+ and Node.js 22+ (CI tests Node 22 and 24). Optional desktop adapters: JDK 17+ (CI uses 21) and macOS with Swift compiler/CryptoKit.

```sh
git clone https://github.com/arthurvally/PRIVATGRAM-Security-Toolkit.git
cd PRIVATGRAM-Security-Toolkit
git checkout v0.9.0
python -m venv .venv
# Linux/macOS: source .venv/bin/activate
# Windows PowerShell: .venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python compare.py fixtures/v1.json
python compare.py fixtures/edge-cases.json --output reports/edge.json
python compare.py fixtures/reference/wycheproof-aes-gcm.json
python compare.py fixtures/reference/wycheproof-hkdf-sha256.json
```

Expected: 12 baseline + 132 edge + 66 Wycheproof AES-GCM + 82 Wycheproof HKDF = **292 cases per runner**. The comparison fails if a case fails or runners disagree.

```sh
python compare.py fixtures/edge-cases.json --runners python node java
# macOS with Swift:
python compare.py fixtures/edge-cases.json --runners python node swift
```

Individual machine-readable reports:
```sh
python verify.py fixtures/v1.json --json
node verify.mjs fixtures/v1.json --json
python verify_native.py java fixtures/v1.json --json
python verify_native.py swift fixtures/v1.json --json
```

Exit codes for classical verification: **0** pass; **1** mismatch, unexpected authentication success or report disagreement; **2** invalid fixture, usage or backend error. Output reports cannot overwrite the input fixture, including through hard links or symlinks, and are replaced atomically.

## Behavioral Security Inspector

![Behavioral input validation, aggregation and report flow](docs/assets/pst-behavioral.svg)

Save this synthetic example as `events.json` (only use data you are authorized to analyze):

```json
[
  {"kind": "dns", "domain": "telemetry.example"},
  {"kind": "connect", "ip": "192.0.2.1", "port": 443},
  {"kind": "file_access", "resource": "contacts"},
  {"kind": "process_start", "background": true}
]
```

```sh
python behavioral_inspector.py events.json
python behavioral_inspector.py events.json --format html > behavioral-report.html
python -m unittest -v test_behavioral_inspector
```

Input is bounded to 2,000,000 bytes and 10,000 events. Output schema v2 contains event counts, global/non-global connection scope, resource counts, destination ports, lexical DNS hints, background/foreground/unknown process counts, and limitations. Raw domains, IP addresses, paths and payloads are not emitted. Aggregate reports can still be sensitive.

No event collection, packet capture, instrumentation, payload inspection, event authenticity verification or proof of tracking/exfiltration. An empty report does not establish absence of activity. [Input schema and interpretation](docs/BEHAVIORAL_INSPECTOR.md).

## Static application inspection

### Android APK

Use Python 3.11+ and trusted Android SDK command-line and build tools with their supported JDK. In a disposable, unprivileged offline environment:

```sh
python -m inspector ./my-authorized-app.apk \
  --apkanalyzer "$ANDROID_HOME/cmdline-tools/latest/bin/apkanalyzer" \
  --apksigner "$ANDROID_HOME/build-tools/35.0.0/apksigner" \
  --output-dir ./my-local-report
```

Choose a new report directory. For Windows PowerShell and SDK path setup, see the [Android Inspector guide](docs/MOBILE_INSPECTOR.md). The scanner verifies APK signatures (not publisher identity), inventories manifest fields and selected identifiers; it does not execute apps, support split APK bundles, prove actual data collection or verify active PQC protection. Defense-in-depth limits are not a sandbox.

### Desktop binaries

```sh
python -m inspector.desktop_cli path/to/application.exe --output-dir desktop-report
```

Provide a local PE executable, ELF executable/library or Mach-O executable/library. The tool does not launch the target or automatically enumerate installed software. JSON and HTML report selected declarations with offsets, not execution or publisher verification. [Desktop coverage and limits](docs/DESKTOP_INSPECTOR.md).

## Post-quantum interoperability

Requires Python 3.12, pinned requirements and Node.js 24.8+ within 24.x:

```sh
python -m pip install -r requirements.txt
python tools/check_pqc_sources.py
node tools/pqc_vectors.mjs
python tools/pqc_interop.py
python -m unittest discover -s tests -p test_pqc_corpus.py -v
```

| Test set | Cases |
|---|---:|
| Selected NIST ACVP decapsulation / pure signature verification | 10 |
| Generated Node.js roundtrip / negative checks | 7 |
| Bidirectional Python/Node checks | 5 |

These are separate from the 292 classical fixtures. The tests use existing runtime APIs, not an independent implementation or complete ACVP validation. Mobile PQC and hybrid protocol tests are not implemented. [Parameter sets, provenance and limitations](docs/PQC_TESTING.md).

## Mobile companion apps

The apps run the 292 classical fixtures offline on the actual platform crypto APIs and export per-case JSON with provider and environment metadata. They do not read personal messages, contacts, accounts or network traffic.

| Platform | Availability | Automated release coverage |
|---|---|---|
| Android | Debug test APK (API 26+) | API 29 and 35 emulators |
| iOS | Source project (iOS 16+); build in Xcode | iPhone simulator |

**Android v0.9.0:** [Download debug APK](https://github.com/arthurvally/PRIVATGRAM-Security-Toolkit/releases/download/v0.9.0/PST-Mobile-Android-v0.9.0-debug.apk) · [SHA-256 file](https://github.com/arthurvally/PRIVATGRAM-Security-Toolkit/releases/download/v0.9.0/PST-Mobile-Android-v0.9.0-debug.apk.sha256)

APK SHA-256 (GitHub release asset digest):
```text
2ca6fe34c4096255bd0fed1fe162a9f5f15eff73bd22b735f362a34cc2a2a6f6
```

Download both files to the same directory, then verify before installing:
```sh
# Linux
sha256sum -c PST-Mobile-Android-v0.9.0-debug.apk.sha256
# macOS
shasum -a 256 -c PST-Mobile-Android-v0.9.0-debug.apk.sha256
```
```powershell
Get-FileHash .\PST-Mobile-Android-v0.9.0-debug.apk -Algorithm SHA256
# Compare Hash with the published value above.
```

The APK is the **cryptographic test companion**, not the Android Inspector or behavioral collector. It is debug-signed, not a production or Play Store release. On Android open PST Mobile Tests, run 292 tests and share the JSON report. For iOS, physical devices, build instructions and report validation, see the [mobile guide](mobile/README.md). No signed IPA or physical-device compatibility claim.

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

Copy the [example workflow](examples/ci-workflow.yml) and point it to your synthetic fixture. Use the published version (the example file itself may contain an older tag):

```yaml
- uses: arthurvally/PRIVATGRAM-Security-Toolkit@v0.9.0
  with:
    fixture: tests/crypto-fixtures.json
```

The composite Action runs Python and Node classical fixtures, using Python 3.12 and Node 24. Linux integration is tested by repository CI; Linux/macOS runners are supported. [Integration examples](examples/README.md).

## Validation and release

![Release validation lanes and publication gate](docs/assets/pst-validation.svg)

The v0.9.0 main-branch [workflow run 53247222835](https://github.com/arthurvally/PRIVATGRAM-Security-Toolkit/actions/runs/53247222835) completed with 27 successful jobs, including publication. The gate requires six Python/Node configurations, Java, Swift, Action integration, dependency audit, mobile tests, Windows smoke, and Android/PQC/desktop/behavioral jobs on Linux, macOS and Windows. Check [current CI](https://github.com/arthurvally/PRIVATGRAM-Security-Toolkit/actions) for later runs.

```sh
python -m unittest discover -s tests -v
python -m unittest -v test_behavioral_inspector
PST_TEST_NATIVE=java python -m unittest discover -s tests -v
# macOS: PST_TEST_NATIVE=swift python -m unittest discover -s tests -v
```

SDK smoke inspects the same tested Android APK and rejects a tampered copy. Desktop smoke inspects known host binaries. External Actions are pinned to commit SHAs; the direct Python runtime dependency is version-pinned, not a full platform-specific hash lock. Advisory audit covers resolved Python packages, not every OS, bundled OpenSSL or language runtime. Dependabot opens weekly update PRs.

## Project milestones

| Version | Milestone |
|---|---|
| v0.4.0 | Android/iOS classical interoperability companions |
| v0.5.0 | Android static APK Inspector |
| v0.6.0 | Crypto Intelligence / DEX identifier inventory |
| v0.7.0 | Post-quantum interoperability |
| v0.8.0 | Desktop App Inspector |
| v0.9.0 | Behavioral Security Inspector |

[Full changelog](CHANGELOG.md) · [Roadmap](ROADMAP.md)

## Documentation

| Guide | Content |
|---|---|
| [Fixture format](FIXTURE_FORMAT.md) | Custom fixtures, JSON and reports |
| [Interoperability walkthrough](docs/INTEROPERABILITY_WALKTHROUGH.md) | Reproducing mismatches and CI integration |
| [Mobile](mobile/README.md) | Build, testing and report validation |
| [Android / Crypto Intelligence](docs/MOBILE_INSPECTOR.md) | Static inspection and limits |
| [Post-quantum](docs/PQC_TESTING.md) | Test vectors and runtime coverage |
| [Desktop](docs/DESKTOP_INSPECTOR.md) | PE, ELF and Mach-O |
| [Behavioral](docs/BEHAVIORAL_INSPECTOR.md) | Normalized events and schema v2 |
| [Security](SECURITY.md) · [Contributing](CONTRIBUTING.md) | Reporting and contributions |

## Scope and responsible use

This is a developer testing and evidence-review toolkit, **not** a messaging app, proprietary protocol implementation, production encryption library, live monitor, malware detector, comprehensive security audit or certification. It does not establish security of actual applications, independent provider implementations, physical-device compatibility, remote server behavior or external adoption. No iOS Inspector or store disclosure comparison is implemented.

Never supply production keys, customer data, real messages or service details to public fixtures. Do not reuse included deterministic test keys and nonces. Inspect only authorized local material; review reports before sharing. Help reproduce results or report blockers in [community testing #4](https://github.com/arthurvally/PRIVATGRAM-Security-Toolkit/issues/4).

## References and license

- [RFC 5869: HKDF](https://www.rfc-editor.org/rfc/rfc5869) · [NIST SP 800-38D: GCM](https://csrc.nist.gov/pubs/sp/800/38/d/final)
- [Project Wycheproof](https://github.com/C2SP/wycheproof) — subset bundled under Apache-2.0; [provenance](third_party/wycheproof/README.md).
- NIST FIPS [203](https://csrc.nist.gov/pubs/fips/203/final), [204](https://csrc.nist.gov/pubs/fips/204/final), [205](https://csrc.nist.gov/pubs/fips/205/final) · [ACVP source notice](fixtures/pqc/NIST-NOTICE.md).

Original toolkit code: MIT — see [LICENSE](LICENSE). Wycheproof data and adapted fixtures: Apache-2.0. See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). These licenses do not apply to separately maintained software.

