# Changelog

## 0.9.0 — Behavioral Security Inspector

- Add offline aggregation of caller-supplied normalized events, including
  destination ports, DNS-label hints, resource and process activity counts.
- Report schema v2 with JSON and escaped standalone HTML output; bounded input
  and validation, with raw identifiers and payloads omitted from reports.
- Require behavioral regression tests on Linux, macOS and Windows before
  publication; retain prior release gates and remove duplicate CI runs.
- No live monitoring, payload capture, verified tracking verdict or security
  certification. The Android APK remains the cryptographic companion.

See [release notes](release-notes/v0.9.0.md).

## 0.8.0 — Desktop App Inspector

- Offline, bounded inspection of local PE32/PE32+ (Windows), ELF32/64
  (Linux), and thin/universal Mach-O (macOS) files; SHA-256 and JSON/HTML.
- Identify selected normal PE library/symbol imports, ELF dynamic dependencies,
  and Mach-O dylib declarations, grouped into crypto, network, identity,
  potential telemetry/diagnostic library names and PQC library-name indicators.
- No execution, publisher/signature verification, behavioral tracking verdict,
  arbitrary string export, or installer/package expansion.
- Add three mandatory desktop CI jobs with synthetic fixtures and genuine
  host binary smoke; retain previous Android, mobile, PQC and Windows gates.

See [release notes](release-notes/v0.8.0.md).

## 0.7.0 — Post-Quantum Interoperability

- Add an attributed, pinned subset of 10 NIST ACVP decapsulation and pure
  signature-verification cases for ML-KEM, ML-DSA and SLH-DSA.
- Add 7 generated Node.js roundtrip/negative checks and 5 bidirectional
  Python/Node interoperability checks for supported parameter sets.
- Add separate required PQC CI jobs on Linux, macOS and Windows, retaining
  existing mobile, Windows, Inspector and dependency gates.
- No independent implementation, hybrid protocol, physical-device or
  certification claim; reports omit ephemeral keys and secrets.

See [release notes](release-notes/v0.7.0.md).

## 0.6.0 — Crypto Intelligence

- Add bounded Android DEX identifier inventory: algorithm names, JCA method
  IDs, provider names, selected library type IDs and native library filenames.
- Distinguish classical algorithms, PQC and pre-standard PQC names; no claim of
  actual usage, parameter safety, negotiated algorithms or PQC correctness.
- Version the Inspector JSON schema to v2; retain prior fields and include
  identifier evidence, table indexes, DEX coverage and limitations in JSON/HTML.
- Add synthetic regression tests and real SDK smoke expectations for AES-GCM,
  HMAC and JCA API references on all three desktop hosts, retaining prior gates.

See [release notes](release-notes/v0.6.0.md).

## 0.5.0 — Android Mobile App Inspector

- Local APK SHA-256, verified signatures, manifest declarations and limited SDK indicators using trusted Android SDK tools.
- Versioned review rules, offline JSON/HTML reports, bounded input and no-clobber output.
- Windows SDK adapter uses direct Java invocation, bounded output and timeout.
- Synthetic unit tests and genuine SDK smoke with tamper rejection on Linux, macOS and Windows required by release CI.
- No behavioral analysis, iOS Inspector, app-store download, publisher verification or security certification.

See [release notes](release-notes/v0.5.0.md).

## 0.4.0 — mobile runtime interoperability

- Android JCA and iOS CryptoKit standalone companion apps run all 292 existing vectors.
- Deterministic mobile fixture bundle, per-case JSON reports and fail-closed reference comparison.
- Required Android API 29/35 emulator and iPhone simulator jobs, release APK with checksum, physical-device guide.
- No physical-device or signed iOS distribution claim.

See [release notes](release-notes/v0.4.0.md).

## 0.3.0 — independent references and CI hardening

- Add 148 pinned Wycheproof cases (292 total), source files, Apache-2.0 attribution, integrity checks and exclusion manifest.
- Extend regression tests and separate invalid-fixture diagnostics from backend failures.
- Pin direct Python dependencies and external Actions; add advisory audit, Dependabot, required Swift CI and Windows smoke checks.

See [release notes](release-notes/v0.3.0.md).

## 0.2.1 — safe report output

- Reject input/output path collisions, including symbolic and hard links.
- Write reports to a temporary file and atomically replace the output only after writing succeeds.
- Add four regression tests covering collisions and valid report replacement.
- Preserve all fixture schemas, vectors and native adapters.

## 0.2.0 — cross-runtime interoperability

- Strict duplicate-member handling in both existing JSON parsers.
- 132 new reproducible edge-case vectors (144 including the baseline).
- Java JCA reference adapter and experimental macOS Swift CryptoKit preview
  through a strict gateway. Swift CI is tracked separately.
- Cross-runtime comparison command and machine-readable report.
- Reusable GitHub Action, example fixture, expanded regression tests, multi-OS CI
  and release gating.
- Document test provenance, limits and next steps for real mobile integration.

See [release notes](release-notes/v0.2.0.md).

## 0.1.0 — initial public version

- Initial portable JSON fixture format and 12 test vectors.
- Python and Node.js verification runners.
- Cross-runtime CLI regression tests and a GitHub Actions matrix configuration.
- Documentation, contribution guidance and MIT license.

Early-stage developer utility. External adoption and native mobile integration
have not been established.
