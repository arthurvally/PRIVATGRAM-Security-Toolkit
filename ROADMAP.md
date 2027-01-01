# Roadmap

PRIVATGRAM Security Toolkit is a portable interoperability testing utility, not a production encryption library, a security audit or a certification. All development in this repository uses public synthetic data and no private application code.

## Completed: v0.2.0–v0.2.1

- Four reference runners (Python, Node.js, Java JCA and macOS Swift CryptoKit); 144 synthetic test vectors and 36 regression tests after the v0.2.1 safe-report-output fix.
- Reusable CI Action, structured reports and published releases.
- [v0.2.1 release](https://github.com/arthurvally/PRIVATGRAM-Security-Toolkit/releases/tag/v0.2.1) and [release CI](https://github.com/arthurvally/PRIVATGRAM-Security-Toolkit/actions/runs/53014627230). The v0.2.1 patch also passed [macOS CI before merge](https://github.com/arthurvally/PRIVATGRAM-Security-Toolkit/actions/runs/53012842044).

## Milestone 1 — reference corpus and CI hardening (v0.3.0)

- Import independently sourced known-answer and negative vectors compatible with the existing AES-256-GCM and HKDF-SHA-256 schema. RFC 5869 remains in the baseline; the new independent subset comes from C2SP Wycheproof. Record source URLs, revision, hashes, licensing/attribution and any excluded or unsupported cases.
- Distinguish cryptographic mismatch, invalid fixture and unsupported/provider failure. Retain the existing corpus and verify every supported new case on all four reference runners.
- Add dependency vulnerability checks, review and pin third-party Actions to verified commit SHAs, least-privilege CI permissions, dependency updates and reproducible test reports. Inspect scan findings rather than promise absence of vulnerabilities.
- Add a separate Windows smoke workflow and make macOS testing a required release check.

Implementation: 148 new compatible cases (292 total), pinned source manifest, regression expansion, pinned Actions and runtime dependency, advisory scan and required macOS CI. Check the v0.3.0 release and its Actions runs for actual acceptance evidence.

**Acceptance:** independently sourced fixture provenance is explicit; the old and new supported cases and regression suite pass on the supported reference runtimes; CI checks yield inspectable evidence. Document limitations and unresolved findings.

## Milestone 2 — mobile runtime integrations (v0.4.0)

- Android: minimal standalone app/instrumented test with Android JCA provider, Android API-level metadata and exported reports ([issue #2](https://github.com/arthurvally/PRIVATGRAM-Security-Toolkit/issues/2)).
- iOS: minimal standalone Swift/CryptoKit test target, iOS simulator/device metadata and exported reports ([issue #3](https://github.com/arthurvally/PRIVATGRAM-Security-Toolkit/issues/3)).
- Compare mobile reports to reference results; document actual platform/provider discrepancies, unsupported cases and reproduction commands. Implement required emulator/simulator release checks.
- Seek independent physical Android and iPhone device results through [community testing #4](https://github.com/arthurvally/PRIVATGRAM-Security-Toolkit/issues/4). Do not label emulator, simulator or host-JDK/macOS runs as actual device results.

Implementation: Android and iOS companion projects, shared corpus generation, versioned reports, strict host comparison, API 29/35 emulator and iPhone simulator CI; physical-device guide in [mobile/README.md](mobile/README.md). See actual release checks for verified execution. Physical device verification is recorded separately and cannot be claimed without evidence from those devices.

## Milestone 3 — Mobile App Inspector (v0.5.0)

- v0.5.0: local Android APK signature and manifest inventory, limited SDK indicators, OWASP-informed review rules, JSON/HTML and genuine SDK CI gate.
- Prior proposed iOS App Privacy Report, Android observation import, disclosure comparison, physical-device evidence, local UI and packaging are retained in the following roadmap.

## Milestone 4 — Crypto Intelligence and application analysis

- v0.6.0: bounded static Android DEX cryptographic identifier inventory; separate algorithm, API, provider, library and preliminary PQC indicators; no runtime or security verdict. Acceptance: synthetic positive/negative/invalid input tests and real SDK evidence on Linux, macOS and Windows.
- v0.7.0: first independent NIST ACVP subset and generated post-quantum checks (ML-KEM, ML-DSA, SLH-DSA); Python/Node interoperability for supported ML-KEM and ML-DSA profiles, mandatory three-OS CI. Hybrid protocol cases remain pending where the tested APIs do not support them; independent provider implementations and broader parameter/mode coverage remain follow-up work. No certification claim.
- v0.8.0: static desktop file inspector for Windows PE, Linux ELF and macOS Mach-O; bounded format-specific dependency/API evidence, digest and HTML/JSON, genuine host file smoke on three operating systems. Runtime behavior, full signature verification, installers and directory scans remain follow-up work.
- v0.9.0 (proposed): authorized isolated behavior observations, iOS App Privacy Report and Android observation import, disclosure comparison and independent physical-device evidence.
- v0.10.0 (proposed): local UI, unified evidence reports, packaging and SARIF. No arbitrary app download, jailbreak/root requirements, or security certification.

## Separate milestone — one-command installation and distribution (pending)

- Package installable Python and Node CLI entry points without requiring a repository clone; bundle compatible fixtures and test installation/uninstallation in fresh environments.
- Prepare versioned Python wheel/sdist and npm package, verify names and ownership, smoke-test package contents and check licenses.
- Prepare registry publishing with scoped/short-lived credentials (trusted publishing when supported); publish to PyPI and npm only after authorized account/project setup and explicit release confirmation.
- Document the reusable GitHub Action and prepare Marketplace listing; repository owner must satisfy any account/agreement steps.
- Update examples and community guidance, and measure genuine reproducible adoption/feedback rather than artificial activity.

**Acceptance:** tested installable artifacts; published registry/package/Marketplace URLs only for successfully published destinations. Account permissions may require owner action; uncompleted destinations remain identified.

Further cryptographic algorithms (e.g. ChaCha20-Poly1305) will be considered after these core milestones, according to real user needs, clear format, independent reference expectations and test coverage.
