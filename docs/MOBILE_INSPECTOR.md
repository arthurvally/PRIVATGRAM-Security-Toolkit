# PRIVATGRAM Mobile App Inspector — Android (v0.6.0)

A local static inventory for a lawfully obtained, standalone Android APK.
It **does not execute** the APK, download apps from stores, read private
app data, intercept traffic, bypass platform protections or certify security.
The existing mobile interoperability companion remains a different tool.

## Quick start

Python 3.11+ plus a trusted Android SDK installation with command-line tools
(`apkanalyzer`) and build tools (`apksigner`); use the SDK's supported JDK.
The SDK adapter supports Linux, macOS and Windows. On Windows set JAVA_HOME
to the absolute path of the trusted JDK; the adapter launches the SDK Java
entry points directly, without executing batch scripts. No additional Python
packages are required.

```sh
python -m inspector ./my-authorized-app.apk \
  --apkanalyzer "$ANDROID_HOME/cmdline-tools/latest/bin/apkanalyzer" \
  --apksigner "$ANDROID_HOME/build-tools/35.0.0/apksigner" \
  --output-dir ./my-local-report
```

Windows PowerShell (adjust the SDK and JDK paths if needed):

```powershell
python -m inspector .\my-authorized-app.apk `
  --apkanalyzer "$env:ANDROID_HOME\cmdline-tools\latest\bin\apkanalyzer.bat" `
  --apksigner "$env:ANDROID_HOME\build-tools\35.0.0\apksigner.bat" `
  --output-dir .\my-local-report
```

Choose a new output directory. Open `report.html` locally or process
`report.json`. Exit 0 means the scan completed, not that an app is safe;
exit 2 means input, tool, signature, or output failure. No report on failed
signature verification. Keep reports private; they identify the APK and
contain developer-controlled metadata. Do not commit third-party APKs,
reports from private apps, or credentials.

For safe operation use a disposable, unprivileged, offline VM or container
with a trusted SDK, no credentials or shared sensitive folders. The scanner
creates a private snapshot, bounds archive size (256 MiB input, 512 MiB
declared expanded size, 20k entries, 16 MiB central directory), rejects unsafe
ZIP paths, refuses split manifests, limits SDK wall time and output (plus OS CPU/file limits on Linux/macOS;
Windows uses a bounded Java heap and direct process termination) and uses
a separate working directory. These are defense-in-depth, **not a sandbox**;
SDK vulnerabilities or resource exhaustion remain possible. No automatic app
fetching, installation, decompilation, network scan or certificate bypass.
Play-distributed split APK bundles (APKS/XAPK/AAB) are not supported. A base
APK alone does not represent the complete installed split set.

## Meaning of the report

- SHA-256 identifies exactly the copied input bytes.
- `apksigner verify --print-certs` validates APK signatures and supplies
  signer certificate fingerprints. It does not establish publisher identity.
- `apkanalyzer manifest print` supplies package/version, SDK levels,
  explicitly declared sensitive permissions (including SDK restrictions),
  explicit debug/cleartext flags and presence of network configuration.
  Missing or nonliteral information is not a secure default verdict.
- `apkanalyzer dex packages --defined-only` identifies a small set of
  predefined package-name prefixes (Firebase Analytics, Google Mobile Ads,
  Meta App Events, Adjust, AppsFlyer). These are **limited indicators**, not
  proof that a library is authentic, active, collecting data, or tracking.
  Obfuscation, native code and absent splits limit detection. No match is not
  evidence of safety. The bundled prefix inventory is not a third-party
  tracker database; contributions need public provenance and tests.
- Rules identify review points, never "safe", "malicious" or a numeric score.
  Report explicitly lists unassessed behavior, store declarations, identity,
  malware detection and OWASP compliance. The inspector does not assess
  remote servers or factual collection, consent, or transmission.

Ruleset `2027.01-1` maps observations to OWASP reference controls without
claiming conformance:

| Rule | Evidence | Reference |
|---|---|---|
| PST-PRIV-001 | Sensitive permission declaration | MASVS-PRIVACY-1 |
| PST-PRIV-002 | Defined DEX name prefix | MASVS-PRIVACY-1 |
| PST-NET-001 | Explicit cleartext declaration | MASVS-NETWORK-1 |
| PST-BUILD-001 | Explicit debuggable declaration | Distribution review |

Sources: [OWASP MASVS Privacy](https://mas.owasp.org/MASVS/12-MASVS-PRIVACY/),
[Android apkanalyzer](https://developer.android.com/tools/apkanalyzer),
[Android apksigner](https://developer.android.com/tools/apksigner).
These are references, not an endorsement or full MASTG implementation.

## Crypto Intelligence (v0.6.0)

The same local signature-verified APK snapshot is scanned for a limited
catalog of cryptographic identifiers. JSON schema `pst-android-inspection-v2`
retains all v1 fields and adds `crypto_inventory`. Consumers that only accept
v1 must explicitly update their schema handling. The HTML report presents a
separate cryptographic identifier table.

| Evidence kind | Interpretation |
|---|---|
| `algorithm_string_id` | Exact allowlisted ASCII DEX string, not proof of use |
| `crypto_method_id` | JCA method identifier, not a verified invocation |
| `provider_string_id` | Provider name string, not the active provider |
| `library_type_id` | Selected library type descriptor, not proof of implementation or use |
| `native_library_name_indicators` | Known filename only; native contents not analyzed |

Each DEX finding records its entry and table index. Algorithm strings are not
linked to a particular method; a name alone cannot establish key length, mode
configuration, running crypto, or protocol negotiation. Legacy/ECB indicators
are review prompts requiring context, not automatic vulnerability verdicts.
The catalog is intentionally incomplete. PQC identifiers include ML-KEM,
ML-DSA, SLH-DSA and separate pre-standard names (Kyber, Dilithium, SPHINCS+).
`pqc_status=static_indicators_found` is not proof of post-quantum protection;
`not_established` is not proof of absence. There are no PQC interoperability
tests in this version.

The identifier parser reads standard little-endian DEX 035/037–040 only,
not instructions, full DEX validity or native binary content. It bounds reads
to 32 MiB per DEX, 64 MiB total, 16 DEX entries and 200,000 string IDs per
DEX. Unsupported or malformed identifier tables and limit exclusions are
reported as `partial_or_unavailable`; omitted entries are counted. Dynamic
code, obfuscation, custom implementations, split APKs and server behavior
remain limitations. Only allowlisted names are exported; arbitrary strings
and embedded key material are not included by this module.

References: [AOSP DEX format](https://source.android.com/docs/core/runtime/dex-format),
[OWASP Android cryptographic APIs](https://mas.owasp.org/MASTG/0x05e-Testing-Cryptography/),
[NIST FIPS 203](https://csrc.nist.gov/pubs/fips/203/final),
[FIPS 204](https://csrc.nist.gov/pubs/fips/204/final),
[FIPS 205](https://csrc.nist.gov/pubs/fips/205/final).

## CI and test boundaries

```sh
python -m unittest discover -s tests -p test_inspector.py -v
python -m unittest discover -s tests -p test_crypto_inventory.py -v
```

Synthetic unit tests exercise malformed archives, signature and tool errors,
manifest/DEX parsers, rule inference, HTML escaping and no-clobber output.
Mocked SDK boundary tests are not real SDK execution. The reusable
`inspector-ci.yml` runs the genuine SDK on Linux, macOS and Windows on the exact SHA-256-checked APK from
the Android API 35 build, verifies expected fields, then rejects a modified
copy. It also compiles an unused Java class with synthetic PQC and legacy identifiers,
adds the DEX to a disposable APK and signs it with a temporary test key. The
fixture implements no PQC primitive and neither it nor its key is a release asset.
Release depends on that job and the main-branch Windows smoke job. It does not analyze random third-party
apps on public CI. Reports from the repository's own public APK may be
uploaded as CI artifacts. No physical-device or iOS Inspector claim.

Future: iOS App Privacy Report import, user-provided Android behavioral
observations, public store disclosure comparison and packaging. Registry
publication and device verification remain independent work.
