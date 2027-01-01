# PRIVATGRAM Mobile App Inspector — Android (v0.5.0)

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

## CI and test boundaries

```sh
python -m unittest discover -s tests -p test_inspector.py -v
```

Synthetic unit tests exercise malformed archives, signature and tool errors,
manifest/DEX parsers, rule inference, HTML escaping and no-clobber output.
Mocked SDK boundary tests are not real SDK execution. The reusable
`inspector-ci.yml` runs the genuine SDK on Linux, macOS and Windows on the exact SHA-256-checked APK from
the Android API 35 build, verifies expected fields, then rejects a modified
copy; release depends on that job and the main-branch Windows smoke job. It does not analyze random third-party
apps on public CI. Reports from the repository's own public APK may be
uploaded as CI artifacts. No physical-device or iOS Inspector claim.

Future: iOS App Privacy Report import, user-provided Android behavioral
observations, public store disclosure comparison and packaging. Registry
publication and device verification remain independent work.
