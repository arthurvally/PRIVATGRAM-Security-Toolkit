# Mobile interoperability companion apps

Standalone, offline public-fixture test apps; **not** the PRIVATGRAM messaging
app or a production encryption library. They do not access contacts, accounts,
messages, device identifiers, keys, or the network. Do not provide private
data. The Android and iOS apps use their actual platform crypto APIs.

## What is tested

The 292 cases (12 baseline, 132 generated edge, 66 Wycheproof AES-GCM, 82
Wycheproof HKDF) are converted to a shared, deterministic bundled TSV by
`python tools/prepare_mobile.py`. Case IDs are qualified by suite. The apps
reuse the desktop Java/Swift cryptographic implementations, with a small
Android-compatible hexadecimal decoder; they execute JCA/CryptoKit on the
mobile runtime, not on the build host. The independent Wycheproof source
values, full license and notices are preserved.

Each app computes the bundle SHA-256, checks the input count, performs all
cases, and exports `pst-mobile-report-v1` JSON: version, exact corpus hash,
platform, OS version, environment, provider, counts and per-case
`pass` / `fail` / `error`. A provider failure is never a successful
negative test. Reports contain no serial number or user information.

## Android (API 26+)

- Download the **debug APK** and its checksum from the matching GitHub release
  when available. This is a test-only artifact signed with a debug key; no
  Play Store approval or production signing is implied. Install only the
  artifact from the official repository after checking the SHA-256.
- Open **PST Mobile Tests**, choose **Run 292 tests**, then **Share JSON
  report**. The app can be removed after the test.
- To build locally: install Python 3.11+, JDK 17, Android SDK platform 35,
  build tools 35.0.0, Android Studio or Gradle 8.13. From repo root:

```sh
python -m pip install -r requirements.txt
python tools/prepare_mobile.py
# macOS/Linux; downloads Gradle 8.13 and verifies the published checksum:
bash mobile/scripts/gradle-build.sh
# or open mobile/android in Android Studio and select the matching Gradle/JDK.
adb install -r mobile/android/app/build/outputs/apk/debug/app-debug.apk
```

With a connected emulator, run `bash mobile/scripts/android-ci.sh` to install,
launch and compare the report. For a physical device use the app's Share
button, or `adb exec-out run-as org.privatgram.toolkit cat files/pst-mobile-report.json`
after running the tests (debug build). The emulator script intentionally
requires emulator metadata and is not physical-device evidence.

## iOS (16+)

Requires a Mac with Xcode, an installed iOS SDK and simulator, and Python.
This is a source project, not a signed IPA. From repo root:

```sh
python -m pip install -r requirements.txt
python tools/prepare_mobile.py
open mobile/ios/PSTMobile.xcodeproj
```

Select the PSTMobile scheme and an iPhone simulator, then Run. For automated
simulator execution, `bash mobile/scripts/ios-ci.sh` selects an available iPhone
simulator, builds the app, installs it, launches it and validates the result.

For a physical iPhone, connect it to the Mac, select the target's Signing &
Capabilities, choose your Apple development team, and select the connected
iPhone as the Run destination. A unique bundle ID may be needed for signing.
Follow Xcode's device/developer-mode guidance. Build & Run, select **Run 292
tests** and **Share JSON report**. No Apple account credentials need to be
shared with the project. Distribution via TestFlight/App Store would require
separate signing, account access and approval; this release does not provide it.

## Validate reports or report a finding

```sh
python tools/check_mobile_report.py pst-mobile-report.json --platform android
python tools/check_mobile_report.py pst-mobile-report.json --platform ios
```

The checker requires the exact release version and corpus digest, all ordered
case IDs, matching totals, and independently verifies the expected results with
Python. It rejects wrong platform/environment when specified, missing,
duplicate, reordered, mismatched or errored cases. It does **not** attest
device authenticity. Android emulator detection is heuristic;
`device-reported` is not verification of a physical device. The iOS simulator
label comes from the compiler target. CI reports use explicit emulator or
simulator mode, never physical-device claims.

To share a physical-device reproduction, use [community testing #4](https://github.com/arthurvally/PRIVATGRAM-Security-Toolkit/issues/4)
or the device-specific [Android #2](https://github.com/arthurvally/PRIVATGRAM-Security-Toolkit/issues/2)
and [iOS #3](https://github.com/arthurvally/PRIVATGRAM-Security-Toolkit/issues/3).
Include release tag, phone model (no serial/IMEI), OS/API, whether physical or
virtual, build/install method, and the JSON report. Include failures as well as
passes; if installing or building fails, report the blocker. A redacted screen
photo is optional supporting evidence, not a substitute for the JSON.
Never include personal messages, credentials or device identifiers.

## CI and limits

The mobile workflow builds the actual Android APK, executes it on API 29 and
35 emulators, and builds/executes the iOS app on an available iPhone simulator.
The release gate requires these jobs and desktop/reference/dependency checks.
The APK attached to the release is the API 35 tested debug artifact, with SHA-256.
Review actual Actions logs and artifacts before claiming any result. Physical
phones, OEM-specific providers, App Store distribution, hardware-backed keys,
secure enclaves, network protocol testing and complete vulnerability scans are
outside the automated coverage.
