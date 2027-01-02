# Native installer development candidates — v0.10.0-dev

This is a **feature-branch-only** build/test workflow, not a release. Stable
VERSION and tags are unchanged. It creates:

| Target | Candidate | Acceptance checks |
| --- | --- | --- |
| Windows x64 (Windows Server 2022 runner) | unsigned `PRIVATGRAM-v0.10.0-dev-windows-x64-setup.exe` | per-user Inno Setup install, actual frozen app diagnostic, uninstall |
| macOS Apple Silicon (macOS 15 runner) | `PRIVATGRAM-v0.10.0-dev-macos-arm64.dmg` | ad-hoc app signature integrity, mount DMG, copy app, actual frozen app diagnostic |

The workflow only uploads a candidate after that OS's checks succeed.
Artifacts include SHA-256 checksums, preview notice and smoke-test receipt;
retention is seven days. No signing secrets, publishing or automatic updates.
Verify the corresponding run and checksum before test use. The candidate is
not Developer-ID signed/notarized on macOS or publisher-signed on Windows.
Do not bypass platform security warnings; final distribution requires review
and appropriate signatures.

## Build on the target OS

Use a trusted checkout, Python 3.12, the pinned requirements and standard
platform build utilities. Windows requires Inno Setup 6; macOS requires
Apple command-line tools, `codesign` and `hdiutil`.

```sh
python -m venv .venv
# activate the venv for your shell
python -m pip install -r requirements-package.txt
python -m pip check
python packaging/build_preview.py
```

On Windows, compile `packaging/privatgram.iss` with Inno Setup's ISCC.
On macOS, the `dist/PRIVATGRAM.app` bundle can be copied to a staging directory
alongside an Applications alias and packaged into a DMG with hdiutil. The
native workflow provides the exact commands used.

The onedir package bundles CPython, Qt/PySide6, cryptography and repository
resources, including its approved logo, locales, public fixtures and
examples. Third-party runtimes (Node, JDK, Android SDK, Swift) are **not**
bundled; explicitly select trusted installations in the application. The
frozen app runs its own worker entry point instead of treating the executable
as a Python interpreter. Child containment starts before any SDK or crypto
runtime launches, and external tools do not inherit the frozen Windows DLL
search directory.

## Acceptance scope

The native jobs run all applicable visual tests, desktop and behavioral
regressions, real SDK verification of a disposable signed APK, and frozen GUI
tests covering branding/demos, all three desktop formats, Behavioral,
Android, 292 classical vectors per selected runner, all 22 PQC checks,
six languages, and report export. Windows tests actual process-tree
cancellation; macOS tests Swift/CryptoKit. POSIX-only mock SDK tests are skipped
on Windows; the actual SDK and frozen test cover the real integration there.
Qt uses the offscreen platform during automation; this is not a manual
visual/DPI/accessibility assessment. No emulator or mobile package is needed.

The build includes project and component license notices and upstream source
references. Do not treat them as a completed licensing review: exact
corresponding-source delivery, bundled dependency notices, security/dependency
audit, interactive real-user OS acceptance, Windows code signing and macOS
Developer ID signing/notarization are mandatory before stable publication.
Neither package is intended for production deployment yet. Intel macOS,
Windows ARM64 and a Linux installation package are outside this candidate.
