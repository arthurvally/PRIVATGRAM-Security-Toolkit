# Visual Security Toolkit — v0.10.0 development preview

**Not a release.** This feature branch adds a native Qt Widgets interface using
PySide6 Essentials, without replacing the existing Python/Node/Java/Swift
verification or changing VERSION, existing CI, stable v0.9.0, or publication
gates. This is a first vertical slice, not the complete approved v0.10.0 scope.

## Run from a trusted checkout

Python 3.12 and the separately version-pinned GUI dependencies are required.
Create a virtual environment and install them from the public package registry:

```sh
python -m venv .venv
# Linux/macOS: source .venv/bin/activate
# Windows PowerShell: .venv\Scripts\Activate.ps1
python -m pip install -r requirements-visual.txt
python -m visual_toolkit
```

On Ubuntu/Debian, Qt also needs system graphics libraries. On a minimal
Ubuntu runner install `libegl1 libgl1 libxkbcommon0 libdbus-1-3 libfontconfig1`
and `fonts-noto-cjk` for Simplified Chinese glyphs. Interactive desktop sessions
may also need the appropriate Qt platform plugin dependencies for X11/Wayland.

GUI dependencies are optional; existing CLI users do not need to install them.
Qt libraries have their own licensing terms; review the relevant LGPL/GPL or
commercial obligations and packaging before redistribution. See
[Qt for Python](https://doc.qt.io/qtforpython-6/) and
[PySide6 Essentials](https://pypi.org/project/PySide6-Essentials/6.12.1/).
This preview does not yet ship installers or claim tested Windows/macOS
packages. The Linux preview smoke test is separate from the full CI.

## Implemented preview features

- English on first start; switch via the visible language selector to Russian,
  German, Simplified Chinese, Uzbek (Latin), or French. The preference is
  stored locally with QSettings, no account or network service. Switching
  preserves the current page and report. Original report data and technical
  schema names do not change. Translation strings need native-speaker review
  and final DPI/font/accessibility checks on each platform.
- Desktop Inspector: explicitly choose a regular local PE, ELF or Mach-O
  file (64 MiB limit). Existing parser is executed in a separate supervised
  Python process. The file is not executed. SHA-256, coverage, evidence types,
  offsets, search and category filter are displayed, not a safety score.
- Behavioral Inspector: explicitly choose a normalized JSON file (2,000,000
  bytes, 10,000 events); calls the existing aggregate analyzer. There is no
  capture, live monitoring, verification of supplied events, raw domain/IP
  display or proof of tracking. Event category and count are shown.
- Cancellation, deadline, invalid-input, failed-worker and invalid-report
  states; a running job never shows a fake progress percentage. Worker
  output is validated before display; stale selection is cleared on a new run.
- Four fixed public synthetic desktop/behavioral report examples from the existing README
  documentation. Original JSON is displayed as plain text, never interpreted
  as HTML; the HTML renderer is not executed by the GUI. Evidence rows are
  limited to 1,000 per view and large JSON is available by export. The session
  holds up to eight reports/64 MiB; oldest in-memory entries are discarded
  when the limit is reached, while exported files are never deleted.
- Explicit export of JSON and HTML to a new, uniquely named subdirectory.
  Input and existing report directories are never overwritten.

Android Inspector is connected to the existing static APK inspector. It
accepts a standalone/base APK up to 256 MiB, verifies the signature with
the selected SDK (not the publisher identity), shows the package, min/target
SDK, signer fingerprints, declared permissions, limited DEX SDK prefix
indicators, review observations and static cryptographic identifiers.
You can export the original JSON/HTML. It does not establish actual permission
use, data collection, tracking, malware absence, or cryptographic security.

On the Android page, select the APK and three files from an explicitly trusted
installed SDK/JDK (JDK 17 and Android SDK Build Tools 35.0.0 are the preview
test configuration):

- `<JDK>/bin/java` (Windows: `java.exe`)
- `<SDK>/cmdline-tools/<version>/bin/apkanalyzer` (Windows: `apkanalyzer.bat`)
- `<SDK>/build-tools/<version>/apksigner` (Windows: `apksigner.bat`)

The UI checks the expected file layout, including `apkanalyzer-classpath.jar`
and `apksigner.jar`, but cannot authenticate the chosen installation or
guarantee tool compatibility. It runs the fixed Java entry points with explicit
arguments, not the shell/batch launchers. SDK tool selection is session-only.
No automatic SDK download or discovery. See [APK Analyzer](https://developer.android.com/tools/apkanalyzer)
and [apksigner](https://developer.android.com/tools/apksigner) for setup.
The preview checks Linux only; native Windows Job Object containment and macOS
must still receive real-platform acceptance tests before release.

Classical Crypto and PQC test pages are **not connected** in this preview.
Their existing independent CLI tools remain usable.
Mobile Android/iOS companions remain independent and unchanged.

## Security boundaries

Worker uses a fixed repository-owned script, the current Python executable,
isolated Python mode (-I), fixed module IDs, argv list (no shell), private
temporary working/output directories, minimal environment, ignored stdout/
stderr, bounded files and timeout. The input types decline symlinks, reparse
points and nonregular files. Behavioral input is read as a bounded regular-file
snapshot, then passed to the same core analyzer. Existing desktop snapshot
rules remain intact. Desktop and behavioral cancellation terminates their worker. Android uses a
private POSIX process group or a Windows Job Object with kill-on-close, with
a startup gate to avoid launching SDK children before containment. The Windows
code fails closed if assignment is unavailable. Each SDK invocation reuses
the bounded output/deadline implementation, and the whole APK worker has a
240-second deadline. This is not protection from hostile SDK executables or
processes that escape an ordinary POSIX group. Use only trusted installations
and a disposable isolated environment for untrusted input.

**A worker process is not an OS sandbox.** Analyze only authorized files in
a disposable, unprivileged, offline environment when inputs are untrusted.
There is no automatic file upload, telemetry, network scan, or certificate
or safety verdict. Exports may still contain identifying evidence and should
not be publicly shared without review. A zero-indicator report is not
evidence of safety. The application does not automatically discover installed
applications or SDKs.

## Acceptance tests (public synthetic data only)

```sh
python -m unittest discover -s tests/visual -v
python -m unittest discover -s tests -p test_desktop_inspector.py -v
python -m unittest -v test_behavioral_inspector
```

GUI smoke needs Qt; if not installed the optional UI test is explicitly
skipped. The branch-only visual-preview CI installs pinned Qt dependencies,
checks imports, and runs the tests headlessly on Linux. Android adapter tests use explicitly
synthetic SDK output and test cancellation of a child process. The same
targeted Linux job also generates and signs a disposable synthetic APK with
genuine SDK tools and checks the real signature, permissions, DEX prefix,
export, and unsigned-file rejection. No emulator or external APK is needed. This is not a
replacement for full current CI, real Windows/macOS GUI stability, accessibility,
package and release gates.

Next milestones: actual Classical and PQC jobs; richer persistent report catalog; package/clean-machine
smoke on all three OSes; licenses, dependency audit and release-candidate review.
No version bump, tag, merge or publication until the approved release criteria
are met.
