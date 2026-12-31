#!/usr/bin/env bash
# Run inside an already booted emulator (or a connected adb device).
set -euo pipefail
cd "$(dirname "$0")/../.."
mkdir -p reports
apk=mobile/android/app/build/outputs/apk/debug/app-debug.apk
adb install -r "$apk"
adb shell pm clear org.privatgram.toolkit
adb logcat -c
adb shell am start -W -n org.privatgram.toolkit/.MainActivity --ez autorun true
# exec-out can return success even when the remote file does not exist.
# Wait for the atomic rename, then require a parseable report before proceeding.
rm -f reports/android-mobile.json reports/android-mobile.json.tmp
for i in $(seq 1 90); do
  if adb exec-out run-as org.privatgram.toolkit cat files/pst-mobile-report.json > reports/android-mobile.json.tmp 2>/dev/null &&
     python -c 'import json,sys; assert json.load(open(sys.argv[1]))["schema"] == "pst-mobile-report-v1"' reports/android-mobile.json.tmp 2>/dev/null; then
    mv reports/android-mobile.json.tmp reports/android-mobile.json
    break
  fi
  sleep 2
done
if ! test -s reports/android-mobile.json; then
  {
    adb shell run-as org.privatgram.toolkit ls -l files || true
    adb shell run-as org.privatgram.toolkit cat files/pst-mobile-report.json | head -c 300 || true
    adb logcat -d -s PSTMobile:V AndroidRuntime:E ActivityTaskManager:I ActivityManager:I || true
  } > reports/android-diagnostics.log 2>&1
  cat reports/android-diagnostics.log
  echo "No complete mobile report produced" >&2
  exit 1
fi
api="$(adb shell getprop ro.build.version.sdk | tr -d '\r')"
if [ -n "${PST_EXPECTED_API:-}" ]; then test "$api" = "$PST_EXPECTED_API"; fi
python tools/check_mobile_report.py reports/android-mobile.json --platform android --environment emulator --api-level "$api"
version="$(cat VERSION)"
name="PST-Mobile-Android-v$version-debug.apk"
cp "$apk" "reports/$name"
(cd reports && sha256sum "$name" > "$name.sha256")
