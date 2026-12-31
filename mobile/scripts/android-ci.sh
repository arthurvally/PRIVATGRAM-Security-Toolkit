#!/usr/bin/env bash
# Run inside an already booted emulator (or a connected adb device).
set -euo pipefail
cd "$(dirname "$0")/../.."
mkdir -p reports
apk=mobile/android/app/build/outputs/apk/debug/app-debug.apk
adb install -r "$apk"
adb shell pm clear org.privatgram.toolkit
adb shell am start -W -n org.privatgram.toolkit/.MainActivity --ez autorun true
for i in $(seq 1 90); do
  if adb exec-out run-as org.privatgram.toolkit cat files/pst-mobile-report.json > reports/android-mobile.json.tmp 2>/dev/null; then
    mv reports/android-mobile.json.tmp reports/android-mobile.json
    break
  fi
  sleep 2
done
test -s reports/android-mobile.json
api="$(adb shell getprop ro.build.version.sdk | tr -d '\r')"
if [ -n "${PST_EXPECTED_API:-}" ]; then test "$api" = "$PST_EXPECTED_API"; fi
python tools/check_mobile_report.py reports/android-mobile.json --platform android --environment emulator --api-level "$api"
version="$(cat VERSION)"
name="PST-Mobile-Android-v$version-debug.apk"
cp "$apk" "reports/$name"
(cd reports && sha256sum "$name" > "$name.sha256")
