#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
mkdir -p reports
xcrun simctl list devices available -j > reports/ios-devices.json
device="$(python - <<'PY'
import json
data=json.load(open("reports/ios-devices.json"))["devices"]
runtimes=sorted((k for k in data if ".iOS-" in k),key=lambda k:tuple(map(int,k.split(".iOS-")[-1].split("-"))),reverse=True)
for runtime in runtimes:
    phones=[d for d in data[runtime] if d.get("isAvailable") and d["name"].startswith("iPhone")]
    if phones:
        print(sorted(phones,key=lambda x:x["state"]!="Booted")[0]["udid"])
        break
else:
    raise SystemExit("No available iOS simulator")
PY
)"
xcrun simctl bootstatus "$device" -b
xcodebuild -project mobile/ios/PSTMobile.xcodeproj -scheme PSTMobile -configuration Debug \
  -destination "platform=iOS Simulator,id=$device" -derivedDataPath mobile/ios/build \
  CODE_SIGNING_ALLOWED=NO build
app=mobile/ios/build/Build/Products/Debug-iphonesimulator/PSTMobile.app
# Remove any previous app, preventing stale-report reuse.
xcrun simctl uninstall "$device" org.privatgram.toolkit || true
xcrun simctl install "$device" "$app"
xcrun simctl launch "$device" org.privatgram.toolkit --autorun
directory="$(xcrun simctl get_app_container "$device" org.privatgram.toolkit data)"
for i in $(seq 1 90); do
  if test -s "$directory/Documents/pst-mobile-report.json"; then
    cp "$directory/Documents/pst-mobile-report.json" reports/ios-mobile.json
    break
  fi
  sleep 2
done
test -s reports/ios-mobile.json
python tools/check_mobile_report.py reports/ios-mobile.json --platform ios --environment simulator
