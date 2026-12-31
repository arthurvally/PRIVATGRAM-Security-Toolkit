#!/usr/bin/env bash
# Download a fixed Gradle distribution and verify the official checksum before use.
set -euo pipefail
cd "$(dirname "$0")/../.."
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
curl --fail --location --retry 3 --silent --show-error https://services.gradle.org/distributions/gradle-8.13-bin.zip -o "$work/gradle.zip"
echo "20f1b1176237254a6fc204d8434196fa11a4cfb387567519c61556e8710aed78  $work/gradle.zip" | shasum -a 256 -c -
unzip -q "$work/gradle.zip" -d "$work"
"$work/gradle-8.13/bin/gradle" -p mobile/android --no-daemon :app:assembleDebug
