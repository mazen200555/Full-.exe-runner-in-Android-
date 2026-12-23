#!/usr/bin/env bash
# CI build script for ExeCore.
# Installs the Android SDK, builds the debug APK into apk/, and updates the version and
# checksum listed in README.md so they always match the APK.
set -euo pipefail

export ANDROID_HOME="${HOME}/android-sdk"
export ANDROID_SDK_ROOT="${ANDROID_HOME}"
mkdir -p "${ANDROID_HOME}/cmdline-tools"

echo "===== 1. Download Android cmdline-tools ====="
curl -fSL --retry 3 -o /tmp/cmdline-tools.zip \
  https://dl.google.com/android/repository/commandlinetools-linux-11076708_latest.zip
unzip -q /tmp/cmdline-tools.zip -d "${ANDROID_HOME}/cmdline-tools"
mv "${ANDROID_HOME}/cmdline-tools/cmdline-tools" "${ANDROID_HOME}/cmdline-tools/latest"

echo "===== 2. Install SDK packages ====="
yes | "${ANDROID_HOME}/cmdline-tools/latest/bin/sdkmanager" --licenses > /dev/null || true
"${ANDROID_HOME}/cmdline-tools/latest/bin/sdkmanager" --install \
  "platform-tools" "platforms;android-36" "build-tools;36.0.0"

echo "===== 3. Point Gradle at the SDK ====="
echo "sdk.dir=${ANDROID_HOME}" > local.properties
cat local.properties

echo "===== 4. Use stable compileSdk 36 for CI (AI Studio uses 36.1 minor) ====="
sed -i 's/compileSdk { version = release(36) { minorApiLevel = 1 } }/compileSdk = 36/' app/build.gradle.kts
grep -n "compileSdk" app/build.gradle.kts

echo "===== 5. Generate a debug keystore ====="
keytool -genkeypair -v -keystore debug.keystore -storepass android \
  -alias androiddebugkey -keypass android -keyalg RSA -keysize 2048 \
  -validity 10000 -dname "CN=Android Debug,O=Android,C=US"

echo "===== 6. Build debug APK ====="
./gradlew assembleDebug --no-daemon --stacktrace

echo "===== 7. Collect APK ====="
mkdir -p apk
cp app/build/outputs/apk/debug/app-debug.apk apk/ExeCore-debug.apk
ls -la apk/ExeCore-debug.apk
version=$(python3 -c 'import json; print(json.load(open("app/build/outputs/apk/debug/output-metadata.json"))["elements"][0]["versionName"])')
sha=$(sha256sum apk/ExeCore-debug.apk | cut -d" " -f1)
sed -i -e "s/^| Version | .*/| Version | ${version} (debug build, signed) |/" \
       -e "s/^| SHA-256 | .*/| SHA-256 | \`${sha}\` |/" README.md
grep -E '^\| (Version|SHA-256) ' README.md
echo "===== BUILD SUCCESS ====="