# ExeCore — Windows `.exe` Runner for Android

A small x86 Windows emulator/runner that executes Windows `.exe` programs on Android.

## 📥 Download the APK

**[⬇️ Download ExeCore-debug.apk](apk/ExeCore-debug.apk)** (≈ 17 MB)

Direct download: https://github.com/mazen200555/Full-.exe-runner-in-Android-/raw/refs/heads/arena/e104d7de-full-exe-runner-in-android/apk/ExeCore-debug.apk

| Property | Value |
| --- | --- |
| Package | `com.aistudio.execore.x86win.tftdww` |
| Version | 1.2 (debug build, signed) |
| Minimum Android | 7.0 (API 24) |
| SHA-256 | `6cb1ac0ea6ec992c722a4072aa9c2230990924dbae8a4e87100810a79b23e96a` |

### Install

1. Download `ExeCore-debug.apk` on your Android device.
2. If an older ExeCore is installed, uninstall it first. Each build is signed with a new debug key, so Android refuses to update in place.
3. Open the file and allow **Install unknown apps** if prompted.

Or install with adb:

```bash
adb install ExeCore-debug.apk
```

## Build it yourself

The project is a standard Gradle/Kotlin Android app. Open it in Android Studio (or an AI Studio Android project) and run:

```bash
./gradlew assembleDebug
```

The output APK is written to `app/build/outputs/apk/debug/app-debug.apk`.

This repo also contains a GitHub Actions workflow (`.github/workflows/build-apk.yml` + `ci/build.sh`) that builds the APK, runs the unit tests on every push to an `arena/` branch, and commits the APK to `apk/` if both pass.

## Project layout

- `app/src/main/java/com/example/core/` — x86 CPU emulator, PE loader, Win32 kernel, virtual filesystem/display/audio, GPU command stream
- `app/src/main/java/com/example/ui/` — Jetpack Compose UI (display, debugger, memory/PE, VFS, studio screens)
- `apk/` — prebuilt APK
- `ci/build.sh` — CI build script (installs the Android SDK and builds the APK)