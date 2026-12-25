# Vex

A proxy and VPN app for Windows and Android, in English and Persian. It is built with
Tauri 2 and uses Xray-core and sing-box as its engines.

Vex is a client only: you need a server or a subscription of your own.

## Download

**[Get the latest version](https://github.com/alirezabehnamnik/vex/releases/latest)**: the
`.exe` file is for Windows, the `.apk` file is for Android.

From version 0.2.2 on, Vex tells you about a new version and installs it when you press
Update. It checks first that the file is signed with Vex's own key.

## Platforms

- Windows 10 and 11, 64-bit.
- Android 10 or later, arm64.

## Features

On both:

- Add servers from links and subscriptions: VLESS, VMess, Trojan, Shadowsocks, Hysteria2,
  TUIC, AnyTLS and WireGuard.
- Test server delay and see how much of a subscription's plan is left.
- Choose the apps that skip the VPN, or the only ones that use it.
- Add rules for domains and addresses, with a preset that sends Iranian sites direct.
- See how much each program sent and received, and read the logs with addresses and keys
  hidden.
- Light and dark themes.

On Windows also:

- Add servers from QR codes and from Nekoray.
- Use the Windows proxy, or send the whole PC through the VPN, with an option to block the
  internet if the VPN drops.
- Test download speed.
- Share the connection with a phone on the same Wi-Fi.
- Tray icon, start with Windows and connect on start.

On Android there is also a Quick Settings tile.

Whole PC mode and phone sharing need a small Windows service. Vex asks for permission once
to set it up, and uninstalling Vex removes it.

## Build for Windows

You need 64-bit Windows 10 or 11, Rust stable (MSVC toolchain), the Visual Studio C++
Build Tools, Node.js 20.19+ or 22.12+ and the WebView2 runtime.

The engines are not in the repository. This downloads the pinned official releases into
`engines/` and checks their checksums:

```sh
powershell -ExecutionPolicy Bypass -File scripts/fetch-engines.ps1
```

Then:

```sh
npm install
npm run tauri dev     # run in development
npm test              # web tests
cargo test            # Rust tests
```

To build the installer:

```sh
powershell -ExecutionPolicy Bypass -File scripts/build-release.ps1
```

It runs the tests, downloads NSIS the first time and puts the installer, its checksum and a
portable folder in `vex-release` in the Cargo target folder. `npm run tauri build` alone
leaves out the setup program of the service. The installer is not signed, so Windows warns
about an unknown publisher.

## Build for Android

The Android build script runs on Windows. Besides the tools above you need:

- Android SDK platform 36, build-tools 36.0.0 and NDK 28.0.13004108.
- JDK 21.
- The Rust target: `rustup target add aarch64-linux-android`.
- The files from `scripts/fetch-engines.ps1`.
- A downloads folder holding `out/libbox.aar` (sing-box 1.14.10 built as an Android
  library) and `xray/Xray-android-arm64-v8a.zip` (the official Xray-core v26.12.22
  release).

```sh
powershell -ExecutionPolicy Bypass -File scripts/build-android.ps1 -Downloads <folder> -Sdk <sdk> -Jdk <jdk> -GradleHome <folder>
```

Build `libbox.aar` with `bash scripts/build-libbox.sh` (its header lists what it expects) and
pass its SHA-256 as `-LibboxSha256`, because `build-android.ps1` accepts only a file with the
expected checksum. The result is an APK signed with the debug key of your PC.

`scripts/sign-release.ps1` signs both files for the updater and writes `latest.json`. It needs
the private key of the releases; you do not need it to build or run Vex.

## Contributing

Forks and pull requests are welcome. Please run `npm test`, `npx tsc --noEmit`,
`cargo fmt --check` and `cargo test` before opening a pull request.

## Licence

Vex. Copyright (C) 2026 The Vex author.

Vex is licensed under the [GNU GPL version 3](LICENSE), with an additional term under
section 7(b): copies and modified versions must keep the copyright notice and a visible
reference to the original project, https://github.com/alirezabehnamnik/vex. See
[NOTICE](NOTICE). The engines, rule files and font have their own licences: see
[THIRD-PARTY-NOTICES.txt](THIRD-PARTY-NOTICES.txt).
