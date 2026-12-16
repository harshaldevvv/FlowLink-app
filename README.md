# FlowLink

**Open source (AGPL-3.0).** Clipboard sync and file transfer across your devices. Website and downloads: <https://flowlink.harshal.dev>

The FlowLink name and logo are not covered by the license: please rename your own builds.
Made with love ❤️ by [Harshal](https://harshal.dev)

---

Clipboard sync and file transfer across your Windows, macOS, Linux and Android devices, over your own Wi-Fi (or over the internet with optional FlowLink Remote). Everything is encrypted with a key that only your devices know.

## Download

Get FlowLink from <https://flowlink.harshal.dev/download> or this repository's **Releases**:

| Platform | Files | Notes |
|---|---|---|
| Windows (x64, arm64) | `setup.exe`, `.msi`, portable `.exe` | Windows 10/11 |
| macOS (universal) | `.dmg` | Unsigned; macOS blocks it until allowed in **System Settings → Privacy & Security** |
| Linux (x64, arm64) | `AppImage`, `.deb`, `.rpm` | — |
| Android (10+) | `.apk` | Also on Google Play; allow "install unknown apps" for the APK |

## Trial and license

A 14-day trial (no card required) starts by itself on first run. After the trial ends, a one-time **Lifetime** license unlocks local sync. An optional paid **FlowLink Remote** subscription adds sync over the internet via the relay and includes Lifetime.

Builds from source contain the same trial and license check.

## Setup

1. **First computer**: open FlowLink. It creates a sync key for you.
2. **Phone**: open FlowLink and scan the QR code shown on your computer (or enter the same sync key). Allow notifications and set battery usage to *Unrestricted* / *Don't optimize* so Android keeps it running.
3. **Other computers**: open FlowLink and enter the same sync key under **Settings → Advanced**.

Signing in is optional (used for FlowLink Remote and syncing your license across devices). Devices on the same Wi-Fi find each other within a few seconds.

## Daily use

| You do | What happens |
|---|---|
| Copy text or an image on a computer | It lands on the clipboard of your other computers and phones automatically |
| Copy on the phone | Tap **Send clipboard** in the FlowLink notification, use the Quick Settings tile, or pick *Send to PC* in the text-selection menu |
| Send files from a computer | Right-click files or folders → **Send with FlowLink** (Windows Explorer / Linux Nautilus), drag and drop onto the FlowLink window, or use the tray menu |
| Send files from the phone | **Share → FlowLink** from any app, or **Send files** in the app or notification |
| Received files | Desktop: your `Downloads` folder (changeable in Settings). Android: `Download/FlowLink` |

* **Folders:** Windows receivers keep the folder structure; macOS, Linux and Android receivers save flattened filenames (`Folder - sub - file.txt`).
* **File manager menu:** available on Windows Explorer (not in the Microsoft Store build) and Linux Nautilus. Can be turned off in **Settings**.
* **Linux Wayland:** clipboard sync goes through X11; on pure Wayland sessions, background clipboard sync may not work.

## Why the phone needs one tap to send its clipboard

Since Android 10, only the app on screen may read the clipboard. FlowLink keeps that tap as short as it can: the notification button, the Quick Settings tile, the text-selection menu, and the share button on the Android 13+ copy preview. Anything sent **to** the phone lands on its clipboard straight away. While the FlowLink app is open, whatever you copy is sent automatically.

## Troubleshooting

* **Same network:** both devices must be on the same Wi-Fi. Guest networks and "AP/client isolation" block device-to-device traffic.
* **Firewall:** on desktop, use **Settings → Allow through firewall** (or allow UDP `47820` and TCP `47821`).
* **Android battery:** allow background running. On Xiaomi, Samsung and OnePlus, turn off battery restrictions for FlowLink.
* **Add by IP:** use **Settings → Advanced → Add a device by IP address** with the IP shown on the other device.
* **With Tailscale:** sign in to the same Tailscale account on every device and add a peer's `100.x.x.x` IP once (or keep FlowLink open on a PC). It works even when you're away from home.
* **Different key:** if a device shows up as using a different sync key, re-enter the same key on both devices.

## Security

* Every transfer uses AES-256-CTR encryption plus an HMAC-SHA256 signature. Keys are derived from your sync key (PBKDF2-HMAC-SHA256, 100,000 rounds).
* Devices without your key cannot read, send or fake anything; they only show up as using a different sync key.
* With FlowLink Remote, items are end-to-end sealed with a key derived from your sync key—the relay never sees your sync key, encryption keys, file names or contents.
* Desktop skips clipboard content marked as private by password managers.
* The protocol is documented in [PROTOCOL.md](PROTOCOL.md).

## Repository layout

* `desktop/` — the shipping Windows, macOS and Linux app (Tauri v2 + Rust)
* `android/` — the Android app
* `windows/` — older WinForms app
* `relay/` — FlowLink Remote relay (Cloudflare Worker)
* `tests/` — shared crypto/protocol test vectors and interop tests
* `tools/` — helper scripts and tools

## Building from source

**Desktop** needs Rust (stable), Node, and on Windows the Visual C++ build tools. On Linux, install the apt packages listed in [.github/workflows/desktop.yml](.github/workflows/desktop.yml) (`libwebkit2gtk-4.1-dev libayatana-appindicator3-dev librsvg2-dev libxdo-dev libssl-dev patchelf rpm xdg-utils`).

```
cd desktop
npm ci
npm run dev
npm run build
```

See [desktop/README.md](desktop/README.md) for the `FLOWLINK_DODO_*` build variables; a release build without product IDs refuses every license key.

**Android:** `android/build-apk.ps1` builds without Gradle and needs the Android SDK (build-tools, platform 36), JDK, and `bundletool`. The script creates a signing key (`android/flowlink.keystore`) if none exists; keep it, because Android only installs updates signed with the same key.
