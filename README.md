# FlowLink

**Open source (AGPL-3.0).** Clipboard sync and file transfer across your devices. Website and downloads: <https://flowlink.harshal.dev>

The FlowLink name and logo are not covered by the license: please rename your own builds.
Made with love ❤️ by [Harshal](https://harshal.dev)

---

Clipboard sync and file transfer between all your Windows PCs and Android phones, over your own Wi-Fi.
No account needed for Local sync; an optional account for Remote and for signing in on new devices. Everything is encrypted with a key that only your devices know.

| File | For |
|---|---|
| `dist/FlowLink.exe` | Every Windows PC/laptop (Windows 10/11, x64). Single file, no install needed. |
| `dist/FlowLink-site.apk` (website; Google Play gets `dist/FlowLink.aab`) | Every Android phone/tablet (Android 10+). |

## Setup (once per device)

1. **First PC**: run `FlowLink.exe`. It shows a sync key such as `K7Q2-M9XA-P3TR`. Click **Save**.
   Say **Yes** to the firewall question. (This is the #1 reason these apps "don't see" each other.)
   Copy the exe somewhere permanent first, e.g. `C:\Users\<you>\Apps\FlowLink.exe`. Autostart points at wherever you ran it from.
2. **Other PCs**: run `FlowLink.exe` and paste the same key.
3. **Phone**: install the APK (allow "install unknown apps"), open FlowLink, type the same key.
   Allow notifications, then tap **Allow running in background** and set FlowLink to *Don't optimize* /
   *Unrestricted* on the battery screen that opens.
   (An APK installed before the package changed to `dev.harshal.flowlink` is a separate app: uninstall it once,
   install again and re-enter the key.)

Devices on the same network find each other within a few seconds.

**With Tailscale:** sign in to the same Tailscale account on every device and keep FlowLink open on at least
one PC. The PC asks Tailscale for your other devices and says hello to them, so you don't type any IP.
A phone shows up once a PC has reached it.

## Daily use

| You do | What happens |
|---|---|
| Copy text or a screenshot on a PC | It's on the clipboard of every other PC and phone automatically |
| Copy on the phone | Tap **Send clipboard** in the FlowLink notification, or use the Quick Settings tile, or pick *Send to PC* in the text-selection menu |
| Send files from a PC | Right-click files or folders → **Send with FlowLink → Send to *device***, or drag them onto a device in the window, or **Send to → FlowLink**, or use the tray menu |
| Send files from the phone | **Share → FlowLink** from any app, or **Send files** in the app or notification |
| Received files | PC: your `Downloads` folder (a notification shows them). Phone: `Download/FlowLink` |

Folders can be sent from the PC too. Another PC gets the same folder structure (empty folders are left out);
a phone gets the files named `Folder - sub - file.txt`. Update FlowLink on every PC: an older one saves the
files of a folder loose, without the folder names.

**Right-click menu:** it lists your paired devices and can be turned off in **Settings**. On Windows 11 it is
under **Show more options** (or Shift + right-click). Windows hides it when more than 100 items are selected
and shows at most 16 devices. If a device is offline, a notification says that nothing was sent.
Scripts can do the same with `FlowLink.exe --send-to <device id> <path>`.

## Why the phone needs one tap to send its clipboard

Since Android 10, only the app on screen may read the clipboard. Phone Link has the same limit,
and it's a big part of why it feels unreliable. FlowLink keeps that tap as short as it can:
the notification button, the Quick Settings tile, the text-selection menu, and the share button on the
Android 13+ copy preview. Anything sent **to** the phone lands on its clipboard straight away.
While the FlowLink app is open, whatever you copy is sent automatically.

## If a device doesn't show up

* Both devices must be on the same network. Guest networks and "AP/client isolation" block device-to-device traffic.
* PC: **Settings → Allow FlowLink through the firewall**.
* Phone: allow background running. On Xiaomi/Samsung/OnePlus also turn off battery restrictions for FlowLink.
* Use **Add device by IP** with the IP shown at the top of the other device's FlowLink. This works over
  Tailscale too (100.x.x.x addresses), including when you're away from home.
* The Activity list says *"uses a different sync key"* when the keys don't match.

## Security

* Every transfer uses AES-256-CTR encryption plus an HMAC-SHA256 signature. The keys come from your sync key (PBKDF2, 100k rounds).
  Devices without the key can't read, send or fake anything. They show up only as "different sync key".
* The PC never syncs clipboard content that password managers mark as private.
* The protocol is in [PROTOCOL.md](PROTOCOL.md).

## Building from source

```
cd windows; dotnet publish -c Release -o ..\dist\win     # needs the .NET 9 SDK
android\build-apk.ps1                                    # site APK + Play bundle; needs Android SDK (build-tools, platform 36), JDK, bundletool
```

The APK build uses the SDK tools directly (no Gradle). `android/flowlink.keystore` signs the APK and is the Google Play upload key.
**Keep it.** Android only installs updates signed with the same key.
