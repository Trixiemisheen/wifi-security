# Wi-Fi Security Suite

[![checks](https://github.com/Trixiemisheen/wifi-security/actions/workflows/compile-check.yml/badge.svg)](https://github.com/Trixiemisheen/wifi-security/actions/workflows/compile-check.yml)
[![Latest release](https://img.shields.io/github/v/release/Trixiemisheen/wifi-security)](https://github.com/Trixiemisheen/wifi-security/releases/latest)
[![Licence: GPL-3.0](https://img.shields.io/badge/licence-GPL--3.0-blue.svg)](LICENCE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](pyproject.toml)

A local-first desktop application for inspecting and auditing Wi-Fi networks
and saved profiles on Windows and Linux. It combines passive scanning, Wi-Fi
health and channel analysis, connection diagnostics, adapter inspection, a
scan journal, and exportable security reports in one interface — with network
identifiers anonymized in exports by default.

> **Authorized use only:** use Wi-Fi Security Suite only with networks and
> devices you own or are explicitly authorized to assess.

The roadmap principle: **everything stays local, passive where possible,
and honest about limits.** See [CHANGELOG.md](CHANGELOG.md) for release
history, [CONTRIBUTING.md](CONTRIBUTING.md) to get involved, and
[SECURITY.md](SECURITY.md) to report a vulnerability privately.

A light "Daylight" theme is available in Settings alongside the dark
themes.

## What's new in v4.4.0

- **Evil-Twin Detector:** the app learns your real access points and
  grades look-alike networks clear / watch / likely twin, with reasons in
  plain English, a Dashboard card, and alerts. A mesh extender is a
  "watch"; an open copy of your WPA2/WPA3 network is a "likely twin".
  A twin with the same security, a cloned BSSID, and the same channel
  cannot be told apart without monitor-mode hardware — the app says so
  instead of pretending.
- **Password Strength Auditor:** grades your own saved profiles 0-4,
  flags reused passwords, explains each weakness, and generates a
  strong passphrase locally. Passwords stay masked and never leave the
  machine; audit exports carry grades only.
- **WPS flagging:** a scanner WPS column (on / off / unknown), a
  headline finding if your own network has WPS on, and Fix-It steps to
  disable it. Windows `netsh` does not expose WPS, so most networks
  honestly show "Unknown" there; Linux `iwlist` does expose it.

## What's new in v4.3.3

- **AppImage runs on modern Linux:** the Linux AppImage now uses a static
  AppImage runtime, so it no longer needs the legacy `libfuse.so.2`
  library that current distributions (including Kali) no longer ship.
  If your system still cannot mount AppImages, the
  `--appimage-extract-and-run` fallback below works without FUSE.
- **Cracker page explains itself:** the hash file and wordlist fields now
  say what they are — the hash file is the target password fingerprint
  from a capture you own or are authorised to test, and the wordlist is
  the guesses hashcat hashes and compares against it.
- **Clearer Linux install instructions:** the download section below now
  documents the AppImage run steps and the no-FUSE fallback.

## What's new in v4.3.2

- **Live latency panel:** the Dashboard can ping your gateway and a public
  host once a second, showing current/average/worst latency, jitter, packet
  loss, and a small history graph.
- **Actionable device inventory:** label devices, mark them trusted or not
  recognised, track first/last seen, IP changes and online/offline history
  locally, ping a selected device, copy its IP/MAC, and get guided to your
  router admin page to block unknown devices. No spoofing "kick" tricks.
- **Extended Survey health reports:** repeated passive scans over a
  configurable period (60 seconds by default, cancellable) reporting channel
  congestion over time, signal stability, roaming, security changes, and
  gateway checks — with honest limits about spectrum analysis.
- **Refreshed look:** deeper sidebar against a lighter content area, modern
  font stack, and stronger accents across all themes.
- **Windows tools:** the checked optional tools are now hashcat, etl2pcapng,
  tshark (Wireshark), and Nmap. hcxpcapngtool remains an optional capture
  converter when present.

## What's new in v4.3.1

- **No more flashing console windows:** background system commands
  (scanning, diagnostics, the disconnect watcher, and friends) now run
  silently on Windows instead of popping up a command window each time.

## What's new in v4.3.0

- **Sectioned Settings:** Appearance, Scanning, Privacy & safety, Updates,
  Privacy & local data, and Developer — with new options to follow the system
  theme, set the font size and start page, anonymise exports by default, and
  ask before revealing saved Wi-Fi passwords.
- **Developer mode:** an optional Settings toggle revealing verbose logging
  with an in-app log viewer, a demo-data mode that shows fictional networks
  for screenshots and demos, a copy-diagnostics button, and shortcuts to the
  data folder and onboarding reset.
- **New-device alerts:** the Local Device Inventory remembers devices it has
  seen (locally only) and warns when a never-seen device appears on your
  network, naming it and its vendor.
- **Disconnect-burst alerts:** while the app runs, repeated disconnects
  (3 or more in 10 minutes) trigger an alert. That pattern is consistent
  with a deauthentication attack, but also with a rebooting router or weak
  signal, so the alert wording stays cautious. Both alerts can be turned
  off in Settings.

The previous release, v4.2.3, added a possible rogue access point warning,
guest Wi-Fi QR codes, device vendor identification, an interface polish
pass, and a security fix for saved-profile password lookup.

## Supported platforms

| Platform | Package | Notes |
| --- | --- | --- |
| Windows x64 | Setup installer, portable executable, or folder ZIP | Monitor-mode assessment options are Linux-only; Windows assessment supports open-network connections and saved-profile reuse. |
| Linux x86_64 | AppImage, or install from source | Some operations need elevated privileges and optional system tools, depending on the adapter and feature. |
| Other systems | Install from source | Python 3.10 or newer; feature availability depends on the operating system, permissions, wireless adapter, and optional system tools. |

## Requirements

These tools are required only when installing from source:

- Python 3.10 or newer
- [uv](https://docs.astral.sh/uv/)

## Download and install

Download the latest release from [GitHub Releases](https://github.com/Trixiemisheen/wifi-security/releases/latest).
For Windows, choose one of these packages:

- **Setup installer** (`WiFiSecuritySuite-v<version>-Setup.exe`): recommended;
  installs for the current user without requiring administrator privileges.
- **Portable executable** (`WiFiSecuritySuite-v<version>-portable.exe`): run
  without installing, from a folder where you have write access.
- **Folder ZIP** (`WiFiSecuritySuite-v<version>-windows-x64.zip`): extract it,
  then run `WiFiSecuritySuite.exe` from the extracted folder.

Before running a package, compare its SHA-256 hash with the matching entry in
`SHA256SUMS.txt` from the same release.

For Linux x86_64, download `WiFiSecuritySuite-v<version>-x86_64.AppImage` and
run it:

```bash
chmod +x WiFiSecuritySuite-v<version>-x86_64.AppImage
./WiFiSecuritySuite-v<version>-x86_64.AppImage
```

From v4.3.3 the AppImage uses a static runtime and does not need the
legacy `libfuse.so.2` library, so it launches on current distributions
(including Kali) that no longer ship FUSE 2. On older releases, or if
your system cannot mount AppImages at all (for example in a container or
a restricted VM), use the no-FUSE fallback, which extracts and runs
without mounting:

```bash
./WiFiSecuritySuite-v<version>-x86_64.AppImage --appimage-extract-and-run
```

If AppImages are not supported on your system, use the source installation
instructions below. Optional system tools are not bundled with these packages.

## Install and run from source

Install the application and its development dependencies:

```bash
uv sync --extra dev
```

Launch the desktop application:

```bash
uv run wifisec
```

The `wifisec` command is provided by the project package. You can also start
the application with `uv run python main.py`.

## Application features

The desktop interface includes:

- A dashboard and one-time first-launch overview of interfaces, privileges, and optional tools
- One-click Wi-Fi health report combining a fresh passive scan, connection checks,
  adapter capabilities, and channel observations; network identifiers and local
  gateway/DNS addresses are omitted
- On-screen Wi-Fi health snapshot with current link details, nearby access-point
  and security observations, gateway status, channel guidance, and follow-up
  links; nearby security findings are not attributed to the connected network
- Wi-Fi network scanning
- Local connection diagnostics for Wi-Fi link, gateway reachability, and DNS lookup
- Read-only adapter capability inspection for driver-reported Wi-Fi standards,
  bands, security modes, and interface modes
- Standalone passive channel-congestion analysis of nearby scan results
- Local device inventory from the OS neighbor cache with offline MAC vendor
  lookup, labels, trust marks, sighting history, selected-device ping, and
  router-admin blocking guidance
- Built-in bounded local throughput test between two paired WiFi Security Suite
  devices; no `iperf3` installation or internet service required
- Live signal monitor for the selected current Wi-Fi connection
- Saved-profile and password auditing, with guest Wi-Fi QR codes
- Network assessment
- Local scan journal with BSSID-based comparisons between consecutive scans,
  including possible rogue access point warnings
- Per-BSSID signal history sparklines across recent scans
- Optional local reminder for a future scan; due reminders are shown on next launch
- Exportable Security Passport with an explained protocol score and prioritized
  recommendations; network identifiers are anonymized by default
- WPA2/WPA3 transition mode is identified separately and conservatively scored at
  the WPA2 level
- Manual Fix-It Guide with network-specific router-hardening checklists
- Local-first privacy controls, including clean anonymized exports and scan-history
  deletion
- Scanner TXT reports with a security summary, recommendations, and optional
  identifier anonymization (enabled by default)
- Application settings
- Local settings and scan-history backup/restore, with a content summary before
  restoring; backups contain observed SSIDs, BSSIDs, and any custom wordlist path
- Privacy-filtered support bundle with system/app versions and allow-listed
  scanner failure events (no raw logs, Wi-Fi identifiers, IP addresses, profiles,
  credentials, or full tool paths)

The startup update option checks for updates. Git checkouts use the configured
Git remote. Packaged Windows builds check the latest GitHub release; a newer
release is offered to the user, and the downloaded package is verified against
the release's SHA-256 manifest before it is staged and the app restarts.
Disable startup updates in Settings to avoid the automatic check.

The Settings page's manual update action always performs a fresh check,
independent of whether startup checking already ran. Git checkout updates
require Git and a valid upstream branch; Git errors are shown in the update
status. Packaged Windows updates require an internet connection and a writable
application folder. The updater preserves local data, reports, tools, and
wordlists while replacing the application package.

Some operations depend on the operating system, permissions, wireless adapter,
and optional system tools. The application reports capabilities and errors
through its interface; consult the relevant system-tool documentation for
platform-specific setup.

The throughput page can temporarily host a keyed local test server on one
device and run a bounded client test from another. Both devices must be on a
private/local network; the server accepts one authenticated test and closes
after five minutes if unused. The test lasts at most 30 seconds and transfers
data only between the paired app instances. Enter the server device's LAN IP,
not the router's gateway address.

The Pentest page disables its Linux-only monitor-mode options on Windows.
Windows assessment supports open-network connections and saved-profile reuse.
Capture is experimental; imported captures can be processed on the Cracker page.

The Dashboard can relaunch the application with elevated privileges on Windows
or Linux. Windows uses the UAC prompt; Linux uses `pkexec` and the desktop's
PolicyKit authentication prompt. The elevated app opens separately, and the
application never collects or stores administrator credentials.

## Project layout

| Path | Purpose |
| --- | --- |
| `main.py` | Python entry point for the desktop application |
| `wifisec/ui/` | Main window, navigation, workers, theme, and feature pages |
| `wifisec/core/` | Scanning, assessment, capture, password auditing, and tool integration |
| `wifisec/services/` | Settings, update, and administrative services |
| `installer/` | Windows installer definition |
| `packaging/` | Linux AppImage and Windows packaging resources |
| `.github/workflows/` | Continuous integration and tagged release builds |
| `tests/` | Automated tests |
| `pyproject.toml` | Package metadata, dependencies, and command configuration |
| `data/`, `reports/`, `tools/` | Created locally at runtime for settings, scan history, generated reports, and supporting tools; not stored in the repository |

## Development checks

Run the test suite, lint checks, and a compile check with:

```bash
uv run pytest
uv run ruff check .
uv run python -m compileall -q wifisec main.py
```

On a headless Linux system, install the Qt runtime libraries (`libegl1` and
`libgl1` on Debian/Ubuntu) and run the tests with
`QT_QPA_PLATFORM=offscreen`, as the CI workflow does.

The tagged Windows release workflow also launches the packaged executable in an
offscreen smoke-test mode and switches through its core screens without running
startup updates or first-run dialogs.

## Licence

Wi-Fi Security Suite is free software licensed under the
[GNU General Public License v3.0](LICENCE).

## Contact

For bug reports, improvements, or suggestions:

- Email: <misheentrixie@gmail.com>
- WhatsApp: <https://wa.me/254791915925>
- Instagram: <https://instagram.com/trixiemisheen>
- Telegram: <https://t.me/Trixie_Misheen>
