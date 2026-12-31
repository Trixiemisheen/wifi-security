# Changelog

All notable changes to Wi-Fi Security Suite are documented here, following
[Keep a Changelog](https://keepachangelog.com/) conventions. Downloads and
checksums for each version are on the
[Releases page](https://github.com/Trixiemisheen/wifi-security/releases).

## [4.4.0] - 2026-12-31

### Added

- **Evil-Twin Detector:** learns your real access points into a local
  baseline and grades look-alike networks clear / watch / likely twin in
  plain English, with a Dashboard card, Scan Journal events, and alerts
  (Settings toggle, one-hour cooldown). A mesh extender reads as "watch";
  an open copy of your WPA2/WPA3 network reads as "likely twin", and a
  likely twin is never auto-trusted. Honest limit: a twin with the same
  security, a cloned BSSID, and the same channel cannot be distinguished
  without monitor-mode hardware, and the app says so.
- **Password Strength Auditor:** grades your own saved Wi-Fi profiles
  0-4 with crack-time bands and specific weaknesses (common passwords,
  keyboard walks, dates, SSID/router-brand substrings, repeats), flags
  password reuse across networks, and generates strong passphrases
  locally. Passwords stay masked, are never logged, and the audit export
  contains grades only, anonymised by default.
- **WPS flagging:** scanner WPS column (on / off / unknown — unknown is
  never guessed), a headline Health Report finding when your own network
  has WPS confirmed on, Security Passport deductions for confirmed
  WPS-on networks, and Fix-It Guide steps for disabling WPS. Honest
  limit: standard Windows `netsh` output does not expose WPS, so most
  networks show "Unknown" on Windows; Linux `iwlist` does expose it.

### Fixed

- Demo-data mode on the scanner and password pages now actually displays
  its fictional networks and profiles, including WPS and strength grades.
- Anonymised Security Passport exports now scrub MAC addresses out of
  event details.

## [4.3.3] - 2026-12-29

### Fixed

- Linux AppImage now uses the static AppImage runtime, so it launches on
  distributions that no longer ship FUSE 2 (for example Kali and recent
  Ubuntu) without `libfuse.so.2` errors. The
  `--appimage-extract-and-run` fallback is documented for systems without
  FUSE support.

### Added

- The cracker page now explains what the hash file and wordlist are for,
  in plain language, with tooltips on both fields.
- Linux download and install instructions in the README, plus
  SECURITY.md, CONTRIBUTING.md, this changelog, and issue templates.

## [4.3.2] - 2026-12-28

### Added

- Live latency panel on the Dashboard: gateway and public-host ping once a
  second, with current/average/worst latency, jitter, packet loss, and a
  history graph.
- Actionable device inventory: labels, trusted/not-recognised marks,
  first/last seen, IP changes, online/offline history, ping, copy IP/MAC,
  and router-admin blocking guidance. No spoofing "kick" tricks.
- Extended Survey health reports: repeated passive scans over a
  configurable period with channel-congestion and signal-stability
  reporting, cancellable, with honest limits about spectrum analysis.
- Refreshed look across all themes.

### Changed

- Windows optional-tools check now covers hashcat, etl2pcapng, tshark
  (Wireshark), and Nmap; hcxpcapngtool remains an optional capture
  converter when present.

## [4.3.1] - 2026-12-18

### Fixed

- Background system commands no longer flash console windows on Windows.

## [4.3.0]

### Added

- Sectioned Settings (Appearance, Scanning, Privacy & safety, Updates,
  Privacy & local data, Developer), system-theme following, font size and
  start page options, anonymized exports by default, and optional
  confirmation before revealing saved Wi-Fi passwords.
- Developer mode with verbose logging, in-app log viewer, demo-data mode,
  copy-diagnostics, and data-folder/onboarding shortcuts.
- New-device alerts from the local device inventory, and cautious
  disconnect-burst alerts. Both can be turned off in Settings.
