# Wi-Fi Security Suite

A desktop application for inspecting and auditing Wi-Fi networks and saved
profiles. Use it only with networks and devices you own or are explicitly
authorized to assess.

## Requirements

- Python 3.10 or newer
- [uv](https://docs.astral.sh/uv/)

## Install and run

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
- Wi-Fi network scanning
- Local connection diagnostics for Wi-Fi link, gateway reachability, and DNS lookup
- Read-only adapter capability inspection for driver-reported Wi-Fi standards,
  bands, security modes, and interface modes
- Standalone passive channel-congestion analysis of nearby scan results
- Read-only local device inventory from the OS neighbor cache (no active host probes)
- Optional bounded `iperf3` client throughput test to a private/local server IP
- Live signal monitor for the selected current Wi-Fi connection
- Saved-profile and password auditing
- Network assessment
- Local scan journal with BSSID-based comparisons between consecutive scans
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
- Password auditing tools
- Application settings

The startup update option uses Git to check for and apply updates from the
configured project remote. Disable it in Settings to avoid the automatic
network check and update.

The Settings page's manual update action always performs a fresh check,
independent of whether startup checking already ran. Updates require Git and a
valid upstream branch; Git errors are shown in the update status. After an
update, the app offers to start a fresh process so the new Python modules load;
declining leaves the current window running the currently loaded code.

Some operations depend on the operating system, permissions, wireless adapter,
and optional system tools. The application reports capabilities and errors
through its interface; consult the relevant system-tool documentation for
platform-specific setup.

The throughput page requires `iperf3` installed on both devices and a server
you control. It accepts only private, link-local, or loopback IP addresses and
limits tests to 30 seconds; it does not start a server or install software.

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
| `data/settings.json` | Default application settings |
| `data/scan_history.json` | Local scan snapshots used by the Scan Journal |
| `reports/` | Locally generated reports; exported reports are not removed when scan history is cleared |
| `tools/` | Bundled supporting tools and resources |
| `tests/` | Automated tests |
| `pyproject.toml` | Package metadata, dependencies, and command configuration |

## Development checks

Run the test suite and lint checks with:

```bash
uv run pytest
uv run ruff check .
```

## Contact

For bug reports, improvements, or suggestions:

- Email: <misheentrixie@trixiemisheen.site>
- WhatsApp: <http://wa.me/+254791915925>
- Instagram: <https://instagram.com/trixiemisheen>
- Telegram: <https://t.me/Trixie_Misheen>
