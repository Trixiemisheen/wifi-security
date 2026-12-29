# Contributing

Thanks for poking at Wi-Fi Security Suite. The guiding principles are:
everything stays local, passive where possible, and honest about limits.
Features that break those principles will not be merged, however cool.

## Authorized use

This is an auditing tool for networks you own or are explicitly authorized
to assess. Contributions must keep that framing: no deauthentication,
spoofing "kick" tricks, or features designed to attack third parties.

## Development setup

Requirements: Python 3.10 or newer and [uv](https://docs.astral.sh/uv/).

```bash
uv sync --extra dev
uv run wifisec
```

## Tests and linting

```bash
uv run pytest
uv run ruff check .
```

On headless Linux, run the UI tests with the offscreen Qt platform:

```bash
QT_QPA_PLATFORM=offscreen uv run pytest
```

New behaviour needs tests. Background or polling work must not flash
console windows on Windows — launch helper commands hidden through the
shared helpers, and say so in the pull request.

## Pull requests

- Keep changes incremental and focused; one topic per pull request.
- Explain the trade-offs and any platform limits honestly in the
  description (Windows vs Linux behaviour often differs).
- Update the README and CHANGELOG when user-visible behaviour changes.
- Do not commit credentials, captures, scan data, or personal network
  identifiers. Demo-data mode exists for screenshots.

## Reporting bugs and ideas

Use the issue templates. For security vulnerabilities, follow
[SECURITY.md](SECURITY.md) instead of opening a public issue.
