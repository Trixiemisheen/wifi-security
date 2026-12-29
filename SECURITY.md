# Security Policy

Wi-Fi Security Suite is a local-first auditing tool. Everything stays
local, passive where possible, and honest about limits — and that includes
how we handle vulnerability reports.

## Reporting a vulnerability

Please report security issues privately, not in a public issue:

- Preferred: GitHub private vulnerability reporting — use the
  **Report a vulnerability** button under this repository's **Security** tab.
- Or email: mannuelmisheen0@gmail.com

Include what you found, how to reproduce it, the version affected, and your
operating system. We aim to acknowledge reports within 7 days. There is no
bug bounty; credit in the release notes is offered instead.

## Scope

In scope: vulnerabilities in Wi-Fi Security Suite itself — for example,
code execution, credential or saved-profile password disclosure, unsafe
handling of captured data, or exports leaking network identifiers that
should have been anonymized.

Out of scope: vulnerabilities in third-party tools the suite can invoke
(hashcat, tshark, Nmap, etl2pcapng, hcxpcapngtool) — please report those to
their own projects. Also out of scope: using the suite against networks
you do not own or are not explicitly authorized to assess. That is misuse,
not a vulnerability.

## Supported versions

Only the latest published release is supported. Please update before
reporting, and check whether the issue still reproduces there.

## Verifying downloads

Release binaries are not code-signed yet, so Windows SmartScreen may warn
about the installer and portable executable. That warning means "unknown
publisher", not "known malware" — but do not take our word for it. Every
release ships `SHA256SUMS.txt`; compare the SHA-256 hash of the file you
downloaded with the matching entry before running it, and only download
from this repository's Releases page.
