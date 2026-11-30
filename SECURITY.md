# Security Policy

## Responsible use

Invoke-WinHealthCheck is **read-only**: it inspects a Windows host's
configuration and writes an HTML report. It makes no changes to the system and
no network connections. Run it only on hosts you are authorized to assess, and
treat the generated report as sensitive — it describes weaknesses of a real
machine, so store and share it accordingly.

The report is technical evidence from one host. It is **not** a compliance
certification; policy, process and governance controls must be assessed
separately.

## Reporting a vulnerability

If you find a security issue in the script itself, please do not open a public
issue. Use GitHub's **Report a vulnerability** feature on the Security tab, or
contact the maintainer via [github.com/cybercom0101](https://github.com/cybercom0101).
You can expect an acknowledgement within a few days; please allow time for a
fix before public disclosure.

## Supported versions

The latest release on `main` is supported.
