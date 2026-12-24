# Security Policy

## Supported Versions

Security fixes are applied to the latest release on `main`.

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Instead, report vulnerabilities privately via **GitHub Security Advisories** (**Security → Advisories → Report a vulnerability** on this repository). Include:

- A clear description of the issue and affected component (`cms.rs`, `crypto.rs`, `pdf.rs`, `settings.rs`, etc.)
- Minimal steps or a sample input to reproduce the issue
- Any suggested mitigation, if known

## Scope & Trust Model Notes

- `pdf-slapstamp` uses a custom pure-Rust ASN.1 DER CMS/PKCS#7 builder and verifier with **self-signed X.509v3 certificates** and an embedded native OpenSSH/PEM/OpenPGP signature attribute.
- It provides **tamper-evidence** and **key-bound cryptographic signatures**, not CA-backed (Adobe AATL / eIDAS) qualified signatures.
- Private key passphrases are kept in memory only and never persisted to `settings.conf`.
- On Unix, generated private keys are created atomically with `0o600` permissions; on Windows, generated private keys inherit the destination folder's NTFS permissions.
- This codebase has **not** undergone an independent third-party security audit.
