<h1><img src="assets/icon.svg" width="36" height="36" align="absmiddle" alt="PDF SlapStamp logo" /> pdf-slapstamp</h1>

[![CI](https://github.com/jvenant/pdf-slapstamp/actions/workflows/ci.yml/badge.svg)](https://github.com/jvenant/pdf-slapstamp/actions/workflows/ci.yml)
[![Security Audit](https://github.com/jvenant/pdf-slapstamp/actions/workflows/audit.yml/badge.svg)](https://github.com/jvenant/pdf-slapstamp/actions/workflows/audit.yml)
[![Coverage](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/jvenant/pdf-slapstamp/badges/coverage.json)](https://github.com/jvenant/pdf-slapstamp/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/jvenant/pdf-slapstamp)](https://github.com/jvenant/pdf-slapstamp/releases/latest)
[![Downloads](https://img.shields.io/github/downloads/jvenant/pdf-slapstamp/total)](https://github.com/jvenant/pdf-slapstamp/releases)
[![Platforms](https://img.shields.io/badge/platform-Linux%20%7C%20Windows%20%7C%20macOS-lightgrey)](#download)
[![Built with Rust + Slint](https://img.shields.io/badge/built%20with-Rust%20%2B%20Slint-orange)](#build-from-source)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

A fast, pure-Rust desktop app for **cryptographically signing** and **visually stamping** PDF documents on Linux, Windows, and macOS.

![pdf-slapstamp main window](docs/screenshots/main-window.png)

## Features

- **Standard PDF digital signatures** — Embeds ISO 32000 CMS / PKCS#7 (`adbe.pkcs7.detached`) signatures covering the entire file `/ByteRange` so any later edit is detected.
- **Bring your own key** — Sign with existing **OpenSSH**, **PEM / PKCS#8** (Ed25519, RSA, ECDSA P-256), or **OpenPGP / GPG** keys, or generate a new keypair in the built-in Key Manager. Passphrases stay in memory only.
- **Optional visual-only stamping** — Leave the signing key on `None (Visual Stamp only)` when you just need handwritten or text stamps without a digital signature.
- **Interactive page canvas** — Drag and drop stamp styles onto any page, resize (`Shift` to lock aspect ratio), sync placements across pages or customize per page, and adjust background opacity.
- **Built-in verification** — Inspects input and output PDFs for existing signatures, tampering, and encryption.

![Key Manager modal](docs/screenshots/key-manager.png)

## Security & Trust Model

- **Self-signed X.509 + native key signature** — PDF signatures use a dynamically generated self-signed X.509v3 certificate paired with your native SSH/PEM/OpenPGP signature. Standard PDF viewers (Adobe Acrobat, Preview, Poppler `pdfsig -nocert`) can verify document integrity, but will flag the certificate issuer as untrusted/self-signed — this is **not** an Adobe AATL or eIDAS qualified CA signature.
- **Local-only keys** — Passphrases are held in RAM only and never saved to `settings.conf`. Generated private keys use `0o600` permissions on Linux/macOS.
- **Not independently audited** — The custom ASN.1 DER CMS implementation has not undergone a third-party security audit. See [SECURITY.md](SECURITY.md) for reporting vulnerabilities.

## Download

Pre-built installers for **Linux (`x86_64` `.deb` & `.AppImage`)**, **Windows (`x86_64` `.msi` & `.exe`)**, and **macOS (`aarch64` & `x86_64` `.dmg`)** are published on the [GitHub Releases](https://github.com/jvenant/pdf-slapstamp/releases) page alongside `SHA256SUMS.txt`.

> **Unsigned installers:** macOS and Windows installers are not yet notarized or Authenticode-signed. On macOS, run `xattr -dr com.apple.quarantine "/Applications/PDF SlapStamp.app"` before first launch; on Windows, click **More info → Run anyway** on the SmartScreen prompt.

## Build from Source

Requires Rust (stable).

On Debian/Ubuntu Linux, install the GUI/PDF system headers first:

```bash
sudo apt-get install pkg-config libfontconfig1-dev libgtk-3-dev libxkbcommon-dev libwayland-dev libgl1-mesa-dev libegl1-mesa-dev
```

Then build and run:

```bash
cargo build --release
./target/release/pdf-slapstamp
```

Run tests:

```bash
cargo test
```

## License

[MIT](LICENSE)
