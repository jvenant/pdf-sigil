# AGENT.md — `pdf-sigil`

Guide for AI agents working on `pdf-sigil`, a Rust + Slint desktop application for cryptographically signing and visually stamping PDF documents.

---

## Build, Lint & Test

```bash
cargo test                                 # 6 unit/integration test suites (+ Poppler `pdfsig -nocert` if installed)
cargo clippy --all-targets -- -D warnings  # Must pass with 0 Rust and 0 Slint compiler warnings
cargo fmt --check                          # Formatting (rustfmt.toml: max_width = 180)
```

---

## Architecture & Module Map

- **`ui/app.slint`**: Slint UI (`slint 1.18`, `winit` backend). Defines `AppWindow`, `StampSectionItem`, and `VisualStampItem`. Features a multi-key dropdown selector, a unified Key Manager modal (Add/Unlock existing key or Generate new keypair — all key path/browse/passphrase inputs live exclusively in this modal), a draggable vertical splitter between left inputs and right PDF preview, scrollable per-PNG stamp sections with a single top `+ Add PNG...` button, and an interactive PDF page canvas (drag/resize/delete stamps, Shift aspect-lock).
- **`src/main.rs`**: Application entry point, Slint callbacks, page/stamp state, LRU PDF page preview cache (`PDF_PAGE_CACHE`, max 24 pages keyed by `(path, file_len, mtime, page_idx)`), coalescing background stamp preview worker (`STAMP_PREVIEW_QUEUE` + `HANDWRITTEN_PNG_CACHE`), and integration/security tests.
- **`src/pdf.rs`**: PDF manipulation (`lopdf`), preview rendering (`hayro`), visual stamping (`stamp_pdf_file`), signing (`sign_pdf_file`), and verification (`verify_pdf_file`).
- **`src/cms.rs`**: Pure-Rust ASN.1 DER CMS/PKCS#7 (`adbe.pkcs7.detached`) builder (`build_pkcs7_detached_signature`) with dynamic self-signed X.509v3 certificate (`now - 1d .. now + 10y`) and full DER cryptographic verifier (`verify_pkcs7_detached_signature`). Embeds native key signatures in unsigned attribute `OID_PDF_SIGIL_NATIVE_SIG` (`1.3.6.1.4.1.59999.1`).
- **`src/crypto.rs`**: Private key loading, signing, verification, and generation for OpenSSH, PEM/PKCS#8 (Ed25519, RSA, ECDSA P-256), and OpenPGP. Derives a deterministic P-256 CMS key for non-RSA/non-P256 keys.
- **`src/stamp.rs`**: Software RGBA stamp rasterizer (`ab_glyph`, system font cached once in `OnceLock<Option<FontVec>>` via `font-kit`) with 4 styles (`Full`, `LightMetadata`, `SignatureOnly`, `MetadataOnly`) rendered at natural aspect ratios (`render_dimensions_px()`), plus checkerboard preview compositing.
- **`src/settings.rs`**: Persistent user preferences (`~/.config/pdf-sigil/settings.conf` on Linux/macOS, `%APPDATA%\pdf-sigil\settings.conf` on Windows). Never stores passphrases and does not reopen previous input/output PDFs on startup.

---

## Security & PDF Invariants

1. **Full Cryptographic CMS Verification**: `verify_pkcs7_detached_signature` must structurally parse `ContentInfo` → `SignedData` → embedded X.509 cert → `SignerInfo`, verify `messageDigest` strictly inside `signedAttrs`, re-tag `signedAttrs` as DER `SET` (`0x31`), and cryptographically verify the ECDSA-P256 or RSA-SHA256 signature. Never downgrade to substring matching.
2. **Full-File `/ByteRange` Coverage**: `verify_pdf_file` must reject negative/overflowing offsets, `r0 != 0`, `r2 + len2 != raw_bytes.len()` (blocks appended incremental updates), or gaps not bounded by `<` and `>`.
3. **Mandatory Native Signature Check**: When `/PdfSigilMeta` declares a `PublicKey`, `OID_PDF_SIGIL_NATIVE_SIG` must be present in `unsignedAttrs` and cryptographically valid.
4. **Private Key Safety**:
   - Create private keys atomically with mode `0o600` on Unix (`write_private_file`) — never `fs::write` followed by `chmod`.
   - Reject non-empty passphrases for PEM key generation (`PemEd25519`, `PemRsa2048`) rather than silently writing plaintext keys.
   - Validate OpenPGP passphrases immediately on key load (`build_openpgp_bundle`).
   - Never persist `key_passphrase` or `keygen_passphrase` to `settings.conf`.
5. **PDF Stamping Correctness**:
   - Wrap original page `/Contents` with a prepended `q` stream and leading `Q` in the stamp stream so leftover page CTM/clipping state cannot displace or clip stamps.
   - Always account for `/CropBox` (fallback `/MediaBox`) and inherited `/Rotate` (`0°/90°/180°/270°`) in both preview dimensions and stamp CTM.
   - Preserve existing `/AcroForm` fields and generate unique `SignatureN` field names.
   - Encode non-ASCII `/Sig /Name` strings as UTF-16BE with BOM (`\xFE\xFF`).
   - Write signed PDFs atomically via a temporary sibling file + `fs::rename`.

---

## UI & Slint Conventions

- **Optional Signing Key Flow**: The left column orders **Input** (Input PDF) first, then **Encryption key** (dropdown with `"None (Stamp only)"` at index `0` and saved keys at `1..=N`, plus `+ Add...`, conditional `Unlock`, and `Remove`), then **Stamps**. Key path, Browse, and passphrase fields exist **only** inside the Key Manager popup; unlocked passphrases are cached in RAM only (`SAVED_KEY_ENTRIES`) and never saved to `settings.conf`. Input PDF, Stamp Styles, PDF Page Preview, and Output PDF path controls are always enabled regardless of key selection. When `"None (Stamp only)"` is selected, an optional editable `Signer` name input is shown, stamps omit cryptographic claims (`"SIGNED"` without key/fingerprint lines), and the primary action button runs `stamp_pdf_file` (`Stamp PDF`). When a saved key (`selected-key-index > 0`) is selected but locked or invalid, only the primary `Sign & Stamp PDF` button is disabled so users cannot accidentally emit an unsigned PDF when expecting a signed one.
- **Clean Startup**: Do not persist or restore `input_pdf_path` / `output_pdf_path` across runs.
- **Drag-to-Add Only**: Clicking a stamp style card selects it (and updates an already-selected stamp if one exists on the page) — **never** add a stamp to the PDF on click; stamps are only added via drag-and-drop onto the page.
- **Handle Hit-Testing**: Only hit-test the top-right `'×'` delete button and bottom-right resize handle on the *already-selected* stamp (where those handles are visible).
- **Non-Blocking Previews**: Keep stamp rendering off the UI thread (`STAMP_PREVIEW_QUEUE` coalescing worker + `HANDWRITTEN_PNG_CACHE`) and avoid disk writes (`AppSettings::save`) during high-frequency drag/slider/keystroke callbacks so `winit` repaints stay smooth.
- **PNG Section Remapping**: When removing a signature PNG section (`on_remove_png_at`), remap `png_index` across both `PAGE_1_STAMPS` and `PAGE_STAMP_OVERRIDES`. During `execute_sign_pdf`, only load PNG files actually referenced by placed stamps.
- **Slint Layout Gotchas**:
  - Avoid layout binding loops (e.g., use `min-width` + `preferred-width` on `left_col`, never bind `left_col.width` to `split_row.width`).
  - Fluent/Cosmic `LineEdit` and `ComboBox` default to `min-width: 160px`, and `GroupBox.title` does not elide — explicitly set smaller `min-width` values and concise titles so the left pane resizes cleanly down to `420px`.
  - Gate elements using `animation-tick()` behind conditional `if ...` rather than `visible:` to avoid continuous idle repaints.

---

## Maintenance

Update this `AGENT.md` whenever module structure, security/PDF invariants, or UI interaction rules change.
