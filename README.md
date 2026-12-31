# Sign Guard — file signing, verification & certificates

**Sign any file, prove it was not changed, manage your certificates —
all on your own computer, offline, zero dependencies.**

- **One-click signing**: drag a file in, get a detached `.sig.json`
  (SHA-256 fingerprint + Ed25519 signature + signer certificate).
- **One-click verification**: signature math, file-unchanged check,
  certificate validity and trust are reported separately — a changed
  file or forged signature is caught immediately.
- **Certificate management**: create signing identities (private key
  stays in the local vault, optionally password-encrypted), export /
  import certificates, trust list, expiry warnings, CA-issued
  certificates with chain verification.
- **Real X.509 inspection**: drop a `.pem` / `.der` / `.crt` to see
  subject, issuer, validity, algorithms and SHA-256 fingerprint.
- **OS signature check**: Windows Authenticode / macOS codesign
  status for exe/app files, reported honestly.
- **Folder manifests**: sign a whole release folder, verify every
  file later (`manifest-sign` / `manifest-verify`).
- Clean minimal window, dark-mode aware, **10 languages** (中文,
  English, 日本語, 한국어, Español, Français, Deutsch, Português,
  Русский, العربية with RTL), online update check.

Honest boundary: this is *local-trust* signing for your own files and
releases. It does not replace a purchased OS code-signing /
developer certificate for platform trust prompts.

## Quick start

Download the binary from Releases and double-click, or run from source:

```bash
PYTHONPATH=src python3 -m sign_guard cert create --name "Your Name"
PYTHONPATH=src python3 -m sign_guard sign app.exe
PYTHONPATH=src python3 -m sign_guard verify app.exe
```

## Copyright

Copyright (c) 2026 离雨 / Muse (GitHub: 3141156041-create). MIT —
see LICENSE / NOTICE.md. Watermark: MUSE-WM-4d0ff2ce-6b40ac08.
