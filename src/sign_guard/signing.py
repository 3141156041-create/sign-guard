# Copyright (c) 2026 离雨 / Muse (GitHub: 3141156041-create)
# SPDX-License-Identifier: MIT · Watermark: MUSE-WM-4d0ff2ce-6b40ac08
"""File signing & verification.

Sign any file -> detached ``<name>.sig.json`` (hash + signer cert +
Ed25519 signature over the canonical payload).  Verify answers four
questions separately: signature math OK? file unchanged? cert in
date? signer trusted here?  Also: checksum manifests (sign/verify a
whole folder), and OS signature probing (Windows Authenticode /
macOS codesign) when those tools exist — reported honestly.
"""
import base64
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

from . import ed25519
from .certs import canonical, cert_status, short_fingerprint

SIG_FORMAT = "sign-guard-signature-v1"
MANIFEST_FORMAT = "sign-guard-manifest-v1"


def hash_bytes(data, algorithm="sha256"):
    return hashlib.new(algorithm, data).hexdigest()


def hash_file(path, algorithm="sha256"):
    digest = hashlib.new(algorithm)
    size = 0
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
            size += len(chunk)
    return digest.hexdigest(), size


def sign_payload(payload, cert, seed):
    payload = dict(payload)
    payload["signer"] = {
        "subject": cert["subject"],
        "org": cert.get("org", ""),
        "fingerprint": cert.get("fingerprint", ""),
        "public_key": cert["public_key"],
        "cert_not_after": cert.get("not_after", 0),
    }
    payload["signed_at"] = int(time.time())
    payload["algorithm"] = "Ed25519"
    payload["signature"] = base64.b64encode(
        ed25519.sign(seed, canonical(
            {k: v for k, v in payload.items() if k != "signature"}))
    ).decode("ascii")
    return payload


def sign_file(path, cert, seed, out_path=None):
    digest, size = hash_file(path)
    payload = sign_payload({
        "format": SIG_FORMAT,
        "file_name": Path(path).name,
        "file_size": size,
        "hash_algorithm": "sha256",
        "sha256": digest,
    }, cert, seed)
    out_path = Path(out_path) if out_path else Path(str(path) + ".sig.json")
    out_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2),
                        encoding="utf-8")
    return payload, out_path


def sign_bytes(name, data, cert, seed):
    return sign_payload({
        "format": SIG_FORMAT,
        "file_name": name,
        "file_size": len(data),
        "hash_algorithm": "sha256",
        "sha256": hash_bytes(data),
    }, cert, seed)


def verify_signature_doc(doc, actual_sha256=None, actual_size=None,
                         vault=None, expected_format=SIG_FORMAT):
    """Verify a signature document.  Returns a verdict dict; every
    check is reported separately so the UI can be precise."""
    result = {
        "format_ok": doc.get("format") == expected_format,
        "signature_ok": False,
        "file_ok": None,
        "cert_in_date": None,
        "trusted": None,
        "signer": (doc.get("signer") or {}).get("subject", ""),
        "fingerprint": (doc.get("signer") or {}).get("fingerprint", ""),
        "signed_at": doc.get("signed_at", 0),
        "file_name": doc.get("file_name", ""),
        "sha256": doc.get("sha256", ""),
        "verdict": "invalid",
        "reasons": [],
    }
    if not result["format_ok"]:
        result["reasons"].append("not a sign-guard signature file")
        return result
    signer = doc.get("signer") or {}
    try:
        public = base64.b64decode(signer["public_key"].encode("ascii"))
        signature = base64.b64decode(doc["signature"].encode("ascii"))
    except Exception:
        result["reasons"].append("signature data is damaged")
        return result
    body = {k: v for k, v in doc.items() if k != "signature"}
    result["signature_ok"] = ed25519.verify(public, canonical(body),
                                            signature)
    if not result["signature_ok"]:
        result["reasons"].append("signature does not match its contents "
                                 "(forged or damaged)")
    if actual_sha256 is not None:
        result["file_ok"] = (actual_sha256 == doc.get("sha256") and
                             (actual_size is None or
                              actual_size == doc.get("file_size")))
        if not result["file_ok"]:
            result["reasons"].append("file changed after signing "
                                     "(hash mismatch)")
    signed_at = int(doc.get("signed_at", 0))
    cert_end = int(signer.get("cert_not_after", 0))
    result["cert_in_date"] = bool(cert_end and signed_at <= cert_end)
    if not result["cert_in_date"]:
        result["reasons"].append("signer certificate was expired at "
                                 "signing time")
    if vault is not None:
        trusted_cert = vault.find_trusted(
            signer.get("fingerprint", "")) or vault.find_trusted(
            short_fingerprint(public))
        result["trusted"] = trusted_cert is not None
        if not result["trusted"]:
            result["reasons"].append("signer is not in your trusted list "
                                     "(import their certificate to trust)")
    if (result["signature_ok"] and result["file_ok"] is not False
            and result["cert_in_date"]):
        result["verdict"] = ("valid-trusted" if result["trusted"]
                             else "valid-untrusted" if result["trusted"]
                             is False else "valid")
    return result


def verify_file(path, sig_path=None, vault=None):
    sig_path = Path(sig_path) if sig_path else Path(str(path) + ".sig.json")
    doc = json.loads(sig_path.read_text(encoding="utf-8"))
    digest, size = hash_file(path)
    result = verify_signature_doc(doc, digest, size, vault=vault)
    result["actual_sha256"] = digest
    return result


# ------------------------------------------------------------ manifests
def build_manifest(root, exclude=(".sig.json",)):
    root = Path(root)
    entries = []
    for path in sorted(root.rglob("*")):
        if path.is_file() and not any(
                path.name.endswith(suffix) for suffix in exclude):
            digest, size = hash_file(path)
            entries.append({"path": str(path.relative_to(root)),
                            "size": size, "sha256": digest})
    return {"format": MANIFEST_FORMAT, "root_name": root.name,
            "files": entries}


def sign_manifest(root, cert, seed, out_path=None):
    manifest = build_manifest(root)
    signed = sign_payload(manifest, cert, seed)
    out_path = Path(out_path) if out_path else Path(root) / "MANIFEST.sig.json"
    out_path.write_text(json.dumps(signed, ensure_ascii=False, indent=2),
                        encoding="utf-8")
    return signed, out_path


def verify_manifest(root, manifest_path=None, vault=None):
    root = Path(root)
    manifest_path = (Path(manifest_path) if manifest_path
                     else root / "MANIFEST.sig.json")
    doc = json.loads(manifest_path.read_text(encoding="utf-8"))
    verdict = verify_signature_doc(
        doc, vault=vault, expected_format=MANIFEST_FORMAT)
    changed, missing, added = [], [], []
    listed = {}
    for entry in doc.get("files", []):
        listed[entry["path"]] = entry
        path = root / entry["path"]
        if not path.is_file():
            missing.append(entry["path"])
        else:
            digest, size = hash_file(path)
            if digest != entry["sha256"] or size != entry["size"]:
                changed.append(entry["path"])
    for path in sorted(root.rglob("*")):
        if path.is_file():
            rel = str(path.relative_to(root))
            if rel not in listed and path != manifest_path:
                added.append(rel)
    ok = (verdict["signature_ok"] and not changed and not missing)
    return {"ok": ok, "signature_ok": verdict["signature_ok"],
            "trusted": verdict["trusted"], "signer": verdict["signer"],
            "changed": changed, "missing": missing, "added": added,
            "file_count": len(listed)}


# ------------------------------------------------------- OS signature probe
def probe_os_signature(path):
    """Ask the OS about a binary's built-in signature, if possible.
    Windows: Authenticode via PowerShell.  macOS: codesign.
    Linux: no standard binary signature — reported as such."""
    path = str(path)
    if sys.platform.startswith("win"):
        script = ("$s=Get-AuthenticodeSignature -LiteralPath '%s';"
                  "$s.Status.ToString()+'|'+"
                  "($s.SignerCertificate.Subject)" % path.replace("'", "''"))
        try:
            out = subprocess.run(
                ["powershell", "-NoProfile", "-Command", script],
                capture_output=True, text=True, timeout=60,
                stdin=subprocess.DEVNULL,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
            status, _, subject = out.stdout.strip().partition("|")
            return {"platform": "windows-authenticode",
                    "status": status or "Unknown",
                    "signer": subject.strip(),
                    "signed": status == "Valid"}
        except Exception as exc:
            return {"platform": "windows-authenticode", "status": "error",
                    "signer": "", "signed": False, "error": str(exc)}
    if sys.platform == "darwin" and shutil.which("codesign"):
        try:
            out = subprocess.run(["codesign", "-dv", "--verbose=2", path],
                                 capture_output=True, text=True, timeout=60,
                                 stdin=subprocess.DEVNULL)
            text = out.stderr + out.stdout
            authority = ""
            for line in text.splitlines():
                if line.startswith("Authority="):
                    authority = line.split("=", 1)[1]
                    break
            signed = out.returncode == 0
            return {"platform": "macos-codesign",
                    "status": "signed" if signed else "not signed",
                    "signer": authority, "signed": signed}
        except Exception as exc:
            return {"platform": "macos-codesign", "status": "error",
                    "signer": "", "signed": False, "error": str(exc)}
    return {"platform": "linux", "status": "no OS binary signature "
            "standard on this platform; use detached .sig.json",
            "signer": "", "signed": False}
