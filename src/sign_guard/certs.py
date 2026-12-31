# Copyright (c) 2026 离雨 / Muse (GitHub: 3141156041-create)
# SPDX-License-Identifier: MIT · Watermark: MUSE-WM-4d0ff2ce-6b40ac08
"""Certificate management: identities, self-signed / CA-issued certs,
local vault, trust list, and real X.509 (PEM/DER) inspection.

Our own certificates are signed JSON documents (Ed25519): subject,
issuer, public key, validity, usages and a fingerprint.  A certificate
can be self-signed or issued by another identity you hold (a mini CA),
forming a verifiable chain.  Private seeds live only in the local
vault (~/.sign-guard), optionally encrypted with a password
(PBKDF2-HMAC-SHA256 + HMAC keystream, encrypt-then-MAC).

Honest boundary: these are *local* trust certificates for signing your
own files/releases.  They are not publicly trusted code-signing
certificates (Windows Authenticode / platform notarization still need
a purchased developer certificate); X.509 inspection is read-only.
"""
import base64
import hashlib
import hmac
import json
import os
import secrets
import time
from pathlib import Path

from . import ed25519

CERT_FORMAT = "sign-guard-cert-v1"
IDENTITY_FORMAT = "sign-guard-identity-v1"
USAGES = ("code-signing", "file-signing", "document", "ca")


def vault_dir():
    override = os.environ.get("SIGN_GUARD_HOME")
    return Path(override) if override else Path.home() / ".sign-guard"


def _b64(data):
    return base64.b64encode(data).decode("ascii")


def _unb64(text):
    return base64.b64decode(str(text).encode("ascii"))


def fingerprint(public_key):
    """SHA-256 fingerprint of a public key, grouped hex."""
    digest = hashlib.sha256(public_key).hexdigest().upper()
    return ":".join(digest[i:i + 4] for i in range(0, len(digest), 4))


def short_fingerprint(public_key):
    return hashlib.sha256(public_key).hexdigest()[:16]


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


# ------------------------------------------------------------------ certs
def _cert_body(subject, org, public_key, issuer_name, issuer_fp,
               days, usages, serial=None, now=None):
    now = int(now or time.time())
    return {
        "format": CERT_FORMAT,
        "subject": subject,
        "org": org or "",
        "public_key": _b64(public_key),
        "issuer": issuer_name,
        "issuer_fingerprint": issuer_fp,
        "serial": serial or secrets.token_hex(8),
        "not_before": now,
        "not_after": now + int(days) * 86400,
        "usages": [u for u in usages if u in USAGES] or ["file-signing"],
        "algorithm": "Ed25519",
    }


def make_certificate(subject, org="", days=365, usages=("file-signing",),
                     issuer=None, seed=None):
    """Create a certificate.  Without issuer: self-signed identity.
    With issuer=(issuer_cert, issuer_seed): CA-issued for a fresh key.
    Returns (cert_dict, seed)."""
    seed = seed or secrets.token_bytes(32)
    public = ed25519.public_key(seed)
    if issuer is None:
        body = _cert_body(subject, org, public, subject,
                          short_fingerprint(public), days, usages)
        body["signature"] = _b64(ed25519.sign(seed, canonical(body)))
    else:
        issuer_cert, issuer_seed = issuer
        issuer_pub = _unb64(issuer_cert["public_key"])
        body = _cert_body(subject, org, public, issuer_cert["subject"],
                          short_fingerprint(issuer_pub), days, usages)
        body["signature"] = _b64(ed25519.sign(issuer_seed, canonical(body)))
    body["fingerprint"] = fingerprint(public)
    return body, seed


def cert_status(cert, now=None):
    """valid / expired / not-yet-valid / bad-signature (self-check only
    when self-signed; CA certs need the issuer cert to verify)."""
    now = int(now or time.time())
    try:
        public = _unb64(cert["public_key"])
    except Exception:
        return "bad-certificate"
    if cert.get("issuer_fingerprint") == short_fingerprint(public):
        body = {k: v for k, v in cert.items()
                if k not in ("signature", "fingerprint")}
        if not ed25519.verify(public, canonical(body),
                              _unb64(cert.get("signature", ""))):
            return "bad-signature"
    if now < int(cert.get("not_before", 0)):
        return "not-yet-valid"
    if now > int(cert.get("not_after", 0)):
        return "expired"
    return "valid"


def verify_chain(cert, issuer_cert):
    """True iff issuer_cert really signed cert and issuer is a CA."""
    try:
        if "ca" not in issuer_cert.get("usages", []):
            return False
        issuer_pub = _unb64(issuer_cert["public_key"])
        if cert.get("issuer_fingerprint") != short_fingerprint(issuer_pub):
            return False
        body = {k: v for k, v in cert.items()
                if k not in ("signature", "fingerprint")}
        return ed25519.verify(issuer_pub, canonical(body),
                              _unb64(cert.get("signature", "")))
    except Exception:
        return False


def days_left(cert, now=None):
    now = int(now or time.time())
    return (int(cert.get("not_after", 0)) - now) // 86400


# ------------------------------------------------------- private key vault
def _keystream(key, nonce, length):
    out = b""
    counter = 0
    while len(out) < length:
        out += hmac.new(key, nonce + counter.to_bytes(4, "big"),
                        hashlib.sha256).digest()
        counter += 1
    return out[:length]


def encrypt_seed(seed, password):
    salt = secrets.token_bytes(16)
    nonce = secrets.token_bytes(16)
    key = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt,
                              200_000, dklen=32)
    cipher = bytes(a ^ b for a, b in zip(seed, _keystream(key, nonce, 32)))
    tag = hmac.new(key, b"sign-guard-seed" + nonce + cipher,
                   hashlib.sha256).digest()
    return {"salt": _b64(salt), "nonce": _b64(nonce),
            "cipher": _b64(cipher), "tag": _b64(tag), "kdf": "pbkdf2-sha256",
            "iterations": 200_000}


def decrypt_seed(blob, password):
    salt, nonce = _unb64(blob["salt"]), _unb64(blob["nonce"])
    cipher, tag = _unb64(blob["cipher"]), _unb64(blob["tag"])
    key = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt,
                              int(blob.get("iterations", 200_000)), dklen=32)
    expect = hmac.new(key, b"sign-guard-seed" + nonce + cipher,
                      hashlib.sha256).digest()
    if not hmac.compare_digest(expect, tag):
        raise ValueError("wrong password")
    return bytes(a ^ b for a, b in zip(cipher, _keystream(key, nonce, 32)))


class Vault:
    """Local certificate vault: identities (with keys) + trusted certs."""

    def __init__(self, root=None):
        self.root = Path(root) if root else vault_dir()
        self.identities_dir = self.root / "identities"
        self.certs_dir = self.root / "certs"
        self.identities_dir.mkdir(parents=True, exist_ok=True)
        self.certs_dir.mkdir(parents=True, exist_ok=True)

    # -- identities (cert + private seed, seed optionally encrypted)
    def add_identity(self, cert, seed, password=""):
        public = _unb64(cert["public_key"])
        name = short_fingerprint(public) + ".json"
        record = {"format": IDENTITY_FORMAT, "cert": cert,
                  "trusted": True}
        if password:
            record["seed_encrypted"] = encrypt_seed(seed, password)
        else:
            record["seed"] = _b64(seed)
        path = self.identities_dir / name
        path.write_text(json.dumps(record, ensure_ascii=False, indent=2),
                        encoding="utf-8")
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        return path

    def create_identity(self, subject, org="", days=365,
                        usages=("file-signing",), password=""):
        cert, seed = make_certificate(subject, org, days, usages)
        self.add_identity(cert, seed, password)
        return cert

    def list_identities(self):
        out = []
        for path in sorted(self.identities_dir.glob("*.json")):
            try:
                record = json.loads(path.read_text(encoding="utf-8"))
                cert = record["cert"]
                out.append({
                    "cert": cert, "path": str(path),
                    "encrypted": "seed_encrypted" in record,
                    "status": cert_status(cert),
                    "days_left": days_left(cert),
                })
            except Exception:
                continue
        return out

    def get_seed(self, fingerprint_text, password=""):
        for item in self.list_identities():
            cert = item["cert"]
            if fingerprint_text in (cert.get("fingerprint", ""),
                                    short_fingerprint(
                                        _unb64(cert["public_key"]))):
                record = json.loads(Path(item["path"]).read_text(
                    encoding="utf-8"))
                if "seed_encrypted" in record:
                    if not password:
                        raise ValueError("password required")
                    return cert, decrypt_seed(record["seed_encrypted"],
                                              password)
                return cert, _unb64(record["seed"])
        raise KeyError("identity not found: %s" % fingerprint_text)

    def delete_identity(self, fingerprint_text):
        for item in self.list_identities():
            cert = item["cert"]
            if fingerprint_text in (cert.get("fingerprint", ""),
                                    short_fingerprint(
                                        _unb64(cert["public_key"]))):
                Path(item["path"]).unlink()
                return True
        return False

    # -- trusted / imported certificates (public only)
    def add_cert(self, cert, trusted=True):
        public = _unb64(cert["public_key"])
        record = {"cert": cert, "trusted": bool(trusted)}
        path = self.certs_dir / (short_fingerprint(public) + ".json")
        path.write_text(json.dumps(record, ensure_ascii=False, indent=2),
                        encoding="utf-8")
        return path

    def list_certs(self):
        out = []
        for path in sorted(self.certs_dir.glob("*.json")):
            try:
                record = json.loads(path.read_text(encoding="utf-8"))
                cert = record["cert"]
                out.append({"cert": cert, "path": str(path),
                            "trusted": bool(record.get("trusted")),
                            "status": cert_status(cert),
                            "days_left": days_left(cert)})
            except Exception:
                continue
        return out

    def set_trusted(self, fingerprint_text, trusted):
        for item in self.list_certs():
            cert = item["cert"]
            if fingerprint_text in (cert.get("fingerprint", ""),
                                    short_fingerprint(
                                        _unb64(cert["public_key"]))):
                record = {"cert": cert, "trusted": bool(trusted)}
                Path(item["path"]).write_text(
                    json.dumps(record, ensure_ascii=False, indent=2),
                    encoding="utf-8")
                return True
        return False

    def delete_cert(self, fingerprint_text):
        for item in self.list_certs():
            cert = item["cert"]
            if fingerprint_text in (cert.get("fingerprint", ""),
                                    short_fingerprint(
                                        _unb64(cert["public_key"]))):
                Path(item["path"]).unlink()
                return True
        return False

    def find_trusted(self, fingerprint_text):
        """Return cert if fingerprint belongs to an identity or a
        trusted imported cert, else None."""
        for item in self.list_identities():
            cert = item["cert"]
            if fingerprint_text in (cert.get("fingerprint", ""),
                                    short_fingerprint(
                                        _unb64(cert["public_key"]))):
                return cert
        for item in self.list_certs():
            cert = item["cert"]
            if item["trusted"] and fingerprint_text in (
                    cert.get("fingerprint", ""),
                    short_fingerprint(_unb64(cert["public_key"]))):
                return cert
        return None


def export_cert_text(cert):
    return json.dumps(cert, ensure_ascii=False, indent=2)


def import_cert_text(text):
    cert = json.loads(text)
    if cert.get("format") != CERT_FORMAT:
        raise ValueError("not a sign-guard certificate")
    _unb64(cert["public_key"])  # validate
    if cert_status(cert) == "bad-signature":
        raise ValueError("certificate signature is invalid")
    return cert


# ------------------------------------------------------------- X.509 parse
def _read_tlv(data, offset):
    tag = data[offset]
    offset += 1
    first = data[offset]
    offset += 1
    if first & 0x80:
        count = first & 0x7F
        length = int.from_bytes(data[offset:offset + count], "big")
        offset += count
    else:
        length = first
    return tag, offset, length, offset + length


def _children(data, start, end):
    items = []
    offset = start
    while offset < end:
        tag, body_start, length, next_offset = _read_tlv(data, offset)
        items.append((tag, body_start, length, next_offset))
        offset = next_offset
    return items


_OID_NAMES = {
    "2.5.4.3": "CN", "2.5.4.6": "C", "2.5.4.7": "L", "2.5.4.8": "ST",
    "2.5.4.10": "O", "2.5.4.11": "OU", "1.2.840.113549.1.9.1": "email",
    "1.2.840.113549.1.1.1": "RSA", "1.2.840.10045.2.1": "EC",
    "1.3.101.112": "Ed25519", "1.2.840.113549.1.1.11": "sha256WithRSA",
    "1.2.840.10045.4.3.2": "ecdsa-with-SHA256",
}


def _oid_text(data):
    if not data:
        return ""
    parts = [data[0] // 40, data[0] % 40]
    value = 0
    for byte in data[1:]:
        value = (value << 7) | (byte & 0x7F)
        if not byte & 0x80:
            parts.append(value)
            value = 0
    return ".".join(str(p) for p in parts)


def _name_text(data, start, end):
    parts = []
    for _tag, body, _len, nxt in _children(data, start, end):
        for _t2, set_body, _l2, set_end in [(0, body, 0, nxt)]:
            for _t3, seq_body, _l3, seq_end in _children(
                    data, set_body, set_end):
                fields = _children(data, seq_body, seq_end)
                if len(fields) >= 2:
                    oid = _oid_text(data[fields[0][1]:
                                         fields[0][1] + fields[0][2]])
                    raw = data[fields[1][1]:fields[1][1] + fields[1][2]]
                    try:
                        value = raw.decode("utf-8")
                    except UnicodeDecodeError:
                        value = raw.decode("latin-1", "replace")
                    parts.append("%s=%s" % (_OID_NAMES.get(oid, oid), value))
    return ", ".join(parts)


def _time_text(data, tag, start, length):
    raw = data[start:start + length].decode("ascii", "replace")
    try:
        if tag == 0x17:  # UTCTime YYMMDDHHMMSSZ
            year = int(raw[:2])
            year += 2000 if year < 50 else 1900
            return "%04d-%s-%s %s:%s:%s UTC" % (
                year, raw[2:4], raw[4:6], raw[6:8], raw[8:10], raw[10:12])
        return "%s-%s-%s %s:%s:%s UTC" % (
            raw[0:4], raw[4:6], raw[6:8], raw[8:10], raw[10:12], raw[12:14])
    except Exception:
        return raw


def parse_x509(data):
    """Inspect a real X.509 certificate (PEM or DER), read-only.
    Returns subject/issuer/serial/validity/algorithm/fingerprint."""
    if b"-----BEGIN CERTIFICATE-----" in data:
        body = data.split(b"-----BEGIN CERTIFICATE-----")[1]
        body = body.split(b"-----END CERTIFICATE-----")[0]
        der = base64.b64decode(b"".join(body.split()))
    else:
        der = data
    _tag, body_start, _len, body_end = _read_tlv(der, 0)
    top = _children(der, body_start, body_end)
    if len(top) < 3:
        raise ValueError("not an X.509 certificate")
    tbs_tag, tbs_start, _l, tbs_end = top[0]
    fields = _children(der, tbs_start, tbs_end)
    index = 0
    if fields and fields[0][0] == 0xA0:  # [0] version
        index = 1
    serial = der[fields[index][1]:fields[index][1] + fields[index][2]]
    index += 1
    sig_alg_fields = _children(der, fields[index][1],
                               fields[index][1] + fields[index][2])
    sig_oid = _oid_text(der[sig_alg_fields[0][1]:
                            sig_alg_fields[0][1] + sig_alg_fields[0][2]])
    index += 1
    issuer = _name_text(der, fields[index][1],
                        fields[index][1] + fields[index][2])
    index += 1
    validity = _children(der, fields[index][1],
                         fields[index][1] + fields[index][2])
    not_before = _time_text(der, validity[0][0], validity[0][1],
                            validity[0][2])
    not_after = _time_text(der, validity[1][0], validity[1][1],
                           validity[1][2])
    index += 1
    subject = _name_text(der, fields[index][1],
                         fields[index][1] + fields[index][2])
    index += 1
    spki = _children(der, fields[index][1],
                     fields[index][1] + fields[index][2])
    key_alg_fields = _children(der, spki[0][1], spki[0][1] + spki[0][2])
    key_oid = _oid_text(der[key_alg_fields[0][1]:
                            key_alg_fields[0][1] + key_alg_fields[0][2]])
    digest = hashlib.sha256(der).hexdigest().upper()
    return {
        "format": "X.509",
        "subject": subject,
        "issuer": issuer,
        "serial": serial.hex().upper(),
        "not_before": not_before,
        "not_after": not_after,
        "signature_algorithm": _OID_NAMES.get(sig_oid, sig_oid),
        "public_key_algorithm": _OID_NAMES.get(key_oid, key_oid),
        "self_signed_name": subject == issuer,
        "sha256_fingerprint": ":".join(
            digest[i:i + 2] for i in range(0, len(digest), 2)),
    }
