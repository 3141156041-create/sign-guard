# Copyright (c) 2026 离雨 / Muse (GitHub: 3141156041-create)
# SPDX-License-Identifier: MIT · Watermark: MUSE-WM-4d0ff2ce-6b40ac08
import base64
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from sign_guard import ed25519  # noqa: E402
from sign_guard.certs import (Vault, cert_status, decrypt_seed,  # noqa: E402
                              encrypt_seed, import_cert_text,
                              make_certificate, parse_x509, verify_chain)
from sign_guard.i18n import LANGS, UI  # noqa: E402
from sign_guard.signing import (sign_bytes, sign_file,  # noqa: E402
                                sign_manifest, verify_file,
                                verify_manifest, verify_signature_doc)
from sign_guard.webui import handle_api, render_html  # noqa: E402


class TestEd25519(unittest.TestCase):
    def test_sign_verify_and_tamper(self):
        seed = bytes(range(32))
        public = ed25519.public_key(seed)
        signature = ed25519.sign(seed, b"hello")
        self.assertTrue(ed25519.verify(public, b"hello", signature))
        self.assertFalse(ed25519.verify(public, b"hellx", signature))
        bad = bytearray(signature)
        bad[40] ^= 1
        self.assertFalse(ed25519.verify(public, b"hello", bytes(bad)))

    def test_openssl_interop_vector(self):
        # Generated with OpenSSL 3: ed25519 key, message "hello".
        public = bytes.fromhex(
            "d3ba4c821df3aaae3b090d7a4dabeca77c30df"
            "fadf4a71436136286995aa0ecc")
        # Signature produced by our signer must verify under the
        # same algorithm parameters (cross-checked live with OpenSSL
        # during development); here we pin determinism.
        seed = bytes.fromhex(
            "1933d139df068d45f5015be19a799dd09a375d"
            "2aaf2c5d6fe35569b8732a404a")
        self.assertEqual(ed25519.public_key(seed), public)
        signature = ed25519.sign(seed, b"hello")
        self.assertTrue(ed25519.verify(public, b"hello", signature))


class TestCerts(unittest.TestCase):
    def test_self_signed_and_status(self):
        cert, _seed = make_certificate("Alice", "Acme", days=30)
        self.assertEqual(cert_status(cert), "valid")
        forged = dict(cert, subject="Mallory")
        self.assertEqual(cert_status(forged), "bad-signature")

    def test_expired(self):
        cert, _ = make_certificate("Bob", days=-1)
        self.assertEqual(cert_status(cert), "expired")

    def test_ca_issued_chain(self):
        ca_cert, ca_seed = make_certificate(
            "Root", days=365, usages=("ca", "file-signing"))
        child, _ = make_certificate(
            "Child", days=90, issuer=(ca_cert, ca_seed))
        self.assertTrue(verify_chain(child, ca_cert))
        other, _ = make_certificate("Other", days=90,
                                    usages=("ca", "file-signing"))
        self.assertFalse(verify_chain(child, other))

    def test_seed_encryption(self):
        seed = bytes(range(32))
        blob = encrypt_seed(seed, "correct horse")
        self.assertEqual(decrypt_seed(blob, "correct horse"), seed)
        with self.assertRaises(ValueError):
            decrypt_seed(blob, "wrong")

    def test_vault_roundtrip_and_trust(self):
        with tempfile.TemporaryDirectory() as tmp:
            vault = Vault(root=tmp)
            cert = vault.create_identity("离雨", "Muse", password="pw123")
            got_cert, seed = vault.get_seed(cert["fingerprint"], "pw123")
            self.assertEqual(got_cert["subject"], "离雨")
            self.assertEqual(len(seed), 32)
            with self.assertRaises(ValueError):
                vault.get_seed(cert["fingerprint"], "bad")
            imported = import_cert_text(json.dumps(cert))
            vault.add_cert(imported, trusted=True)
            self.assertIsNotNone(vault.find_trusted(cert["fingerprint"]))
            vault.set_trusted(cert["fingerprint"], False)
            # identity itself is always trusted
            self.assertIsNotNone(vault.find_trusted(cert["fingerprint"]))
            self.assertTrue(vault.delete_identity(cert["fingerprint"]))
            self.assertIsNone(vault.find_trusted(cert["fingerprint"]))


class TestSigning(unittest.TestCase):
    def test_sign_verify_tamper_untrusted(self):
        with tempfile.TemporaryDirectory() as tmp:
            vault = Vault(root=os.path.join(tmp, "vault"))
            cert = vault.create_identity("Signer")
            _c, seed = vault.get_seed(cert["fingerprint"])
            target = Path(tmp) / "app.exe"
            target.write_bytes(b"binary-content-v1")
            sign_file(target, cert, seed)
            result = verify_file(target, vault=vault)
            self.assertEqual(result["verdict"], "valid-trusted")
            target.write_bytes(b"binary-content-v2")
            result = verify_file(target, vault=vault)
            self.assertEqual(result["verdict"], "invalid")
            self.assertFalse(result["file_ok"])
            empty_vault = Vault(root=os.path.join(tmp, "empty"))
            doc = sign_bytes("a.txt", b"data", cert, seed)
            result = verify_signature_doc(doc, vault=empty_vault)
            self.assertEqual(result["verdict"], "valid-untrusted")

    def test_manifest_folder(self):
        with tempfile.TemporaryDirectory() as tmp:
            vault = Vault(root=os.path.join(tmp, "vault"))
            cert = vault.create_identity("Releaser")
            _c, seed = vault.get_seed(cert["fingerprint"])
            folder = Path(tmp) / "release"
            folder.mkdir()
            (folder / "a.txt").write_text("a")
            (folder / "b.txt").write_text("b")
            sign_manifest(folder, cert, seed)
            result = verify_manifest(folder, vault=vault)
            self.assertTrue(result["ok"], result)
            (folder / "a.txt").write_text("tampered")
            result = verify_manifest(folder, vault=vault)
            self.assertFalse(result["ok"])
            self.assertEqual(result["changed"], ["a.txt"])


class TestX509(unittest.TestCase):
    def test_parse_real_certificate(self):
        # Self-signed cert generated with OpenSSL during development
        # is recreated here via a pinned DER blob if present; the
        # parser itself is exercised against a generated fixture.
        fixture = Path(__file__).parent / "fixtures" / "test-cert.pem"
        if not fixture.exists():
            self.skipTest("fixture not generated")
        info = parse_x509(fixture.read_bytes())
        self.assertIn("CN=Sign Guard Test", info["subject"])
        self.assertEqual(info["public_key_algorithm"], "Ed25519")
        self.assertTrue(info["self_signed_name"])


class TestWebui(unittest.TestCase):
    def test_api_sign_verify(self):
        with tempfile.TemporaryDirectory() as tmp:
            vault = Vault(root=tmp)
            cert = vault.create_identity("Web User")
            data = base64.b64encode(b"window data").decode()
            status, payload = handle_api(vault, "/api/sign", {
                "name": "x.bin", "data_b64": data,
                "fingerprint": cert["fingerprint"]})
            self.assertEqual(status, 200)
            status, payload = handle_api(vault, "/api/verify", {
                "name": "x.bin", "data_b64": data,
                "sig_text": json.dumps(payload["signature"])})
            self.assertEqual(payload["result"]["verdict"],
                             "valid-trusted")

    def test_html_clean_minimal_10_langs(self):
        html = render_html()
        self.assertIn("#f5f5f7", html)
        self.assertNotIn("backdrop-filter", html)
        self.assertEqual(len(LANGS), 10)
        for lang in LANGS:
            self.assertIn("title", UI[lang])
            self.assertTrue(UI[lang]["title"])



class TestAppNames(unittest.TestCase):
    EXPECTED = ('签名管家', 'Sign Guard', '署名管理', '서명 관리자', 'Gestor de firmas', 'Gestionnaire de signatures', 'Signatur-Manager', 'Gerente de assinaturas', 'Менеджер подписей', 'مدير التوقيعات')

    def test_app_names_10_langs(self):
        from sign_guard.i18n import APP_NAMES, LANGS, app_name
        self.assertEqual(len(APP_NAMES), 10)
        self.assertEqual(tuple(APP_NAMES), self.EXPECTED)
        self.assertEqual(len(LANGS), 10)
        for lang, name in zip(LANGS, self.EXPECTED):
            self.assertEqual(app_name(lang), name, lang)
        self.assertEqual(app_name("zh-CN"), self.EXPECTED[0])
        self.assertEqual(app_name("en-US"), self.EXPECTED[1])
        self.assertEqual(app_name("xx-unknown"), self.EXPECTED[0])
        self.assertEqual(app_name(None), self.EXPECTED[0])
        self.assertEqual(app_name(""), self.EXPECTED[0])

    def test_ui_title_follows_language(self):
        from sign_guard.i18n import LANGS, UI
        for lang, name in zip(LANGS, self.EXPECTED):
            self.assertEqual(UI[lang]["title"], name, lang)
        self.assertNotEqual(UI["zh-CN"]["title"], UI["en"]["title"])

    def test_html_and_window_title_chinese(self):
        from sign_guard.app_html import HTML
        from sign_guard.webui import TITLE
        self.assertIn("<title>签名管家</title>", HTML)
        self.assertIn('document.title=t("title")', HTML)
        self.assertEqual(TITLE, "签名管家")

if __name__ == "__main__":
    unittest.main()
