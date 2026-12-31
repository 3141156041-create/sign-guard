# Copyright (c) 2026 离雨 / Muse (GitHub: 3141156041-create)
# SPDX-License-Identifier: MIT · Watermark: MUSE-WM-4d0ff2ce-6b40ac08
"""Command line: sign / verify / hash / cert / manifest / update."""
import argparse
import json
import sys
from pathlib import Path

from . import __version__, updates
from .certs import Vault, export_cert_text, import_cert_text, parse_x509
from .signing import hash_file, probe_os_signature, sign_file
from .signing import sign_manifest, verify_file, verify_manifest


def _pick_identity(vault, fingerprint):
    identities = vault.list_identities()
    if not identities:
        raise SystemExit("no signing identity yet; run: "
                         "sign-guard cert create --name \"Your Name\"")
    if fingerprint:
        return fingerprint
    return identities[0]["cert"]["fingerprint"]


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="sign-guard",
        description="File signing, signature verification and "
                    "certificate management (local, offline).")
    parser.add_argument("--version", action="version",
                        version="sign-guard " + __version__)
    parser.add_argument("--lang", default="zh-CN",
                        help="interface language (window)")
    sub = parser.add_subparsers(dest="command")

    p = sub.add_parser("sign", help="sign a file -> <file>.sig.json")
    p.add_argument("file")
    p.add_argument("--identity", default="")
    p.add_argument("--password", default="")
    p.add_argument("--out", default="")

    p = sub.add_parser("verify", help="verify file + .sig.json")
    p.add_argument("file")
    p.add_argument("--sig", default="")

    p = sub.add_parser("hash", help="SHA-256 fingerprint of a file")
    p.add_argument("file")

    p = sub.add_parser("os-verify", help="check OS binary signature")
    p.add_argument("file")

    cert = sub.add_parser("cert", help="certificate management")
    cert_sub = cert.add_subparsers(dest="cert_command")
    p = cert_sub.add_parser("create")
    p.add_argument("--name", required=True)
    p.add_argument("--org", default="")
    p.add_argument("--days", type=int, default=365)
    p.add_argument("--password", default="")
    p.add_argument("--ca", action="store_true",
                   help="also allow issuing certificates for others")
    cert_sub.add_parser("list")
    p = cert_sub.add_parser("export")
    p.add_argument("fingerprint")
    p.add_argument("--out", default="")
    p = cert_sub.add_parser("import")
    p.add_argument("file")
    p = cert_sub.add_parser("delete")
    p.add_argument("fingerprint")
    p = cert_sub.add_parser("x509", help="inspect a real X.509 cert")
    p.add_argument("file")

    p = sub.add_parser("manifest-sign", help="sign a whole folder")
    p.add_argument("folder")
    p.add_argument("--identity", default="")
    p.add_argument("--password", default="")
    p = sub.add_parser("manifest-verify", help="verify a signed folder")
    p.add_argument("folder")

    sub.add_parser("update", help="check for a newer version")
    sub.add_parser("gui", help="open the window")

    args = parser.parse_args(argv)
    vault = Vault()

    if args.command in (None, "gui"):
        from .webui import main as web_main
        return web_main()

    if args.command == "hash":
        digest, size = hash_file(args.file)
        print("%s  %s (%d bytes)" % (digest, args.file, size))
        return 0
    if args.command == "sign":
        fp = _pick_identity(vault, args.identity)
        cert, seed = vault.get_seed(fp, args.password)
        payload, out = sign_file(args.file, cert, seed,
                                 args.out or None)
        print("signed by %s" % payload["signer"]["subject"])
        print("sha256 %s" % payload["sha256"])
        print("signature file: %s" % out)
        return 0
    if args.command == "verify":
        result = verify_file(args.file, args.sig or None, vault=vault)
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0 if result["verdict"].startswith("valid") else 1
    if args.command == "os-verify":
        print(json.dumps(probe_os_signature(args.file),
                         ensure_ascii=False, indent=2))
        return 0
    if args.command == "manifest-sign":
        fp = _pick_identity(vault, args.identity)
        cert, seed = vault.get_seed(fp, args.password)
        signed, out = sign_manifest(args.folder, cert, seed)
        print("signed %d files -> %s" % (len(signed["files"]), out))
        return 0
    if args.command == "manifest-verify":
        result = verify_manifest(args.folder, vault=vault)
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0 if result["ok"] else 1
    if args.command == "update":
        print(json.dumps(updates.check_software_update(),
                         ensure_ascii=False, indent=2))
        return 0
    if args.command == "cert":
        if args.cert_command == "create":
            usages = ["file-signing", "code-signing"]
            if args.ca:
                usages.append("ca")
            cert = vault.create_identity(args.name, args.org, args.days,
                                         usages=tuple(usages),
                                         password=args.password)
            print("created identity: %s" % cert["subject"])
            print("fingerprint: %s" % cert["fingerprint"])
            return 0
        if args.cert_command == "list":
            for item in vault.list_identities():
                cert = item["cert"]
                print("[identity] %s  %s  %s, %d days left%s" % (
                    cert["subject"], cert["fingerprint"], item["status"],
                    item["days_left"],
                    " (encrypted)" if item["encrypted"] else ""))
            for item in vault.list_certs():
                cert = item["cert"]
                print("[cert] %s  %s  %s, %d days left, trusted=%s" % (
                    cert["subject"], cert["fingerprint"], item["status"],
                    item["days_left"], item["trusted"]))
            return 0
        if args.cert_command == "export":
            for item in vault.list_identities() + vault.list_certs():
                if args.fingerprint in (
                        item["cert"]["fingerprint"],
                        item["cert"]["fingerprint"].replace(":", "")[:16].lower()):
                    text = export_cert_text(item["cert"])
                    if args.out:
                        Path(args.out).write_text(text, encoding="utf-8")
                        print("exported -> %s" % args.out)
                    else:
                        print(text)
                    return 0
            print("certificate not found", file=sys.stderr)
            return 1
        if args.cert_command == "import":
            cert = import_cert_text(
                Path(args.file).read_text(encoding="utf-8"))
            vault.add_cert(cert, trusted=True)
            print("imported & trusted: %s (%s)" % (
                cert["subject"], cert["fingerprint"]))
            return 0
        if args.cert_command == "delete":
            done = (vault.delete_identity(args.fingerprint)
                    or vault.delete_cert(args.fingerprint))
            print("deleted" if done else "not found")
            return 0 if done else 1
        if args.cert_command == "x509":
            info = parse_x509(Path(args.file).read_bytes())
            print(json.dumps(info, ensure_ascii=False, indent=2))
            return 0
        cert.print_help()
        return 2
    parser.print_help()
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
