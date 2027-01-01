# Copyright (c) 2026 离雨 / Muse (GitHub: 3141156041-create)
# SPDX-License-Identifier: MIT · Watermark: MUSE-WM-4d0ff2ce-6b40ac08
"""Clean minimal desktop window: sign, verify, certificates.

Zero dependencies.  Serves the single-file page on 127.0.0.1 and opens
it like a native app (pywebview if installed, else Edge/Chrome
``--app`` window, else default browser).  All signing happens locally;
private keys never leave the vault on this computer.  The page pings
the server; when the window closes the pings stop and we exit.
"""
import base64
import json
import os
import platform
import shutil
import subprocess
import sys
import threading
import time
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from . import __version__, updates
from .app_html import HTML
from .certs import Vault, import_cert_text, parse_x509
from .i18n import UI
from .signing import hash_bytes, probe_os_signature, sign_bytes
from .signing import verify_signature_doc

TITLE = "签名管家"
MAX_UPLOAD = 96 * 1024 * 1024
_ICON_SVG = (
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1024 1024">'
    '<defs><linearGradient id="g" x1="0" y1="0" x2="1" y2="1">'
    '<stop offset="0" stop-color="#2FB8A6"/>'
    '<stop offset="1" stop-color="#0B6E8C"/></linearGradient>'
    '<clipPath id="c"><rect width="1024" height="1024" rx="232"/>'
    '</clipPath></defs><g clip-path="url(#c)">'
    '<rect width="1024" height="1024" fill="url(#g)"/>'
    '<ellipse cx="512" cy="-145" rx="772" ry="475" fill="#fff" '
    'opacity="0.16"/><ellipse cx="512" cy="1210" rx="772" ry="450" '
    'fill="#000" opacity="0.10"/></g>'
    '<g stroke="#fff" stroke-width="52" stroke-linecap="round" '
    'stroke-linejoin="round" fill="none">'
    '<path d="M512 196 L764 276 C764 560 664 724 512 828 '
    'C360 724 260 560 260 276 Z"/>'
    '<path d="M398 516 L482 600 L634 428" stroke-width="62"/>'
    '</g></svg>'
)

_last_ping = time.time()


def render_html():
    return (HTML.replace("__UI_JSON__", json.dumps(UI, ensure_ascii=False))
            .replace("__ICON_SVG__", _ICON_SVG))


def _state(vault):
    return {
        "version": __version__,
        "platform": "%s %s" % (platform.system(), platform.machine()),
        "identities": vault.list_identities(),
        "certs": vault.list_certs(),
    }


def handle_api(vault, path, body):
    """Pure request handler (unit-testable). Returns (status, dict)."""
    try:
        if path == "/api/state":
            return 200, _state(vault)
        if path == "/api/sign":
            data = base64.b64decode(body.get("data_b64", ""))
            if len(data) > MAX_UPLOAD:
                raise ValueError("file too large for window; use CLI")
            cert, seed = vault.get_seed(body.get("fingerprint", ""),
                                        body.get("password", ""))
            signature = sign_bytes(body.get("name", "file"), data,
                                   cert, seed)
            return 200, {"signature": signature}
        if path == "/api/verify":
            data = base64.b64decode(body.get("data_b64", ""))
            if len(data) > MAX_UPLOAD:
                raise ValueError("file too large for window; use CLI")
            doc = json.loads(body.get("sig_text", "{}"))
            result = verify_signature_doc(
                doc, hash_bytes(data), len(data), vault=vault)
            result["actual_sha256"] = hash_bytes(data)
            return 200, {"result": result}
        if path == "/api/hash":
            data = base64.b64decode(body.get("data_b64", ""))
            return 200, {"sha256": hash_bytes(data), "size": len(data)}
        if path == "/api/certs/create":
            name = str(body.get("name", "")).strip()
            if not name:
                raise ValueError("name is required")
            cert = vault.create_identity(
                name, str(body.get("org", "")).strip(),
                max(1, int(body.get("days", 365))),
                password=str(body.get("password", "")))
            return 200, {"cert": cert, **_state(vault)}
        if path == "/api/certs/import":
            cert = import_cert_text(body.get("text", ""))
            vault.add_cert(cert, trusted=True)
            return 200, {"cert": cert, **_state(vault)}
        if path == "/api/certs/action":
            action = body.get("action")
            fp = body.get("fingerprint", "")
            if action == "del-id":
                vault.delete_identity(fp)
            elif action == "del-cert":
                vault.delete_cert(fp)
            elif action == "trust":
                vault.set_trusted(fp, bool(body.get("value")))
            else:
                raise ValueError("unknown action")
            return 200, _state(vault)
        if path == "/api/x509":
            data = base64.b64decode(body.get("data_b64", ""))
            return 200, {"info": parse_x509(data)}
        if path == "/api/os-probe":
            target = str(body.get("path", "")).strip()
            if not target or not os.path.exists(target):
                raise ValueError("path does not exist on this computer")
            return 200, {"result": probe_os_signature(target)}
        if path == "/api/update":
            return 200, updates.check_software_update()
        if path == "/api/update/download":
            info = updates.check_software_update()
            if not info.get("asset"):
                raise ValueError("no download for this system yet")
            dest = updates.download_update(info["asset"])
            updates.open_path(os.path.dirname(dest))
            return 200, {"downloaded": dest}
        return 404, {"error": "not found"}
    except Exception as exc:
        return 400, {"error": str(exc)}


def make_handler(vault):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def _send(self, status, body, content_type="application/json"):
            raw = body if isinstance(body, bytes) else json.dumps(
                body, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", content_type + "; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self):
            global _last_ping
            if self.path in ("/", "/index.html"):
                self._send(200, render_html().encode("utf-8"), "text/html")
            elif self.path == "/api/ping":
                _last_ping = time.time()
                self._send(200, {"ok": True})
            elif self.path == "/api/state":
                status, payload = handle_api(vault, self.path, {})
                self._send(status, payload)
            elif self.path == "/api/update":
                status, payload = handle_api(vault, self.path, {})
                self._send(status, payload)
            else:
                self._send(404, {"error": "not found"})

        def do_POST(self):
            global _last_ping
            _last_ping = time.time()
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length) if length else b"{}"
            try:
                body = json.loads(raw.decode("utf-8"))
            except Exception:
                body = {}
            status, payload = handle_api(vault, self.path, body)
            self._send(status, payload)

    return Handler



def _browser_candidates():
    """Edge/Chrome 可执行文件候选。

    Windows 上 Edge/Chrome 通常不在 PATH 里，只用 shutil.which 会找不到，
    然后误跳默认浏览器；必须查 Program Files / LOCALAPPDATA 固定位置。
    """
    names = []
    if sys.platform.startswith("win"):
        for root in (os.environ.get("ProgramFiles(x86)", ""),
                     os.environ.get("ProgramFiles", ""),
                     os.environ.get("LOCALAPPDATA", "")):
            if root:
                names += [os.path.join(
                    root, r"Microsoft\Edge\Application\msedge.exe"),
                    os.path.join(
                        root, r"Google\Chrome\Application\chrome.exe")]
        names += ["msedge", "chrome"]
    elif sys.platform == "darwin":
        names += ["/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
                  "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
                  "microsoft-edge", "google-chrome"]
    else:
        names += ["microsoft-edge", "google-chrome", "google-chrome-stable",
                  "chromium", "chromium-browser", "brave-browser"]
    found = []
    for name in names:
        try:
            path = name if os.path.isfile(name) else shutil.which(name)
        except Exception:
            path = None
        if path and path not in found:
            found.append(path)
    return found


def _open_window(url):
    try:
        import webview
        webview.create_window(TITLE, url, width=1180, height=800)
        webview.start()
        return True
    except Exception:
        pass
    for exe in _browser_candidates():
        # 独立 profile：已开着 Edge/Chrome 时 --app 也开独立应用窗口，
        # 不会把页面塞进已有浏览器窗口/标签页。
        profile = Path.home() / ".cache" / "sign-guard" / "browser-profile"
        try:
            profile.mkdir(parents=True, exist_ok=True)
            subprocess.Popen([exe, "--app=" + url,
                              "--window-size=1180,800",
                              "--user-data-dir=" + str(profile),
                              "--no-first-run", "--disable-extensions"],
                             stdin=subprocess.DEVNULL,
                             stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL)
            return False
        except Exception:
            continue
    webbrowser.open(url)
    return False

def main(argv=None):
    vault = Vault()
    server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(vault))
    port = server.server_address[1]
    url = "http://127.0.0.1:%d/" % port
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    global _last_ping
    started = time.time()
    _last_ping = started
    if _open_window(url):
        server.shutdown()
        return 0
    # 首次 ping 前给足冷启动时间；之后关窗 ping 停 25 秒自动退出。
    seen_ping = False
    while True:
        if _last_ping > started:
            seen_ping = True
        if seen_ping and time.time() - _last_ping > 25:
            break
        if not seen_ping and time.time() - started > 180:
            break
        time.sleep(1)
    server.shutdown()
    return 0


def self_test():
    import tempfile
    html = render_html()
    assert "__UI_JSON__" not in html and "签名管家" in html and "Sign Guard" in html
    with tempfile.TemporaryDirectory() as tmp:
        vault = Vault(root=tmp)
        cert = vault.create_identity("Self Test", days=30)
        data = base64.b64encode(b"hello sign guard").decode()
        status, payload = handle_api(vault, "/api/sign", {
            "name": "a.txt", "data_b64": data,
            "fingerprint": cert["fingerprint"]})
        assert status == 200, payload
        status, payload = handle_api(vault, "/api/verify", {
            "name": "a.txt", "data_b64": data,
            "sig_text": json.dumps(payload["signature"])})
        assert status == 200 and payload["result"]["verdict"] == \
            "valid-trusted", payload
    print("self-test OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
