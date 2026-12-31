# Copyright (c) 2026 离雨 / Muse (GitHub: 3141156041-create)
# SPDX-License-Identifier: MIT · Watermark: MUSE-WM-4d0ff2ce-6b40ac08
"""Tk fallback window (``--tk``): hash + verify a file quickly."""
import tkinter as tk
from tkinter import filedialog, messagebox

from .certs import Vault
from .signing import hash_file, verify_file


def main(argv=None):
    root = tk.Tk()
    root.title("Sign Guard")
    root.geometry("560x360")
    label = tk.Label(root, text="Sign Guard — 文件签名校验",
                     font=("", 16, "bold"))
    label.pack(pady=18)
    out = tk.Text(root, height=10, wrap="word")
    out.pack(fill="both", expand=True, padx=16)

    def show(text):
        out.delete("1.0", "end")
        out.insert("end", text)

    def do_hash():
        path = filedialog.askopenfilename()
        if path:
            digest, size = hash_file(path)
            show("%s\nSHA-256: %s\n%d bytes" % (path, digest, size))

    def do_verify():
        path = filedialog.askopenfilename()
        if not path:
            return
        try:
            result = verify_file(path, vault=Vault())
            show("verdict: %s\nsigner: %s\n%s" % (
                result["verdict"], result["signer"],
                "\n".join(result["reasons"])))
        except Exception as exc:
            messagebox.showerror("Sign Guard", str(exc))

    tk.Button(root, text="文件指纹 (SHA-256)", command=do_hash).pack(pady=6)
    tk.Button(root, text="校验签名 (.sig.json)", command=do_verify).pack(pady=6)
    root.mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
