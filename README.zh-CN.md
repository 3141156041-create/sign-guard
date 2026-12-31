# 签名管家 — 文件签名 · 签名校验 · 证书管理

**给任何文件签名、证明它没被改过、管理你的证书——全部在本机、离线、零依赖。**

- **一键签名**：拖入文件，得到分离式 `.sig.json`（SHA-256 指纹 +
  Ed25519 签名 + 签名者证书）。
- **一键校验**：签名真伪、文件是否被改、证书是否过期、签名者是否
  在信任列表，分别报告——文件被改或签名伪造立刻能看出来。
- **证书管理**：创建签名身份（私钥只存本机保险库，可设密码加密）、
  导出/导入证书、信任列表、过期提醒、CA 签发与证书链校验。
- **真实 X.509 查看**：拖入 `.pem` / `.der` / `.crt` 查看主题、
  颁发者、有效期、算法与 SHA-256 指纹。
- **系统签名检测**：Windows Authenticode / macOS codesign 状态，
  如实报告。
- **整文件夹清单签名**：给整个发布文件夹签名，之后逐文件校验
  （`manifest-sign` / `manifest-verify`）。
- 简约窗口、深色自动适配、**10 大语言**、在线更新检查。

诚实边界：这是本机信任签名，适合自己的文件/软件发布；不能替代
购买的系统级代码签名/开发者证书。

## 快速开始

从 Releases 下载安装包双击打开，或源码运行：

```bash
PYTHONPATH=src python3 -m sign_guard cert create --name "你的名字"
PYTHONPATH=src python3 -m sign_guard sign app.exe
PYTHONPATH=src python3 -m sign_guard verify app.exe
```

## 版权

Copyright (c) 2026 离雨 / Muse (GitHub: 3141156041-create)。MIT，
见 LICENSE / NOTICE.md。水印：MUSE-WM-4d0ff2ce-6b40ac08。
