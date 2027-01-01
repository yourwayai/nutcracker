<div align="center">
  <img src="assets/logo.png" alt="Nutcracker Logo" width="260" style="border-radius: 24px;" />
  <h1>Nutcracker 🔐</h1>
  <p><strong>基于 Tauri v2 + Rust 构建的超轻量、金融级安全本地 API 密钥管理器</strong></p>
  <p><em>“如同星鸦在荒野中藏匿数万颗种子并精准取回，Nutcracker 以极高精度安全加密、存储和检索你的所有 API 密钥。”</em></p>

  <p>
    <a href="https://ntcrkr.app.tc/">🌐 项目官网</a> •
    <a href="README.md">English</a> •
    <a href="README_CN.md">简体中文</a>
  </p>

  <p>
    <a href="https://ntcrkr.app.tc/"><img src="https://img.shields.io/badge/官网-ntcrkr.app.tc-2563eb?style=flat-square" alt="项目官网" /></a>
    <img src="https://img.shields.io/badge/平台支持-macOS%20%7C%20Linux-blue?style=flat-square" alt="平台" />
    <img src="https://img.shields.io/badge/架构选型-Tauri%20v2%20%2B%20Rust-orange?style=flat-square" alt="架构" />
    <img src="https://img.shields.io/badge/加密算法-AES--256--GCM-green?style=flat-square" alt="加密" />
    <img src="https://img.shields.io/badge/密钥衍生-Argon2id%20%7C%20PBKDF2-purple?style=flat-square" alt="KDF" />
    <img src="https://img.shields.io/badge/常驻内存-~30MB-emerald?style=flat-square" alt="内存" />
  </p>

  <p>
    <img src="assets/banner.jpg" alt="Nutcracker Banner" width="100%" style="border-radius: 16px;" />
  </p>
</div>

---

## 🌟 为什么需要 Nutcracker？

在当前 AI 与云原生开发时代，大部分主流平台（OpenAI、Anthropic、Google Gemini、AWS、GitHub 等）的 **API Key 在生成时均“仅展示一次”**。许多开发者习惯将其随手记在明文文本、备忘录或未加密的环境变量配置文件中，极易引发严重凭据泄露。

**Nutcracker**（星鸦）专为解决这一痛点而生：
- **纯本地私有**：零云端依赖、零数据遥测上报，密钥完全保存在本地受保护的加密金库中。
- **即开即用**：毫秒级极速呼出，一键复制，不再为翻找历史 Key 或反复重新生成凭证而烦恼。

---

## 🛡️ 架构与安全特性

- **Tauri v2 + Rust 原生极轻桌面引擎**：
  - 直接调用系统原生渲染内核（macOS WKWebView / Linux WebKitGTK），彻底告别传统 Electron 庞大的 Chromium/Node.js 运行时负担。
  - **极致轻量**：启动时间 < 50ms，常驻内存仅约 **30MB**。
  - **安装包体积小巧**：Linux `.deb` 安装包仅 **3.6 MB**，macOS `.zip` 仅 **6.8 MB**。
- **高安全级别加密实现**：
  - **AES-256-GCM** 认证对称加密，防篡改、防伪造。
  - **Argon2id** 密钥衍生（抗 GPU/ASIC 的内存硬算法，19 MiB / 2 轮），所有新建及改密后的金库默认使用；旧金库继续兼容 **PBKDF2-HMAC-SHA256**（310,000 次迭代），可正常解锁并在设置中一键平滑升级为 Argon2id（修改主密码时也会自动升级）。
  - 带版本号的金库文件头（`NCKV` v3，自描述 KDF 参数），文件头作为 AES-GCM 的 AAD 参与认证——被篡改的文件头（例如被削弱的 Argon2id 参数或被改写的版本号）会通不过认证，而不是被当作真实参数解析。v2 文件在下一次保存时自动升级，旧 PBKDF2 金库可一键升级。Rust 原生内核与 Python 备用运行时格式完全一致。
  - 采用 POSIX `0600` 专用安全文件权限与**原子替换写入**（Atomic Swap），防止断电或意外退出导致金库损坏；修改主密码、升级 KDF 或覆盖式导入前会自动保留一份 `vault.enc.bak` 快照（同样 `0600`）。主密码或 KDF 变更后快照会同步重新加密（已作废的旧密码无法再解开任何副本），并在 7 天后自动删除。
- **现代化暗色交互界面**：
  - 预置平台分类与图标/品牌配色（OpenAI、Anthropic、AWS、GitHub、Stripe、Google、Groq 等），同时支持自定义分类；新增条目自动归类。
  - 支持按平台、标签、分类及备注进行实时模糊搜索；收藏置顶，并提供按最近使用排序的“最近使用”视图。
  - 敏感凭据默认脱敏掩码展示，支持一键点击直拷剪贴板；支持批量选择后删除或批量移动分类。
  - 支持金库主密码在线修改，内置主密码强度评估与密码生成器（加密随机 20 位强密码）。
  - 支持明文 JSON 导出，以及可移植的 AES-256-GCM 加密导出（`.ncexport`，PBKDF2-HMAC-SHA256 310,000 次迭代，可选独立导出口令或复用主密码）。
  - 支持从 `.ncexport` 加密导出（导出口令或主密码）、Nutcracker JSON 导出以及 `.env` 文件批量导入（`KEY=VALUE`，自动忽略注释与空行，按 `OPENAI_`、`AWS_`、`GITHUB_` 等前缀推断平台），提供「合并去重」与「覆盖替换」两种模式。
- **极速呼出与安全默认行为**：
  - 全局快捷键 **Ctrl/Cmd+Shift+N** 与系统托盘：随时呼出/隐藏窗口；点击关闭按钮时隐藏到托盘而非退出程序。
  - 可配置空闲自动锁定（1 / 5 / 15 / 30 分钟或永不锁定）；窗口隐藏或页面不可见时立即锁定。
  - 系统锁屏（macOS）或从休眠/睡眠唤醒（全平台）时自动锁定金库。
  - 复制的密钥 30 秒后自动从剪贴板清除（期间你复制的其他内容不会被误删）；锁定时立即清空剪贴板。桌面端由原生层直接操作剪贴板，窗口隐藏或失焦时同样生效；浏览器会拒绝来自失焦标签页的剪贴板写入，因此 Python/浏览器模式下只能尽力而为。剪贴板管理器（Raycast、Maccy、Alfred 等）可能仍保留各自的历史记录。
  - 页面内快捷键：**Ctrl/Cmd+Shift+K** 聚焦搜索，**Ctrl/Cmd+Shift+L** 锁定金库（原生与浏览器模式通用）。
- **跨平台与双运行时数据互通**：
  - 原生支持 **macOS（Apple Silicon M系列及 Intel 架构）** 和 **Linux（x86_64）**。
  - 具备 Rust 原生内核与 Python 3 备用双运行时，经完备回归测试，两套环境生成的加密金库可 100% 互相解密，绝不产生厂商锁死。

---

## 🚀 快速开始

### 1. 预编译安装包直接下载

最新版本（**v0.6.0**）的安装包由 GitHub Actions 在推送 `v*` tag 时自动构建并上传至 GitHub Releases：

- **macOS（Apple Silicon / arm64）**：
  - 📀 [Nutcracker-v0.6.0-arm64.dmg](https://github.com/yourwayai/nutcracker/releases/download/v0.6.0/Nutcracker-v0.6.0-arm64.dmg) — 打开后直接拖动到 `Applications` 即可安装。
  - 📦 [Nutcracker-v0.6.0-arm64.zip](https://github.com/yourwayai/nutcracker/releases/download/v0.6.0/Nutcracker-v0.6.0-arm64.zip) — 免安装便携压缩包。
- **Linux（x86_64）**：
  - 🐧 [nutcracker_0.6.0_amd64.deb](https://github.com/yourwayai/nutcracker/releases/download/v0.6.0/nutcracker_0.6.0_amd64.deb) — Debian / Ubuntu 用户：`sudo dpkg -i nutcracker_0.6.0_amd64.deb`
  - 📦 [Nutcracker-v0.6.0-linux-x86_64.tar.gz](https://github.com/yourwayai/nutcracker/releases/download/v0.6.0/Nutcracker-v0.6.0-linux-x86_64.tar.gz) — 通用 Linux 便携包，内含可执行文件、README 与 LICENSE。
- 🔐 [SHA256SUMS.txt](https://github.com/yourwayai/nutcracker/releases/download/v0.6.0/SHA256SUMS.txt) — 所有发布文件的校验和，可用 `shasum -a 256 -c SHA256SUMS.txt`（macOS）或 `sha256sum -c SHA256SUMS.txt`（Linux）校验。自 v0.6.0 起，发布工作流还会对校验和文件做无密钥（keyless）签名并记录到 Rekor 透明日志；若发布页附有 `SHA256SUMS.txt.sig` 与 `SHA256SUMS.txt.pem`，可这样验证：
  ```bash
  cosign verify-blob \
    --certificate-identity https://github.com/yourwayai/nutcracker/.github/workflows/release.yml \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com \
    --signature SHA256SUMS.txt.sig --certificate SHA256SUMS.txt.pem SHA256SUMS.txt
  ```

> **macOS Gatekeeper 提示**：当前发布包尚未进行代码签名与公证——配置好仓库 secrets `APPLE_CERTIFICATE`、`APPLE_CERTIFICATE_PASSWORD`、`APPLE_SIGNING_IDENTITY`、`APPLE_ID`、`APPLE_PASSWORD`、`APPLE_TEAM_ID` 后，发布工作流会自动签名并公证——因此首次打开可能提示“无法验证开发者”。请先用 `SHA256SUMS.txt` 校验下载，再前往 **系统设置 → 隐私与安全性 → 仍要打开**。`xattr -dr com.apple.quarantine /Applications/Nutcracker.app` 也可行，但它会对整个应用关闭 Gatekeeper 检查，仅建议在校验通过后使用。

### 2. 源码构建与运行

如果你希望从源码运行或二次开发：

```bash
# 克隆仓库
git clone https://github.com/yourwayai/nutcracker.git
cd nutcracker

# 方式 A：通过快捷启动脚本运行（优先调用已编译 Release 原生程序）
./run.sh

# 方式 B：直接通过 Cargo 运行 Tauri 原生桌面端
cargo run --release --manifest-path src-tauri/Cargo.toml

# 方式 C（macOS）：在访达（Finder）中直接双击 Nutcracker.command
```

> Python 备用运行时（以及测试套件）依赖：`python3 -m pip install cryptography argon2-cffi`。

### 3. 首次使用流程

1. **创建金库**：首次打开应用时，设置你的专属 **主密码（Master Password）**（最少 10 位）。
2. **录入密钥**：点击“添加密钥”，选择分类平台并填入你的 API Key。
3. **日常调用**：需要使用时，按全局快捷键 **Ctrl/Cmd+Shift+N** 或点击托盘图标秒级呼出，用搜索框定位后点击复制；使用完毕点击左下角 **Lock** 按钮锁定金库。

### 4. 环境变量与配置选项

Nutcracker 原生支持通过环境变量与 CLI 参数灵活定制存储路径、端口与无头运行模式：

| 环境变量 | CLI 参数 | 默认值 | 功能说明 |
|:---|:---|:---|:---|
| `NUTCRACKER_PORT` | `--port, -p` | `17432` | 本地 HTTP 后端端口（传入 `0` 时由系统自动分配空闲端口） |
| `NUTCRACKER_VAULT_FILE` | `--vault-file` | `~/.nutcracker/vault.enc` | 自定义加密金库文件的完整物理路径 |
| `NUTCRACKER_VAULT_DIR` | `--vault-dir` | `~/.nutcracker` | 存储金库文件的目录路径 |
| `NUTCRACKER_NO_BROWSER` / `NUTCRACKER_HEADLESS` | `--no-browser`, `--headless` | _未设置_ (自动检测) | 禁止自启弹出浏览器。支持智能自动探测（无 DISPLAY/WAYLAND 的 Linux、CI 环境或非 TTY 管道时自动降级为无头纯 API 模式） |

上述配置在 **Tauri v2 Rust 原生内核**与 **Python 本地服务** 间均保持一致支持。

### 5. 开发者 CLI（v0.5）

原生可执行文件同时提供无界面的命令行模式（在初始化 GUI 之前即退出）：

```bash
# 列出密钥（永远不会输出密钥值）
nutcracker list
nutcracker list --platform OpenAI --json

# 输出单条密钥的值（可用平台、标签或 id 查询；多条匹配时用 --label 缩小范围）
nutcracker get GitHub
nutcracker get OpenAI --label prod

# 运行命令并按需注入环境变量（全程不落盘 .env 文件）
NUTCRACKER_MASTER_PASSWORD=... nutcracker run --platform openai -- python app.py

# 也可以通过标准输入传入主密码
printf '%s' "$PW" | nutcracker list --password-stdin
```

- **环境变量命名**：标签本身是合法环境变量名（例如从 `.env` 导入的 `OPENAI_API_KEY`）时原样使用；否则自动生成 `PLATFORM_LABEL`（如 `GITHUB_PROD_TOKEN`），冲突时追加 `_2`、`_3` 后缀。
- **保留名永不注入**：会改变子进程或其解释器行为的变量名（`LD_*`、`DYLD_*`、`PATH`、`PYTHONPATH`、`NODE_OPTIONS`、`BASH_ENV`、`NUTCRACKER_*` 等）对应的条目会被跳过并在 stderr 警告，恶意导入文件无法借标签实现代码执行。`run` 还会从子进程环境中移除 `NUTCRACKER_MASTER_PASSWORD`——主密码解锁的是整个金库，不应传递给你启动的工具。建议配合 `--platform`，让命令只拿到它需要的密钥。
- **退出码**：`0` 成功，`1` 运行时/认证错误，`2` 用法错误，`3` 无匹配，`4` 匹配到多条（候选列表输出到 stderr）。
- **跨进程锁**：所有金库操作都会对 `vault.enc.lock` 加 `flock` 建议锁（CLI 读取用共享锁，桌面端/Python 写入用排他锁），桌面端、Python 服务与 CLI 可安全共享同一金库。

---

## 🧪 自动化测试与质量保障

Nutcracker 包含覆盖 77 个测试用例（45 项 Python + 32 项 Rust）的全流程自动化回归套件，严格保证金融级加密安全、API 契约以及双运行时数据零锁死互通：

```bash
# 执行完整统一测试套件（Python + Rust + 服务端 API）
python3 tests/run_all.py

# 或直接运行 Rust 原生单元测试
cargo test --manifest-path src-tauri/Cargo.toml

# 浏览器端到端冒烟测试（Playwright + 无头 Chromium）
python3 -m pip install playwright && python3 -m playwright install chromium
python3 tests/e2e_smoke.py
```

**测试核心覆盖点：**
- **零污染动态测试隔离**：测试动态探测临时空闲端口（`find_free_port()`），将金库重定向至隔离沙箱，100% 杜绝端口碰撞及对生产数据 `~/.nutcracker/vault.enc` 的任何侵入。
- **智能无头环境探测断言**：测试 `--headless` 命令行参数与无头环境（无 DISPLAY 显示服务、CI 环境、管道/非交互 TTY）的自动识别与优雅降级控制台日志。
- **标准化结构化错误码响应**：Python 与 Rust 端强类型镜像对齐结构化响应契约（`AUTH_FAILED`、`VAULT_CORRUPTED`、`VAULT_NOT_FOUND`、`ALREADY_EXISTS`、`INVALID_ARGUMENT`），彻底消除纯字符串断言失效隐患。
- **Cargo 工具链自适应探测**：优先识别 `$CARGO_HOME/bin` 与 `PATH`，并遍历 `~/.cargo/bin`、XDG 数据目录、`asdf`/`mise` shims、Homebrew 及 `/usr/local/bin` 等跨平台路径，缺失时输出清晰 `rustup` 安装指引。
- **内存清零、模糊测试与大规模压测**：Rust 原生层通过 `zeroize` 在作用域结束时主动擦除主密码、32 字节派生密钥与明文缓冲区；内置畸形密文模糊测试、`cargo-fuzz`  harness（`src-tauri/fuzz`）以及 5,000+ 条密钥大金库轮换与原子写入压测。
- **高强度密码学校验**：Argon2id（v1.3，Rust 与 Python 共用固定跨运行时向量）与旧版 PBKDF2-HMAC-SHA256（310,000 次迭代）、AES-256-GCM 加密完整性、防单字节篡改拦截、带版本号金库头的解析/校验以及中文 UTF-8 边界测试。
- **双运行时互解验证**：确保 Python 加密的金库可被 Rust 原生层秒级读取，反之亦然。
- **金库完整生命周期**：金库创建（拒绝覆盖已有金库）、解锁失败拦截、凭证增删查改、主密码平滑轮换、明文导出与加密 `.ncexport` 导出（含导出口令校验）；同时覆盖静态资源服务、入参校验、安全响应头与并发保存串行化。
- **导入与 KDF 迁移**：`.ncexport` / Nutcracker JSON / `.env` 导入（平台前缀推断、合并去重、覆盖替换、非法输入拒绝）以及旧 PBKDF2 金库解锁与一键升级 Argon2id，双运行时均有覆盖。
- **密码工具单测**：通过 Node 校验前端密码强度评估（弱口令/常见词/序列惩罚）与密码学安全随机密码生成器。
- **Playwright 端到端冒烟测试**（`tests/e2e_smoke.py`）：在真实浏览器中覆盖创建金库、错误密码拦截、密钥新增/编辑/复制/收藏/搜索、批量删除、导出与导入（JSON、`.ncexport`、`.env`，合并与覆盖模式）、锁定按钮与快捷键、空闲自动锁定，以及旧 PBKDF2 金库一键升级 Argon2id 的完整流程。

---

## 📄 开源许可

本项目采用 [MIT 许可证](LICENSE)。保护个人隐私与敏感资产安全，从本地加密做起。
