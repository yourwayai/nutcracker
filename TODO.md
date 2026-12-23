# Nutcracker 待办与优化清单 (Backlog & Roadmap)

本项目在自动化测试回归与沙箱实测过程中，梳理出以下待优化事项。本文档记录了**所有已完成的修复与优化项**，供后续回顾与持续演进。

---

## ✅ 已完成优化

- [x] **1. 端口与数据文件硬编码修复，实现零污染测试隔离**
  - **完成时间**：2026-11-13
  - **对应提交**：`e1e3d94`, `9ee32bf`
  - **核心成果**：
    - Python 服务端实现 `get_vault_file()`、`get_vault_dir()`、`get_configured_port()` 动态获取与 CLI 参数扩展（`--port`, `--vault-file`, `--vault-dir`, `--no-browser`）。
    - Tauri Rust 原生内核增加 `NUTCRACKER_VAULT_FILE` 与 `NUTCRACKER_VAULT_DIR` 拦截与单测覆盖。
    - 测试框架引入 `find_free_port()` 动态申请空闲端口，新增 `test_00_port_and_vault_isolation` 断言，确保 100% 不触碰生产金库 `~/.nutcracker/vault.enc`。

- [x] **2. Linux 无头沙箱 / CI 环境智能无头探测与参数统一 (Headless Auto-Detection)**
  - **完成时间**：2026-11-17
  - **对应提交**：`8fe8a69`
  - **核心成果**：
    - Python 服务端实现 `is_headless()` 智能探测，自动识别无 GUI 显示服务器（非 macOS 且无 `DISPLAY`/`WAYLAND_DISPLAY`）、常见 CI 环境变量（`CI`、`GITHUB_ACTIONS`、`GITLAB_CI` 等）、非交互 TTY 管道（`not sys.stdin.isatty()`）以及显式配置。
    - 统一支持 `--headless` 作为 `--no-browser` 的常用 CLI 别名，并支持 `NUTCRACKER_HEADLESS` 环境变量。
    - 智能无头降级，控制台友好输出 `"Headless environment detected. Serving API at http://localhost:<port> without GUI."` 并跳过浏览器唤醒；同时扩充了跨平台（macOS / Linux `xdg-open` / `webbrowser`）桌面打开降级链。
    - 新增 `test_07_headless_auto_detection` 与 `test_08_cli_headless_flag_and_log` 自动化测试用例，回归测试套件扩展至 16 个用例。

- [x] **3. API 错误契约标准化与错误码机制 (Standardized API Error Codes)**
  - **完成时间**：2026-11-19
  - **核心成果**：
    - 统一错误返回结构：`{ "ok": false, "code": "...", "error": "..." }`，彻底消除基于纯字符串判定破坏的风险；
    - 规范错误枚举常量：`AUTH_FAILED`（认证解密失败）、`VAULT_CORRUPTED`（数据损坏或截断）、`VAULT_NOT_FOUND`（金库文件未找到）、`INVALID_ARGUMENT`（参数缺失或非法格式）、`INTERNAL_ERROR` 与 `UNKNOWN_ENDPOINT`；
    - Tauri Rust 原生内核定义强类型 `enum VaultError` 并实现 `serde::Serialize`、`Deref<Target = str>`、`Display` 与 `std::error::Error`，双端错误码完全镜像对齐且 100% 向后兼容；
    - 新增 `test_09_api_standardized_error_codes` 与 `test_vault_error_standardized_contract` 自动化测试用例，回归测试套件扩展至 17 个用例（Rust 原生 9 个用例）。

- [x] **4. 跨平台 Cargo / Rust 工具链自适应探测 (Robust Toolchain Discovery)**
  - **完成时间**：2026-11-25
  - **核心成果**：
    - `tests/test_cross_compatibility.py` 实现 `get_cargo_fallback_dirs()`、`discover_cargo_binary()` 与 `format_cargo_missing_guidance()`。
    - 优先探测 `$CARGO_HOME/bin` 与 `PATH`，并遍历 `~/.cargo/bin`、`$XDG_DATA_HOME/cargo/bin`、`~/.local/share/cargo/bin`、`~/.asdf/shims`、`~/.local/share/mise/shims`、`/opt/homebrew/bin`、`/usr/local/bin` 及 Windows `%USERPROFILE%\.cargo\bin`；同时在调用 `cargo test` 时自动将探测到的工具链 `bin` 目录注入子进程 `PATH`，避免沙箱环境漏检 `rustc`。
    - 当未检测到 Cargo 时输出清晰的 `rustup` 安装命令与 `CARGO_HOME`/`PATH` 配置指引后优雅跳过。
    - 新增 `TestCargoToolchainDiscovery` 3 项自动化单元测试，回归测试套件扩展至 20 个用例。

- [x] **5. 内存安全深度防御与加解密模糊测试 (Memory Zeroization & Cryptographic Fuzzing)**
  - **完成时间**：2026-11-25
  - **核心成果**：
    - 在 [`src-tauri/Cargo.toml`](src-tauri/Cargo.toml) 引入 `zeroize` crate（`v1.9`），将密码学核心模块抽离至 [`src-tauri/src/crypto.rs`](src-tauri/src/crypto.rs) 并通过 [`src-tauri/src/lib.rs`](src-tauri/src/lib.rs) 暴露；
    - `derive_key()` 返回 `Zeroizing<[u8; 32]>`，[`src-tauri/src/main.rs`](src-tauri/src/main.rs) 中各 Tauri 命令对 `password`、`old_password`、`new_password` 及加解密中间明文 JSON 均采用 `Zeroizing<String>` 托管，并在 `decrypt()` UTF-8 解析失败时主动擦除解码缓冲区，确保敏感数据在作用域结束或异常返回时立即覆写清零；
    - 新增 [`src-tauri/fuzz/Cargo.toml`](src-tauri/fuzz/Cargo.toml) 与 [`src-tauri/fuzz/fuzz_targets/decrypt_fuzz.rs`](src-tauri/fuzz/fuzz_targets/decrypt_fuzz.rs) 标准 `cargo-fuzz` / `libfuzzer-sys` 目标，同时在 Rust 与 Python 单元测试中内置确定性畸形输入模糊测试（边界长度、全量截断/单比特变异、合法密文包裹非法 UTF-8）与 5,200+/5,500 条 API Key 大规模金库轮换及 `0600` 原子写入稳定性压力测试，全量回归套件扩展至 22 个用例（Rust 原生 12 个用例）。

---

## 🎯 迭代推进节奏建议

| 优化项 | 状态 | 推荐版本 | 预计工时 | 依赖与影响 |
|:---|:---:|:---|:---|:---|
| **#2 无头环境自动探测** | ✅ 已完成 | v0.1.1 | 0.5 天 | 仅改动 `server.py`，无破坏性影响 |
| **#3 API 错误码标准化** | ✅ 已完成 | v0.1.1 | 1 天 | 统一 Python 与 Rust 错误契约并扩充单测 |
| **#4 Cargo 路径自适应** | ✅ 已完成 | v0.1.1 | 0.5 天 | 仅改动测试脚本，扩充工具链探测单测 |
| **#5 内存清零与 Fuzz** | ✅ 已完成 | v0.2.0 | 1.5 天 | 引入 `zeroize`、`cargo-fuzz` 目标及 5,000+ 条目压测 |

---

## 🚀 v0.3+ 后续路线图 (Roadmap)

> 当前基线（2026-12-23）：Python 回归 28 项（含 3 项 Node 密码工具单测）、Rust 原生 15 项，CI 已覆盖测试、Ruff、rustfmt 与 Clippy。
> 上述历史条目中的用例数为当时的记录，不代表当前数量。

### v0.2.x — 收尾与加固（2026-12-19 已完成）
- [x] 加固 `save_vault` 写入前密码校验、明文导出 `0600`、本地服务 Host/Origin 白名单
- [x] 密码策略（后端 8 位、空格统一处理）、导出弹窗、GitHub Actions CI、提交 `Cargo.lock`
- [x] 清理 Electron 遗留代码、固定向量跨运行时测试、临时文件创建即 `0600`、前端保存失败回滚
- [x] 官网与 README 文案对齐实际功能；显式 CSP；Ruff / rustfmt / Clippy 接入 CI

### v0.3 — 快速呼出与安全锁定（核心体验，已完成）
- [x] 全局快捷键 `Ctrl/Cmd+Shift+N` 呼出 / 隐藏窗口（Tauri 原生，`tauri-plugin-global-shortcut`）
- [x] 系统托盘常驻：左键切换窗口，右键菜单支持显示/隐藏、锁定、退出；关闭窗口改为隐藏到托盘
- [x] 空闲超时自动锁定（1 / 5 / 15 / 30 分钟可配置，默认 5 分钟），窗口隐藏或页面不可见时立即锁定；启动默认显示解锁页
- [x] 剪贴板复制后 30 秒自动清空，锁定时立即清空
- [x] 页面内快捷键 `Ctrl/Cmd+Shift+K` 聚焦搜索、`Ctrl/Cmd+Shift+L` 锁定（浏览器备用模式同样可用）
- [x] 系统锁屏 / 休眠事件触发锁定：后台监控线程对比墙钟与单调时钟识别睡眠唤醒（全平台），macOS 通过 `ioreg` 轮询 `CGSSessionScreenIsLocked` 识别锁屏
- [x] 搜索覆盖备注字段；收藏置顶、最近使用视图与排序、批量选择后批量删除 / 移动分类
- [x] 预置平台分类与图标/品牌配色（OpenAI、Anthropic、AWS、GitHub、Stripe、Google、Groq 等），新增条目按平台自动归类并保留自定义分类

### v0.4 — 安全升级与导入迁移
- [ ] 新金库使用 Argon2id，兼容旧 PBKDF2 金库并支持平滑迁移
- [ ] Touch ID / 系统钥匙串快捷解锁（主密码仍为根凭据）
- [x] 主密码强度评估与生成器（`src/renderer/password-tools.js`，创建金库、修改密码、导出弹窗均带强度条）；支持加密格式导出（`.ncexport` 信封：AES-256-GCM + PBKDF2-HMAC-SHA256 310,000 次，可选独立导出口令或复用主密码，Python/Rust 双端格式一致）
- [ ] 从 `.env`、JSON、1Password / Bitwarden CSV 导入
- [ ] 加密备份与恢复、金库历史快照（保持零知识）

### v0.5 — 开发者工作流集成
- [ ] 本地 CLI：`nutcracker get <platform>`、`nutcracker run -- <cmd>` 按需注入环境变量
- [ ] 将现有 HTTP 服务抽象为正式本地 API / Unix Socket，供脚本与工具安全取用
- [ ] IDE 插件（VS Code 环境变量面板）与浏览器扩展探索

### v1.0 — 平台与分发
- [ ] 抽象跨平台文件权限层，支持 Windows（当前 Rust 端依赖 Unix 权限 API）
- [ ] Tauri updater + 签名校验；macOS 签名与公证
- [ ] Release 自动化：打 tag 时由 CI 构建四端安装包并上传
- [ ] Homebrew tap / Scoop 分发渠道
- [ ] 前端 Vitest + Playwright 端到端测试；解锁耗时与内存基准
- [ ] `SECURITY.md`、`CONTRIBUTING.md`、Issue 模板、官网文档与更新日志（中英双语）
