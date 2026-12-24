<div align="center">

# Krait

**开源跨平台反恶意软件、隐蔽挖矿木马猎手与系统资源优化套件**

*基于 Rust、YARA-X、静态二进制启发式分析、空闲陷阱（Idle-Trap）行为监控与透明的系统资源管理工具，原生支持 Windows、macOS 和 Linux。*

[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Platforms](https://img.shields.io/badge/Platforms-Windows%20%7C%20macOS%20%7C%20Linux-0f172a.svg)](#跨平台支持)
[![Built with Rust](https://img.shields.io/badge/Core-Rust-dea584.svg)](ARCHITECTURE.md)
[![UI Tauri 2](https://img.shields.io/badge/Desktop-Tauri%202%20%2B%20React-24c8db.svg)](ARCHITECTURE.md)
[![Engine YARA-X](https://img.shields.io/badge/Engine-YARA--X-10b981.svg)](#krait-如何检测威胁)
[![Status](https://img.shields.io/badge/Status-积极开发中-f59e0b.svg)](#开发路线图)

[English](README.md) · [Русский](README.ru.md) · [Español](README.es.md) · **简体中文**

[系统架构](ARCHITECTURE.md) · [检测引擎](#krait-如何检测威胁) · [反隐蔽挖矿](#专为捕获隐蔽挖矿木马而生) · [系统优化](#透明的系统清理与性能优化) · [参与贡献](CONTRIBUTING.md)

</div>

---

## 为什么选择 Krait？

现代恶意软件——尤其是**隐蔽加密货币挖矿木马**、信息窃取器（Infostealer）和持久化后台脚本——专门针对常规监控做了对抗：

* 挖矿程序会检测**任务管理器**、**Process Hacker** 和**活动监视器**，一旦你打开它们，CPU/GPU 占用瞬间降至 `0%`。
* 它们等待你**离开电脑（AFK / 空闲）**时满载运行，利用双进程守护（Watchdog）防止被查杀，篡改 `hosts` 文件，甚至将自身目录加入系统自带杀毒软件的白名单。
* 与此同时，传统商业杀软往往臃肿、充斥广告与遥测，而所谓的“系统优化大师”常进行高风险的注册表清理。

**Krait** 提供更纯净的方案：使用 **Rust 高性能本地引擎** + 轻量级 **Tauri 2** 桌面界面，既能**精准捕获隐藏威胁，又能透明管控高占用进程与系统缓存**，默认零上传、零遥测。

---

## 核心功能

### 全盘恶意软件与威胁扫描
* **多层检测引擎：** 结合高速 SHA-256 哈希库（内存布隆过滤器 + `redb`，接入 MalwareBazaar）、编译后的 **YARA-X** 规则集（YARA Forge + Krait 专用反挖矿规则）、**PE / ELF / Mach-O** 静态启发式分析（`goblin`）、混淆脚本检测，以及可选的外部 **ClamAV** 联动。
* **极速增量全盘扫描：** 干净文件缓存、魔数（Magic Bytes）文件识别、操作系统数字签名校验与磁盘 I/O 限流，全盘扫描不卡顿。
* **可解释威胁评分（`0–100`）：** 拒绝黑盒误报。每条告警都会清晰列出具体命中依据（YARA 规则、高熵加壳、危险 API 导入、空闲飙升或可疑外连）。
* **加密隔离区：** 将威胁移入权限隔离、去除执行权限的 **ChaCha20-Poly1305** 加密保险库，支持一键还原或彻底清除。

### 专为捕获隐蔽挖矿木马而生
* **空闲陷阱关联器（Idle-Trap）：** 后台无窗口守护进程（`kraitd`）维护轻量级 24 小时环形缓冲，将用户空闲时长（`user_idle`）与进程级 CPU、GPU、网络突增进行关联。若某进程在你离开时满载、鼠标一动或打开监视器就瞬间归零——**其隐藏行为本身就会直接暴露它**。
* **变色龙模式与无头架构：** 守护进程无可见窗口（CPU 占用 `< 1%`）；便携救援模式（Chameleon Rescue）支持以随机进程名运行，防止被恶意软件按名称屏蔽或终止。
* **捕获“休眠中”的恶意进程：** 即使当前 CPU 为 `0%`，也能对活动进程内存（**RAM**）进行 **YARA-X** 扫描、监测 **GPU** 占用、识别伪装系统进程（如非信任路径下的 `svchost.exe`/`kworker`），并比对已知 Stratum 矿池端口与域名。
* **原子级守护进程清除：** 同时挂起（`Suspend` / `SIGSTOP`）整个恶意进程树与 Watchdog → 清除持久化项（计划任务、**WMI 订阅**、注册表、`LaunchAgents`、`systemd`、`cron`）→ 隔离二进制文件 → 终止进程 → 审计 `hosts` 与 Defender 排除项。

### 透明的系统清理与性能优化
* **资源大户猎手：** 清晰区分**恶意威胁**与**正常高耗能程序**（内存泄漏、卡死的 Electron 应用、遗忘的后台开发进程、持续写入 SSD 的进程）。
* **一键冻结与节能限流：** 在不关闭标签页的情况下挂起后台重型应用，或降低其 CPU/磁盘调度优先级（Windows `EcoQoS`、macOS `taskpolicy`、Linux `nice`/`cgroups`）。
* **启动项与持久化审计：** 跨平台统一视图，对每一项开机自启同时标注**安全风险**与**资源占用**。
* **安全存储与开发缓存清理：** 先预览后清理，专注透明可回收空间：系统临时文件、崩溃转储、浏览器缓存以及开发者缓存（`cargo`、`npm`、`pip`、`brew`、`Xcode DerivedData`、`Gradle`、悬空 Docker 缓存）。*绝不盲目修改系统注册表。*
* **NetWatch 与系统健康审计：** 实时查看进程级外连目标并匹配开源威胁情报，同时检查 `hosts` 篡改、杀软排除项、防火墙/Gatekeeper 状态、开放端口与高权限浏览器扩展。
* **智能模式：** `Standard`（标准）、`AFK Guard`（离席守护与空闲扫描）、`Focus / Game Mode`（免打扰 + 后台大户限流）与 `Portable Rescue CLI`。

### 隐私保护与多语言支持
* **100% 本地优先 & 零遥测：** 默认不向云端发送任何文件或日志；可选的云端查杀严格仅发送文件哈希（MalwareBazaar / VirusTotal API）。
* **Ed25519 签名校验：** 官方规则与哈希库更新均经过加密签名验证，防止被篡改。
* **原生四语支持：** 应用界面与 CLI 均原生支持 **英文**、**俄文**、**西班牙文** 与 **简体中文**。

---

## Krait 如何检测威胁

```mermaid
flowchart LR
    A["文件 / 进程 / 内存"] --> B["1. SHA-256 哈希库\n(Bloom + redb)"]
    B --> C["2. YARA-X 引擎\n(YARA Forge + 反挖矿规则)"]
    C --> D["3. 静态启发式分析\n(PE/ELF/Mach-O 熵值与导入表)"]
    D --> E["4. 脚本与命令行\n反混淆检测"]
    E --> F["5. Idle-Trap、GPU\n与 NetWatch 信号"]
    F --> G["6. 系统数字签名\n与防误报校验"]
    G --> H["可解释判定\n0–29 安全 • 30–64 可疑 • 65–100 恶意"]
```

完整技术设计请参阅 **[ARCHITECTURE.md](ARCHITECTURE.md)**。

---

## 跨平台支持

| 平台 | 架构 | 原生能力 |
| :--- | :--- | :--- |
| **Windows 10 / 11** | `x86_64`, `ARM64` | ETW 遥测、`WinVerifyTrust`、`ReadProcessMemory`、WMI/注册表/计划任务审计、Defender 排除项检查、`EcoQoS` 与进程挂起 |
| **macOS 13+** | Apple Silicon (`ARM64`), Intel (`x86_64`) | `libproc`、`FSEvents`、`SecStaticCodeCheckValidity`、`LaunchAgents`/`LaunchDaemons` 审计、`taskpolicy` 与 `SIGSTOP` |
| **Linux** | `x86_64`, `ARM64` | `/proc`、`fanotify`/`inotify`、`netlink`、`systemd`/`cron`/`ld.so.preload` 审计、`nice`/`cgroups`、`dpkg`/`rpm` 校验 |

---

## 开发路线图

- [x] 系统架构与威胁评分规范（[ARCHITECTURE.md](ARCHITECTURE.md)）
- [x] 多语言文档与开源仓库配置（`en`、`ru`、`es`、`zh-CN`）
- [ ] **阶段 1 — 核心引擎与 CLI：** Rust Workspace、4 层文件扫描器（`redb` + Bloom + `goblin` + `yara-x`）、干净文件缓存、Ed25519 签名更新器、加密隔离区、多语言 CLI
- [ ] **阶段 2 — 进程猎手与原子清除：** RAM YARA-X 扫描、伪装与矿池检测、持久化与篡改审计（`hosts`、杀软排除项、浏览器扩展）、Chameleon 救援模式
- [ ] **阶段 3 — 后台守护进程、Idle-Trap 与优化器：** `kraitd` 服务、24 小时 Idle-Trap 关联器、GPU 监控、高占用进程冻结/限流、安全缓存清理、本地 IPC
- [ ] **阶段 4 — Krait 桌面端（Tauri 2 + React）：** 实时仪表盘、AFK 异常时间线、NetWatch、可解释威胁检查器、启动项管理、智能模式与跨平台安装包

---

## 开源协议

本项目采用 **[Apache License, Version 2.0](LICENSE)** 开源。
参与贡献或报告安全漏洞请参阅 **[CONTRIBUTING.md](CONTRIBUTING.md)** 和 **[SECURITY.md](SECURITY.md)**。
