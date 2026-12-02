<div align="center">

# ScanBMC

**跨平台（Windows / macOS / Linux）局域网服务器 BMC（基板管理控制器）发现与巡检工具**

[![Build Status](https://img.shields.io/github/actions/workflow/status/ion-lgb/scanbmc/build.yml?branch=main&style=flat-square&label=build)](https://github.com/ion-lgb/scanbmc/actions/workflows/build.yml)
[![Release](https://img.shields.io/github/v/release/ion-lgb/scanbmc?style=flat-square)](https://github.com/ion-lgb/scanbmc/releases)
[![Platform](https://img.shields.io/badge/platform-Windows%20%7C%20macOS%20%7C%20Linux-0078D4?style=flat-square)](https://github.com/ion-lgb/scanbmc/releases)
[![.NET](https://img.shields.io/badge/.NET-8.0%20Avalonia%20%2B%20CLI-512BD4?style=flat-square)](https://dotnet.microsoft.com/download/dotnet/8.0)
[![License](https://img.shields.io/github/license/ion-lgb/scanbmc?style=flat-square)](LICENSE)

[English](README.md) | **简体中文** | [官方下载页](https://ion-lgb.github.io/scanbmc/)

</div>

---

## 项目简介

**ScanBMC** 是一款基于 **C# (.NET 8 + Avalonia UI + CLI)** 构建的跨平台局域网 BMC 发现与安全巡检工具，支持 **Windows、macOS 与 Linux**（均提供 `x64` 与 `arm64` 原生包），面向系统管理员、数据中心运维与服务器硬件工程师。

区别于仅凭开放端口猜测设备类型的普通扫描器，ScanBMC 通过发送**真实管理协议探测报文**（IPMI RMCP、`Get Device ID`、ASF Presence Ping、Redfish 服务根与 HTTP/HTTPS 正文解压指纹）对设备进行验证，避免把普通 Web 服务器误报为 BMC。

> **严格只读**：ScanBMC 绝不尝试登录、不发送凭据、不进行任何形式的弱口令或认证爆破。

---

## 核心特性

- **真实协议验证**：支持 UDP/623 IPMI `Get Channel Authentication Capabilities`、免认证 `Get Device ID`（对齐 IPMI 2.0 Table 20-2 规范）、ASF Presence Ping 与 `/redfish/v1/` 探测。
- **高准确度厂商识别**：
  - 支持 **Dell iDRAC**、**HPE iLO**、**Supermicro / ATEN**、**AMI MegaRAC**、**华为 iBMC**、**联想 XClarity / IBM IMM**、**Cisco IMC**、**Fujitsu iRMC**、**浪潮**、**H3C HDM**、**ASRock Rack**、**Gigabyte**、**Tyan**、**OpenBMC** 等主流 BMC。
  - 内置 Redfish 占位符过滤（屏蔽 `N/A`、`Redfish Server`、`To Be Filled By O.E.M.` 等无效值），并结合 `Server` 头与 `Oem` 字段识别固件来源。
  - 支持截断的 `chunked` 与 `gzip` / `deflate` 响应解压，确保预压缩页面（如嵌入式 `lighttpd`）的指纹准确命中。
- **运维与安全巡检告警**：
  - 自动标记 IPMI 弱配置告警（**允许匿名登录** / **允许空用户名**）。
  - 提取 HTTPS 对端 X.509 证书有效期，自动标出**已过期**或 **30 天内即将到期** 的证书，并支持现代 TLS 与老旧 BMC 协议自动回退协商。
  - 区分本机网络故障（网卡断开 / 无路由 / 句柄耗尽）与局域网正常空地址，避免网络异常时静默误报“无设备”。
- **三平台原生体验（GUI + CLI）**：
  - 纯异步高并发扫描引擎（`async/await` + `SemaphoreSlim` + `CancellationToken`），自动提升 Unix `RLIMIT_NOFILE` 文件描述符上限并进行并发保护。
  - 通过 .NET 原生 `NetworkInterface` API 精准获取本机活动网段与真实子网掩码，支持 Windows `arp -a`、macOS `arp -an` 与 Linux `/proc/net/arp` / `ip -4 neigh` 三平台 ARP 邻居快速模式。
  - 基于 **Avalonia UI** 的跨平台 Fluent Light 桌面界面：支持关键词实时筛选、分段视图切换（`BMC` / `告警` / `全部存活`）、IP 数值/告警/置信度排序、底部结构化设备详情检查器、双击打开管理页、右键菜单与一键导出 **CSV（带 UTF-8 BOM 与 Excel 公式注入防护）** / **JSON**。
  - 内置零依赖 **`scanbmc-cli`** 命令行工具，方便在无桌面 Linux 服务器与自动化运维脚本中使用。

---

## 判定机制

证据按强弱分级，**只有拿到真实管理协议应答才会给出「确认」**：

| 探测项 / 证据 | 置信度 | 说明 |
| :--- | :---: | :--- |
| UDP/623 IPMI RMCP（`Get Channel Auth Cap`） | **确认** | 解析 IPMI 1.5/2.0 支持、认证方式、IANA OEM ID 及匿名/空用户名标志 |
| UDP/623 IPMI（`Get Device ID`） | **确认** | 免认证兜底探测，可获取固件版本、IPMI 版本、厂商与产品 ID |
| UDP/623 ASF Presence Pong | **确认** | 针对屏蔽 IPMI 命令但仍响应 ASF Ping 的 BMC 设备 |
| `/redfish/v1/` JSON 应答 | **确认** | 返回 HTTP `200` / `401` / `403` 的 JSON 响应且命中 Redfish/OData 协议特征（`RedfishVersion`、`@odata.*`、`OData-Version` 等）即确认存在 Redfish 服务根 |
| HTTP(S) Web 指纹 | **可能** | 匹配 `Server` 头、`<title>`、认证 realm、Cookie 与解压后的正文特征 |
| 管理端口组合 | **疑似** | 弱特征启发式（`623/tcp`、`5900` iKVM + Web、或 CIM/WBEM / iLO 控制台端口） |

**默认扫描端口**：TCP `80, 443, 623, 5900, 5985, 5988, 5989, 17990` + UDP `623`。

---

## 下载与使用

打开 [**ScanBMC 官方下载页**](https://ion-lgb.github.io/scanbmc/)（自动识别系统与架构）或前往 [GitHub Releases](https://github.com/ion-lgb/scanbmc/releases) 下载对应平台独立包（均无需预先安装 .NET 运行时）：

| 平台与架构 | 桌面图形版 (GUI) | 命令行版 (CLI) |
| :--- | :--- | :--- |
| **Windows x64** | `ScanBMC-<版本>-windows-x64.exe` | `scanbmc-cli-<版本>-windows-x64.exe` |
| **Windows arm64** | `ScanBMC-<版本>-windows-arm64.exe` | `scanbmc-cli-<版本>-windows-arm64.exe` |
| **macOS Apple Silicon (arm64)** | `ScanBMC-<版本>-macos-arm64.zip`（含 `ScanBMC.app`） | `scanbmc-cli-<版本>-macos-arm64.tar.gz` |
| **macOS Intel (x64)** | `ScanBMC-<版本>-macos-x64.zip`（含 `ScanBMC.app`） | `scanbmc-cli-<版本>-macos-x64.tar.gz` |
| **Linux x64** | `ScanBMC-<版本>-linux-x64.tar.gz` | `scanbmc-cli-<版本>-linux-x64.tar.gz` |
| **Linux arm64** | `ScanBMC-<版本>-linux-arm64.tar.gz` | `scanbmc-cli-<版本>-linux-arm64.tar.gz` |

### 桌面端快速上手

1. 启动 `ScanBMC`（Windows 双击 `.exe`、macOS 解压拖入应用程序打开 `ScanBMC.app`、Linux 解压后运行 `./ScanBMC`）。
2. 留空「扫描目标」即可自动检测本机活动 IPv4 网段，也可手动输入 CIDR 或 IP 区间（如 `192.168.1.0/24`、`10.0.0.1-100`）。
3. 点击 **开始扫描**（或直接按回车键）。
4. 选中结果列表中的设备即可在底部检查器查看完整协议详情、固件信息与 TLS 证书到期天数；双击行可直接在浏览器中打开管理页。

### 命令行 (`scanbmc-cli`) 用法

```bash
# 自动检测本机网段并输出表格
scanbmc-cli

# 扫描指定网段并导出 JSON / CSV
scanbmc-cli 192.168.1.0/24 --format json -o bmc.json
scanbmc-cli -t 10.0.0.1-100 -x 10.0.0.1 --warnings-only --format csv -o alerts.csv

# 仅扫描 ARP 邻居并输出全部存活主机
scanbmc-cli --arp-only --all
```

> **未签名程序提示**：
> - **Windows**：SmartScreen 首次提示时点击「更多信息 → 仍要运行」；若系统开启了「智能应用控制」导致拦截，建议从源码自行构建。
> - **macOS**：Release 产物仅做 ad-hoc 签名未公证，首次运行若提示“无法打开”或“已损坏”，在终端执行 `xattr -cr ScanBMC.app` 后即可正常打开。
> - **Linux**：桌面版依赖基础 X11/字体运行时库（如 `libfontconfig1`、`libx11-6`、`libice6`、`libsm6`）；无桌面服务器推荐直接使用 `scanbmc-cli`。

---

## 从源码构建

### 环境要求

- Windows 10/11、macOS 11+ 或主流 Linux 发行版（`x64` / `arm64`）
- [.NET 8.0 SDK](https://dotnet.microsoft.com/download/dotnet/8.0)

### 常用命令

```bash
# 运行单元测试与本地回环集成测试
dotnet test ScanBMC.sln -c Release

# 启动跨平台桌面应用
dotnet run --project src/ScanBMC.App

# 运行命令行工具
dotnet run --project src/ScanBMC.Cli -- --help

# 打包 Windows / Linux 单文件版
dotnet publish src/ScanBMC.App/ScanBMC.App.csproj \
  -c Release -r linux-x64 --self-contained true \
  -p:PublishSingleFile=true \
  -p:IncludeNativeLibrariesForSelfExtract=true \
  -p:EnableCompressionInSingleFile=true \
  -p:DebugType=none \
  -o publish/linux-x64

# 打包 macOS .app Bundle（不要启用 IncludeNativeLibrariesForSelfExtract）
dotnet publish src/ScanBMC.App/ScanBMC.App.csproj \
  -c Release -r osx-arm64 --self-contained true \
  -p:PublishSingleFile=true -p:DebugType=none \
  -o publish/osx-arm64
bash packaging/macos/build-app-bundle.sh publish/osx-arm64 3.0.0 release/ScanBMC-3.0.0-macos-arm64.zip
```

---

## 目录结构

```text
ScanBMC.sln
├── Directory.Build.props          # 统一版本号配置
├── packaging/                     # macOS .app Bundle 与 Linux 打包脚本
├── src/
│   ├── ScanBMC.Core/              # 零第三方依赖的 .NET 8 跨平台扫描核心库
│   │   ├── Models.cs              # 数据结构、ScanConfig、ProbeStats
│   │   ├── PlatformRuntime.cs     # Unix 文件描述符上限适配与安全并发
│   │   ├── NetworkDiscovery.cs    # NetworkInterface 网段探测、CIDR/区间/三平台 ARP 解析
│   │   ├── IpmiProtocol.cs        # IPMI RMCP、Get Device ID (Table 20-2)、ASF Ping/Pong
│   │   ├── HttpProbe.cs           # 异步 Socket/SslStream HTTP(S)、TLS 回退、gzip/chunked 解压、X.509 提取
│   │   ├── Classifier.cs          # 证据加权判定与告警规则
│   │   ├── Scanner.cs             # 异步两阶段高并发扫描引擎
│   │   └── Exporters.cs           # JSON 与 Excel 兼容 CSV 导出
│   ├── ScanBMC.App/               # 跨平台 Avalonia UI Fluent 桌面界面
│   │   ├── Assets/                # 多分辨率 .ico / .png 应用图标
│   │   ├── Dialogs/               # 跨平台模态提示框
│   │   ├── Themes/ScanBmcTheme.axaml
│   │   ├── MainWindow.axaml(.cs)
│   │   ├── App.axaml(.cs)
│   │   └── Program.cs
│   └── ScanBMC.Cli/               # 零第三方依赖命令行工具 (scanbmc-cli)
└── tests/
    └── ScanBMC.Core.Tests/        # xUnit 单元测试与 127.0.0.1 假 BMC (IPMI/HTTP/HTTPS) 集成测试
```

---

## 安全与合规声明

- 请仅在**自有或已获明确授权的局域网**中使用本工具。
- 本程序仅执行只读网络探测，不收集或上传任何遥测数据。
- 欢迎通过 Issue / PR 补充未收录的 BMC 厂商指纹或 IANA OEM ID 映射，详见 [CONTRIBUTING.md](CONTRIBUTING.md)。

---

## 许可证

本项目基于 [MIT 许可证](LICENSE) 开源。
