<div align="center">

# ScanBMC

**Cross-Platform (Windows / macOS / Linux) LAN Baseboard Management Controller (BMC) Discovery & Audit Tool**

[![Build Status](https://img.shields.io/github/actions/workflow/status/ion-lgb/scanbmc/build.yml?branch=main&style=flat-square&label=build)](https://github.com/ion-lgb/scanbmc/actions/workflows/build.yml)
[![Release](https://img.shields.io/github/v/release/ion-lgb/scanbmc?style=flat-square)](https://github.com/ion-lgb/scanbmc/releases)
[![Platform](https://img.shields.io/badge/platform-Windows%20%7C%20macOS%20%7C%20Linux-0078D4?style=flat-square)](https://github.com/ion-lgb/scanbmc/releases)
[![.NET](https://img.shields.io/badge/.NET-8.0%20Avalonia%20%2B%20CLI-512BD4?style=flat-square)](https://dotnet.microsoft.com/download/dotnet/8.0)
[![License](https://img.shields.io/github/license/ion-lgb/scanbmc?style=flat-square)](LICENSE)

**English** | [简体中文](README.zh-CN.md) | [Download Page](https://ion-lgb.github.io/scanbmc/)

</div>

---

## Overview

**ScanBMC** is a lightweight, read-only LAN discovery and security-hygiene utility built with **C# (.NET 8 + Avalonia UI + CLI)** for **Windows, macOS, and Linux** (`x64` and `arm64`), designed for system administrators and data center engineers.

Unlike generic port scanners that guess device types from open TCP ports, ScanBMC validates each host with **real management protocols** (IPMI RMCP, Get Device ID, ASF Presence Ping, Redfish, and decompressed HTTP/HTTPS fingerprinting) so ordinary web servers are never misclassified as BMCs.

> **Strictly Read-Only**: ScanBMC never attempts authentication, never sends credentials, and never performs brute-force checks.

---

## Key Features

- **Protocol-Verified Discovery**: Sends real UDP/623 IPMI `Get Channel Authentication Capabilities`, unauthenticated `Get Device ID` (aligned with IPMI 2.0 Table 20-2), ASF Presence Ping, and `/redfish/v1/` probes.
- **High-Accuracy Vendor Identification**:
  - Recognizes **Dell iDRAC**, **HPE iLO**, **Supermicro / ATEN**, **AMI MegaRAC**, **Huawei iBMC**, **Lenovo XClarity / IBM IMM**, **Cisco IMC**, **Fujitsu iRMC**, **Inspur**, **H3C HDM**, **ASRock Rack**, **Gigabyte**, **Tyan**, and **OpenBMC**.
  - Filters Redfish placeholder fields (`N/A`, `Redfish Server`, `To Be Filled By O.E.M.`) and falls back to `Server` header & OEM keys.
  - Handles truncated `chunked` + `gzip` / `deflate` HTTP responses (common on embedded `lighttpd` BMCs).
- **Operational & Security Auditing**:
  - Flags weak IPMI channel configurations (**anonymous login** / **null usernames enabled**).
  - Extracts peer X.509 certificates over HTTPS and flags **expired** or **expiring within 30 days** TLS certificates, with two-stage TLS negotiation (modern default + legacy BMC fallback).
  - Detects system-level local network failures (disconnected NIC / no route / socket exhaustion) separately from normal empty LAN addresses.
- **Native Cross-Platform Experience (GUI + CLI)**:
  - High-concurrency asynchronous engine (`async/await` + `SemaphoreSlim` + `CancellationToken`) with automatic Unix `RLIMIT_NOFILE` raising and safe concurrency throttling.
  - Automatic local subnet discovery via native .NET `NetworkInterface` APIs, plus cross-platform ARP neighbor mode (Windows `arp -a`, macOS `arp -an`, Linux `/proc/net/arp` & `ip -4 neigh`).
  - **Avalonia UI** Fluent Light desktop app: real-time search, segmented filtering (`BMC` / `Alerts` / `All Alive`), IP numeric / column sorting, structured device inspector, browser launch, and view-aware **CSV (UTF-8 BOM, Excel formula-injection protected)** / **JSON** export.
  - Zero-dependency **`scanbmc-cli`** tool for headless Linux servers, SSH sessions, and automation pipelines.

---

## Detection Methodology

Evidence is weighted from strongest to weakest; only verified management protocol responses produce a **Confirmed** classification:

| Probe / Evidence | Confidence | Details |
| :--- | :---: | :--- |
| UDP/623 IPMI RMCP (`Get Channel Auth Cap`) | **Confirmed** | Extracts IPMI 1.5/2.0 support, authentication types, IANA OEM ID, and anonymous/null-user flags |
| UDP/623 IPMI (`Get Device ID`) | **Confirmed** | Unauthenticated fallback when auth-cap is blocked; retrieves firmware revision, IPMI version, manufacturer, and product ID |
| UDP/623 ASF Presence Pong | **Confirmed** | Fallback for BMCs that block IPMI commands while still answering ASF Ping |
| `/redfish/v1/` JSON response | **Confirmed** | HTTP `200`, `401`, or `403` JSON containing Redfish/OData protocol markers (`RedfishVersion`, `@odata.*`, `OData-Version`, etc.) confirms a Redfish service root |
| HTTP(S) Web Fingerprint | **Likely** | Matches `Server` header, HTML `<title>`, `WWW-Authenticate` realm, cookies, and decompressed response body |
| Management Port Combination | **Possible** | Weak heuristic (`623/tcp`, `5900` iKVM + Web, or CIM/WBEM / iLO console ports) |

**Default Probed Ports**: TCP `80, 443, 623, 5900, 5985, 5988, 5989, 17990` + UDP `623`.

---

## Download & Usage

Visit the [**ScanBMC Download Page**](https://ion-lgb.github.io/scanbmc/) (auto-detects your OS & architecture) or download self-contained binaries from [GitHub Releases](https://github.com/ion-lgb/scanbmc/releases) (no .NET runtime installation required):

| Platform & Arch | Desktop GUI | Command-Line (`scanbmc-cli`) |
| :--- | :--- | :--- |
| **Windows x64** | `ScanBMC-<version>-windows-x64.exe` | `scanbmc-cli-<version>-windows-x64.exe` |
| **Windows arm64** | `ScanBMC-<version>-windows-arm64.exe` | `scanbmc-cli-<version>-windows-arm64.exe` |
| **macOS Apple Silicon (arm64)** | `ScanBMC-<version>-macos-arm64.zip` (`ScanBMC.app`) | `scanbmc-cli-<version>-macos-arm64.tar.gz` |
| **macOS Intel (x64)** | `ScanBMC-<version>-macos-x64.zip` (`ScanBMC.app`) | `scanbmc-cli-<version>-macos-x64.tar.gz` |
| **Linux x64** | `ScanBMC-<version>-linux-x64.tar.gz` | `scanbmc-cli-<version>-linux-x64.tar.gz` |
| **Linux arm64** | `ScanBMC-<version>-linux-arm64.tar.gz` | `scanbmc-cli-<version>-linux-arm64.tar.gz` |

### Desktop Quick Start

1. Launch `ScanBMC` (`ScanBMC.exe` on Windows, `ScanBMC.app` on macOS, or `./ScanBMC` on Linux).
2. Leave **Target** empty to auto-detect active local IPv4 subnets, or enter CIDR / IP ranges (e.g., `192.168.1.0/24`, `10.0.0.1-100`).
3. Click **Start Scan** (or press `Enter`).
4. Select any discovered device to inspect full protocol details, firmware info, and TLS certificate expiration; double-click a row to open its management console in your browser.

### CLI (`scanbmc-cli`) Quick Start

```bash
# Auto-detect local subnets and print summary table
scanbmc-cli

# Scan specific targets and export JSON / CSV
scanbmc-cli 192.168.1.0/24 --format json -o bmc.json
scanbmc-cli -t 10.0.0.1-100 -x 10.0.0.1 --warnings-only --format csv -o alerts.csv

# ARP neighbor fast mode including all alive hosts
scanbmc-cli --arp-only --all
```

> **Platform Notes**:
> - **Windows**: Release binaries are unsigned; click **More info → Run anyway** on SmartScreen prompts, or build from source if Smart App Control blocks unsigned executables.
> - **macOS**: Release `.app` bundles are ad-hoc signed without Apple notarization. If Gatekeeper blocks first launch, run `xattr -cr ScanBMC.app` in Terminal.
> - **Linux**: GUI builds expect standard desktop X11/font libraries (`libfontconfig1`, `libx11-6`, `libice6`, `libsm6`); on headless servers use `scanbmc-cli`.

---

## Build from Source

### Prerequisites

- Windows 10/11, macOS 11+, or modern Linux (`x64` / `arm64`)
- [.NET 8.0 SDK](https://dotnet.microsoft.com/download/dotnet/8.0)

### Commands

```bash
# Run unit and loopback integration tests
dotnet test ScanBMC.sln -c Release

# Run the cross-platform Avalonia desktop app
dotnet run --project src/ScanBMC.App

# Run the CLI tool
dotnet run --project src/ScanBMC.Cli -- --help

# Publish a self-contained single-file executable (Windows/Linux)
dotnet publish src/ScanBMC.App/ScanBMC.App.csproj \
  -c Release -r linux-x64 --self-contained true \
  -p:PublishSingleFile=true \
  -p:IncludeNativeLibrariesForSelfExtract=true \
  -p:EnableCompressionInSingleFile=true \
  -p:DebugType=none \
  -o publish/linux-x64

# Publish macOS .app bundle (do NOT enable IncludeNativeLibrariesForSelfExtract)
dotnet publish src/ScanBMC.App/ScanBMC.App.csproj \
  -c Release -r osx-arm64 --self-contained true \
  -p:PublishSingleFile=true -p:DebugType=none \
  -o publish/osx-arm64
bash packaging/macos/build-app-bundle.sh publish/osx-arm64 3.0.0 release/ScanBMC-3.0.0-macos-arm64.zip
```

---

## Project Structure

```text
ScanBMC.sln
├── Directory.Build.props          # Centralized version definition
├── packaging/                     # macOS .app bundle & Linux archive scripts
├── src/
│   ├── ScanBMC.Core/              # Zero-dependency .NET 8 cross-platform scanning engine
│   │   ├── Models.cs              # Domain models, ScanConfig, ProbeStats
│   │   ├── PlatformRuntime.cs     # Unix RLIMIT_NOFILE raising & safe concurrency
│   │   ├── NetworkDiscovery.cs    # Native NetworkInterface subnet detection, CIDR/range/3-OS ARP parsers
│   │   ├── IpmiProtocol.cs        # IPMI RMCP, Get Device ID (Table 20-2), ASF Ping/Pong
│   │   ├── HttpProbe.cs           # Async Socket/SslStream HTTP(S), TLS fallback, gzip/chunked decoding, X.509 extraction
│   │   ├── Classifier.cs          # Weighted evidence classification & alert rules
│   │   ├── Scanner.cs             # Async two-phase concurrent scanner
│   │   └── Exporters.cs           # JSON and Excel-friendly CSV exporters
│   ├── ScanBMC.App/               # Cross-platform Avalonia UI Fluent desktop app
│   │   ├── Assets/                # Multi-resolution .ico and .png application icons
│   │   ├── Dialogs/               # Cross-platform modal message dialog
│   │   ├── Themes/ScanBmcTheme.axaml
│   │   ├── MainWindow.axaml(.cs)
│   │   ├── App.axaml(.cs)
│   │   └── Program.cs
│   └── ScanBMC.Cli/               # Zero-dependency CLI tool (scanbmc-cli)
└── tests/
    └── ScanBMC.Core.Tests/        # xUnit unit tests & loopback Fake BMC (IPMI/HTTP/HTTPS) integration tests
```

---

## Security & Responsible Use

- Use ScanBMC **only on networks you own or are explicitly authorized to audit**.
- ScanBMC performs read-only network discovery probes and collects no telemetry.
- Found an unrecognized BMC vendor or OEM ID? Contributions and fingerprint reports are welcome — see [CONTRIBUTING.md](CONTRIBUTING.md).

---

## License

Licensed under the [MIT License](LICENSE).
