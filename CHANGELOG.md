# 更新日志 (Changelog)

## v3.0.1 (2026-12-02)

### 扫描性能优化
- **阶段二并发与调度优化**：将 Web / Redfish 并发上限由 64 提升至 `Math.Min(maxConcurrency, 512)`；按主机与端口优先级（`443/TLS` 优先）聚合调度，在命中 HTTPS Redfish 或跳转到 `https://` 后自动跳过低优先级端口的冗余 `/redfish/v1/` 探测，并对进度回调节流。
- **HTTP / Redfish 连接复用与防挂死**：新增 `HttpProbe.ProbePortAsync`，在同一条 HTTP/HTTPS Keep-Alive 连接上完成 `/` 与 `/redfish/v1/` 双探测，并在 `/` 建连或 TLS 握手失败时立即短路；支持 RFC 9112 无响应体状态码（`1xx` / `204` / `304`）收到响应头即返回；对无 `Content-Length` 且非 `chunked` 的空闲响应在 350ms 后提前结束读取；TCP 建连使用 `IPAddress.TryParse` 直连并受 `config.Timeout` 约束。
- **阶段一 UDP/623 与 TCP Banner 加速**：UDP/623 探测改为单套接字错峰发送（`ProbeUdpBmcAsync`），IPMI 应答后快速补发 `GetDeviceId` 并取消 ASF Ping，静默丢包主机大幅缩短等待时间；非 Web 端口 TCP Banner 读取超时由 1s 缩短至 350ms。

### 修复透明代理 / TUN 假开放误报
- **排除虚拟代理网段**：`NetworkDiscovery.DetectLocalNetworks` 自动忽略 RFC 2544 `198.18.0.0/15`（Clash / Mihomo / sing-box 等代理 FakeIP 段）与常见本地代理 TUN 虚拟网卡。
- **金丝雀闭端口验证**：在阶段一与阶段二之间对无 UDP/623 应答、无 Banner 且端口全开的可疑主机额外探测 2 个随机高位闭端口，若均连通则判定为透明代理/防火墙假握手并过滤（跳过阶段二，计入 `ProbeStats.ProxyFiltered`）。
- **分类器兜底防护**：开放 `>= 6` 个 TCP 端口但完全无应用层证据时不再误判为「疑似 BMC」。
- **界面与 CLI 摘要提示**：发生代理假开放过滤时，桌面端与命令行摘要栏显示 `已过滤代理假开放 N`。

### 测试与工程
- 新增 7 个单元测试与集成测试（Keep-Alive 复用、204/无长度空闲响应、HTTPS Redfish 命中跳过 HTTP、UDP 错峰与 ASF 识别、FakeIP/TUN 网卡过滤、金丝雀假开放过滤、全开无证据防误报），全部 34/34 测试通过。

---

## v3.0.0 (2026-12-02)

- 跨平台支持 Windows / macOS / Linux：桌面端迁移至 Avalonia UI 11.3，新增零第三方依赖命令行工具 `scanbmc-cli`（`ScanBMC.Cli`），并新增 Unix `RLIMIT_NOFILE` 并发保护与三平台自动构建发布流程。
