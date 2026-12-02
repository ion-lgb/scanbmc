using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace ScanBMC.Core;

/// <summary>纯异步高并发两阶段 BMC 扫描引擎（无线程池爆炸、支持 CancellationToken 即时取消）。</summary>
public static class Scanner
{
    public static async Task<PortResult?> TcpProbeAsync(
        string ip,
        int port,
        TimeSpan timeout,
        int retries,
        IReadOnlyDictionary<int, bool> webPorts,
        ProbeStats? stats,
        CancellationToken ct)
    {
        for (int attempt = 0; attempt <= retries; attempt++)
        {
            if (ct.IsCancellationRequested) return null;

            using var tcp = new TcpClient(AddressFamily.InterNetwork);
            using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct);
            linked.CancelAfter(timeout);

            try
            {
                if (IPAddress.TryParse(ip, out var ipAddr))
                    await tcp.ConnectAsync(ipAddr, port, linked.Token).ConfigureAwait(false);
                else
                    await tcp.ConnectAsync(ip, port, linked.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested)
            {
                if (attempt < retries) continue;
                stats?.Add("timeout");
                return null;
            }
            catch (OperationCanceledException)
            {
                return null;
            }
            catch (SocketException ex) when (ex.SocketErrorCode == SocketError.ConnectionRefused)
            {
                stats?.Add("refused");
                return null;
            }
            catch (SocketException ex)
            {
                if (ProbeStats.IsSystemic(ex.SocketErrorCode) || ProbeStats.IsHostDown(ex.SocketErrorCode))
                {
                    stats?.AddSocketError(ex.SocketErrorCode);
                    return null;
                }
                if (attempt < retries) continue;
                stats?.AddSocketError(ex.SocketErrorCode);
                return null;
            }

            string banner = "";
            if (!webPorts.ContainsKey(port))
            {
                try
                {
                    using var bCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                    var bannerCap = TimeSpan.FromMilliseconds(350);
                    bCts.CancelAfter(timeout < bannerCap ? timeout : bannerCap);
                    byte[] buf = new byte[128];
                    int n = await tcp.GetStream().ReadAsync(buf, bCts.Token).ConfigureAwait(false);
                    if (n > 0)
                        banner = Encoding.UTF8.GetString(buf, 0, n).Trim();
                }
                catch
                {
                    banner = "";
                }
            }

            stats?.Add("open");
            ScanConstants.DefaultTcpPorts.TryGetValue(port, out var svc);
            return new PortResult
            {
                Port = port,
                Proto = "tcp",
                Service = svc ?? "",
                Banner = banner,
            };
        }
        return null;
    }

    public delegate T? PacketParser<T>(ReadOnlySpan<byte> data) where T : class;

    public static async Task<T?> UdpSendAsync<T>(
        string ip,
        int udpPort,
        byte[] packet,
        TimeSpan timeout,
        int retries,
        PacketParser<T> parser,
        ProbeStats? stats,
        CancellationToken ct) where T : class
    {
        var (result, _) = await UdpSendInternalAsync(ip, udpPort, packet, timeout, retries, parser, stats, ct)
            .ConfigureAwait(false);
        return result;
    }

    private static async Task<(T? Result, bool StopHost)> UdpSendInternalAsync<T>(
        string ip,
        int udpPort,
        byte[] packet,
        TimeSpan timeout,
        int retries,
        PacketParser<T> parser,
        ProbeStats? stats,
        CancellationToken ct) where T : class
    {
        var remoteEp = new IPEndPoint(IPAddress.Parse(ip), udpPort);

        for (int attempt = 0; attempt <= retries; attempt++)
        {
            if (ct.IsCancellationRequested) return (null, true);

            using var udp = new UdpClient(AddressFamily.InterNetwork);
            try
            {
                await udp.SendAsync(packet, remoteEp, ct).ConfigureAwait(false);
                var deadline = DateTime.UtcNow + timeout;

                while (DateTime.UtcNow < deadline && !ct.IsCancellationRequested)
                {
                    var remain = deadline - DateTime.UtcNow;
                    if (remain <= TimeSpan.Zero) break;

                    using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct);
                    linked.CancelAfter(remain);

                    UdpReceiveResult recv;
                    try
                    {
                        recv = await udp.ReceiveAsync(linked.Token).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException)
                    {
                        break;
                    }

                    if (!recv.RemoteEndPoint.Address.Equals(remoteEp.Address) ||
                        recv.RemoteEndPoint.Port != remoteEp.Port)
                    {
                        continue;
                    }

                    T? parsed = parser(recv.Buffer);
                    if (parsed is not null)
                        return (parsed, false);
                }
            }
            catch (OperationCanceledException)
            {
                return (null, true);
            }
            catch (SocketException ex)
            {
                if (ProbeStats.IsSystemic(ex.SocketErrorCode) || ProbeStats.IsHostDown(ex.SocketErrorCode))
                {
                    stats?.AddSocketError(ex.SocketErrorCode);
                    return (null, true);
                }
                if (ex.SocketErrorCode is SocketError.ConnectionReset or SocketError.ConnectionRefused)
                    return (null, true);
                if (attempt < retries) continue;
                return (null, false);
            }
        }
        return (null, false);
    }

    internal static async Task<(IpmiInfo? Ipmi, DeviceIdInfo? DeviceId, AsfPongInfo? Asf)> ProbeUdpBmcAsync(
        string ip,
        int udpPort,
        TimeSpan timeout,
        int retries,
        ProbeStats? stats,
        CancellationToken ct)
    {
        var remoteEp = new IPEndPoint(IPAddress.Parse(ip), udpPort);
        var stagger = TimeSpan.FromMilliseconds(Math.Clamp(timeout.TotalMilliseconds * 0.15, 30, 150));

        for (int attempt = 0; attempt <= retries; attempt++)
        {
            if (ct.IsCancellationRequested) return (null, null, null);

            using var udp = new UdpClient(AddressFamily.InterNetwork);
            IpmiInfo? ipmi = null;
            DeviceIdInfo? devId = null;
            AsfPongInfo? asf = null;
            bool stopHost = false;

            try
            {
                var t0 = DateTime.UtcNow;
                await udp.SendAsync(IpmiProtocol.GetChannelAuthCapPacket, remoteEp, ct).ConfigureAwait(false);

                var authDeadline = t0 + timeout;
                var devIdAt = t0 + stagger;
                var asfAt = t0 + TimeSpan.FromTicks(stagger.Ticks * 2);
                var deadline = authDeadline;
                bool sentDevId = false;
                bool sentAsf = false;
                bool asfCanceled = false;

                while (!ct.IsCancellationRequested)
                {
                    var now = DateTime.UtcNow;
                    if (!sentDevId && now >= devIdAt)
                    {
                        sentDevId = true;
                        await udp.SendAsync(IpmiProtocol.GetDeviceIdPacket, remoteEp, ct).ConfigureAwait(false);
                        var d = DateTime.UtcNow + timeout;
                        if (d > deadline) deadline = d;
                    }

                    if (!sentAsf && !asfCanceled && ipmi is null && devId is null && now >= asfAt)
                    {
                        sentAsf = true;
                        await udp.SendAsync(IpmiProtocol.AsfPresencePingPacket, remoteEp, ct).ConfigureAwait(false);
                        var d = DateTime.UtcNow + timeout;
                        if (d > deadline) deadline = d;
                    }

                    if (ipmi is not null && devId is not null)
                        return (ipmi, devId, null);

                    var nextWake = deadline;
                    if (!sentDevId && devIdAt < nextWake)
                        nextWake = devIdAt;
                    if (!sentAsf && !asfCanceled && ipmi is null && devId is null && asfAt < nextWake)
                        nextWake = asfAt;

                    var wait = nextWake - DateTime.UtcNow;
                    if (wait <= TimeSpan.Zero)
                    {
                        if (DateTime.UtcNow >= deadline)
                            break;
                        continue;
                    }

                    using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct);
                    linked.CancelAfter(wait);

                    UdpReceiveResult recv;
                    try
                    {
                        recv = await udp.ReceiveAsync(linked.Token).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException) when (!ct.IsCancellationRequested)
                    {
                        continue;
                    }

                    if (!recv.RemoteEndPoint.Address.Equals(remoteEp.Address) ||
                        recv.RemoteEndPoint.Port != remoteEp.Port)
                    {
                        continue;
                    }

                    if (ipmi is null && IpmiProtocol.ParseChannelAuthCap(recv.Buffer) is { } parsedIpmi)
                    {
                        ipmi = parsedIpmi;
                        asfCanceled = true;
                        if (!sentDevId)
                        {
                            sentDevId = true;
                            await udp.SendAsync(IpmiProtocol.GetDeviceIdPacket, remoteEp, ct).ConfigureAwait(false);
                            var d = DateTime.UtcNow + timeout;
                            if (d > deadline) deadline = d;
                        }
                        if (devId is not null)
                            return (ipmi, devId, null);
                    }
                    else if (devId is null && IpmiProtocol.ParseDeviceId(recv.Buffer) is { } parsedDev)
                    {
                        devId = parsedDev;
                        asfCanceled = true;
                        if (ipmi is not null)
                            return (ipmi, devId, null);
                        if (deadline > authDeadline)
                            deadline = authDeadline;
                    }
                    else if (asf is null && ipmi is null && devId is null && IpmiProtocol.ParseAsfPong(recv.Buffer) is { } parsedAsf)
                    {
                        asf = parsedAsf;
                        var cap = DateTime.UtcNow + TimeSpan.FromMilliseconds(150);
                        if (cap < deadline)
                            deadline = cap;
                    }
                }
            }
            catch (OperationCanceledException)
            {
                return (null, null, null);
            }
            catch (SocketException ex)
            {
                if (ProbeStats.IsSystemic(ex.SocketErrorCode) || ProbeStats.IsHostDown(ex.SocketErrorCode))
                {
                    stats?.AddSocketError(ex.SocketErrorCode);
                    stopHost = true;
                }
                else if (ex.SocketErrorCode is SocketError.ConnectionReset or SocketError.ConnectionRefused)
                {
                    stopHost = true;
                }
            }

            if (ipmi is not null || devId is not null || asf is not null)
                return (ipmi, devId, (ipmi is null && devId is null) ? asf : null);
            if (stopHost)
                return (null, null, null);
        }

        return (null, null, null);
    }

    private static readonly int[] DefaultCanaryPorts = { 64321, 61987, 58763, 54329 };

    private static List<int> SelectCanaryPorts(ScanConfig config)
    {
        if (config.CanaryPortsOverride is { Count: > 0 } overridePorts)
            return overridePorts.ToList();

        var tcpSet = config.TcpPorts.ToHashSet();
        var selected = new List<int>(2);
        foreach (int p in DefaultCanaryPorts)
        {
            if (!tcpSet.Contains(p))
            {
                selected.Add(p);
                if (selected.Count == 2) break;
            }
        }
        return selected;
    }

    private static async Task<bool> TcpConnectOnlyAsync(string ip, int port, TimeSpan timeout, CancellationToken ct)
    {
        if (ct.IsCancellationRequested) return false;

        using var tcp = new TcpClient(AddressFamily.InterNetwork);
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct);
        linked.CancelAfter(timeout);

        try
        {
            if (IPAddress.TryParse(ip, out var ipAddr))
                await tcp.ConnectAsync(ipAddr, port, linked.Token).ConfigureAwait(false);
            else
                await tcp.ConnectAsync(ip, port, linked.Token).ConfigureAwait(false);
            return true;
        }
        catch
        {
            return false;
        }
    }

    private static int GetPortPriorityRank(int port, bool tls)
    {
        if (port == 443 && tls) return 0;
        if (tls) return 1;
        if (port == 443) return 2;
        return 3;
    }

    public static async Task<List<HostResult>> ScanAsync(
        IReadOnlyList<string> targets,
        ScanConfig config,
        ProbeStats? stats = null,
        IProgress<ScanProgress>? progress = null,
        CancellationToken ct = default)
    {
        var webPorts = config.WebPortsOverride ?? ScanConstants.WebPorts;
        var redfishPorts = config.RedfishPortsOverride ?? ScanConstants.RedfishPorts;

        var hosts = new ConcurrentDictionary<string, HostResult>();
        var hostLocks = new ConcurrentDictionary<string, object>();
        foreach (var ip in targets)
        {
            hosts[ip] = new HostResult { Ip = ip };
            hostLocks[ip] = new object();
        }

        // ---- 阶段一：TCP + UDP 异步端口与协议发现 ----
        var probeItems = new List<(string Kind, string Ip, int Port)>();
        foreach (var ip in targets)
        {
            if (config.EnableUdp)
                probeItems.Add(("udp_bmc", ip, config.IpmiUdpPort));
            foreach (var port in config.TcpPorts)
                probeItems.Add(("tcp", ip, port));
        }

        PlatformRuntime.TryRaiseFileDescriptorLimit();

        int total1 = probeItems.Count;
        int done1 = 0;
        int reportStep1 = Math.Max(4, total1 / 200);
        int maxConcurrency = PlatformRuntime.GetSafeConcurrency(Math.Max(1, config.Concurrency));

        using (var sem = new SemaphoreSlim(maxConcurrency, maxConcurrency))
        {
            var tasks = new List<Task>(total1);
            foreach (var item in probeItems)
            {
                if (ct.IsCancellationRequested) break;
                try
                {
                    await sem.WaitAsync(ct).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    break;
                }

                tasks.Add(Task.Run(async () =>
                {
                    try
                    {
                        if (ct.IsCancellationRequested) return;
                        if (item.Kind == "udp_bmc")
                        {
                            var (ipmi, devId, asf) = await ProbeUdpBmcAsync(
                                item.Ip, item.Port, config.Timeout, config.Retries, stats, ct).ConfigureAwait(false);
                            if (ipmi is not null || devId is not null || asf is not null)
                            {
                                lock (hostLocks[item.Ip])
                                {
                                    var h = hosts[item.Ip];
                                    if (ipmi is not null) h.Ipmi = ipmi;
                                    if (devId is not null) h.DeviceId = devId;
                                    if (asf is not null && ipmi is null && devId is null)
                                    {
                                        h.AsfPong = true;
                                        h.AsfInfo = asf;
                                    }
                                }
                            }
                        }
                        else
                        {
                            var tcpRes = await TcpProbeAsync(
                                item.Ip, item.Port, config.Timeout, config.Retries,
                                webPorts, stats, ct).ConfigureAwait(false);
                            if (tcpRes is not null)
                                lock (hostLocks[item.Ip]) hosts[item.Ip].Ports.Add(tcpRes);
                        }
                    }
                    catch (Exception ex) when (ex is not OperationCanceledException)
                    {
                        stats?.Add($"bug:{ex.GetType().Name}");
                    }
                    finally
                    {
                        sem.Release();
                        if (!ct.IsCancellationRequested)
                        {
                            int cur = Interlocked.Increment(ref done1);
                            if (cur == total1 || cur % reportStep1 == 0)
                                progress?.Report(new ScanProgress(cur, total1, "probe"));
                        }
                    }
                }, CancellationToken.None));
            }

            await Task.WhenAll(tasks).ConfigureAwait(false);
        }

        // ---- 金丝雀闭端口验证：过滤本地透明 TCP 代理/TUN 对不可达 IP 的假开放 ----
        if (!ct.IsCancellationRequested && config.TcpPorts.Count > 0)
        {
            var canaryPorts = SelectCanaryPorts(config);
            if (canaryPorts.Count > 0)
            {
                var noAppEvidenceAllTcp = new List<HostResult>();
                var suspectedProxyHosts = new List<HostResult>();

                foreach (var host in hosts.Values)
                {
                    if (host.Ports.Count == 0) continue;
                    if (host.Ipmi is not null || host.AsfPong || host.DeviceId is not null) continue;
                    if (host.Ports.Any(p => !string.IsNullOrEmpty(p.Banner))) continue;

                    bool allConfiguredPortsOpen = host.Ports.Count == config.TcpPorts.Count;
                    if (allConfiguredPortsOpen)
                        noAppEvidenceAllTcp.Add(host);

                    if ((config.TcpPorts.Count >= 3 && allConfiguredPortsOpen) || host.Ports.Count >= 6)
                        suspectedProxyHosts.Add(host);
                }

                if (suspectedProxyHosts.Count == 0 &&
                    targets.Count >= 16 &&
                    noAppEvidenceAllTcp.Count * 2 >= targets.Count)
                {
                    suspectedProxyHosts = noAppEvidenceAllTcp;
                }

                if (suspectedProxyHosts.Count > 0)
                {
                    var canaryCap = TimeSpan.FromMilliseconds(600);
                    TimeSpan canaryTimeout = config.Timeout < canaryCap ? config.Timeout : canaryCap;

                    using var canarySem = new SemaphoreSlim(maxConcurrency, maxConcurrency);
                    var canaryTasks = new List<Task>(suspectedProxyHosts.Count);

                    foreach (var host in suspectedProxyHosts)
                    {
                        if (ct.IsCancellationRequested) break;
                        try
                        {
                            await canarySem.WaitAsync(ct).ConfigureAwait(false);
                        }
                        catch (OperationCanceledException)
                        {
                            break;
                        }

                        canaryTasks.Add(Task.Run(async () =>
                        {
                            try
                            {
                                bool allCanariesConnected = true;
                                foreach (int canaryPort in canaryPorts)
                                {
                                    if (ct.IsCancellationRequested ||
                                        !await TcpConnectOnlyAsync(host.Ip, canaryPort, canaryTimeout, ct).ConfigureAwait(false))
                                    {
                                        allCanariesConnected = false;
                                        break;
                                    }
                                }

                                if (allCanariesConnected && !ct.IsCancellationRequested)
                                {
                                    lock (hostLocks[host.Ip])
                                        host.Ports.Clear();
                                    stats?.Add("proxy_fake_open");
                                }
                            }
                            finally
                            {
                                canarySem.Release();
                            }
                        }, CancellationToken.None));
                    }

                    await Task.WhenAll(canaryTasks).ConfigureAwait(false);
                }
            }
        }

        // ---- 阶段二：Web / Redfish 指纹识别 ----
        if (!ct.IsCancellationRequested && (config.EnableWeb || config.EnableRedfish))
        {
            var hostWorkItems = new List<(HostResult Host, List<(int Port, bool Tls, bool WantWeb, bool WantRedfish)> Ports)>();
            foreach (var host in hosts.Values)
            {
                if (!host.IsAlive) continue;
                var candidatePorts = new List<(int Port, bool Tls, bool WantWeb, bool WantRedfish)>();
                foreach (var p in host.Ports)
                {
                    if (!webPorts.TryGetValue(p.Port, out bool tls)) continue;
                    bool wantWeb = config.EnableWeb;
                    bool wantRedfish = config.EnableRedfish && redfishPorts.Contains(p.Port);
                    if (!wantWeb && !wantRedfish) continue;
                    candidatePorts.Add((p.Port, tls, wantWeb, wantRedfish));
                }

                if (candidatePorts.Count == 0) continue;

                candidatePorts.Sort((a, b) =>
                {
                    int cmp = GetPortPriorityRank(a.Port, a.Tls).CompareTo(GetPortPriorityRank(b.Port, b.Tls));
                    if (cmp != 0) return cmp;
                    cmp = b.WantRedfish.CompareTo(a.WantRedfish);
                    return cmp != 0 ? cmp : a.Port.CompareTo(b.Port);
                });

                hostWorkItems.Add((host, candidatePorts));
            }

            if (hostWorkItems.Count > 0)
            {
                int total2 = hostWorkItems.Count;
                int done2 = 0;
                int reportStep2 = Math.Max(1, total2 / 200);
                int fpWorkers = Math.Min(maxConcurrency, 512);
                TimeSpan fpTimeout = TimeSpan.FromTicks(config.Timeout.Ticks * 2);

                using var sem2 = new SemaphoreSlim(fpWorkers, fpWorkers);
                var fpTasks = new List<Task>(total2);

                foreach (var item in hostWorkItems)
                {
                    if (ct.IsCancellationRequested) break;
                    try
                    {
                        await sem2.WaitAsync(ct).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException)
                    {
                        break;
                    }

                    fpTasks.Add(Task.Run(async () =>
                    {
                        try
                        {
                            if (ct.IsCancellationRequested) return;
                            bool hasRedfish = false;
                            bool probedHttpsRedfish = false;

                            foreach (var (port, tls, wantWeb, wantRedfish) in item.Ports)
                            {
                                if (ct.IsCancellationRequested) break;

                                bool probeRedfish = wantRedfish && !hasRedfish;
                                var (w, rf) = await HttpProbe.ProbePortAsync(
                                    item.Host.Ip,
                                    port,
                                    tls,
                                    probeWeb: wantWeb,
                                    probeRedfish: probeRedfish,
                                    skipRedfishOnHttpsRedirect: probedHttpsRedfish,
                                    timeout: fpTimeout,
                                    connectTimeout: config.Timeout,
                                    retries: config.Retries,
                                    ct: ct).ConfigureAwait(false);

                                if (tls && probeRedfish)
                                    probedHttpsRedfish = true;

                                if (w is not null || rf is not null)
                                {
                                    lock (hostLocks[item.Host.Ip])
                                    {
                                        if (w is not null)
                                            item.Host.Web.Add(w);
                                        if (rf is not null)
                                        {
                                            var existing = item.Host.Redfish;
                                            bool existingIsTls = existing is not null && webPorts.GetValueOrDefault(existing.Port);
                                            bool preferNew = existing is null
                                                || (tls && !existingIsTls)
                                                || (port == 443 && existing.Port != 443);
                                            if (preferNew)
                                                item.Host.Redfish = rf;
                                            hasRedfish = true;
                                        }
                                    }
                                }
                            }
                        }
                        catch (Exception ex) when (ex is not OperationCanceledException)
                        {
                            stats?.Add($"bug:{ex.GetType().Name}");
                        }
                        finally
                        {
                            sem2.Release();
                            if (!ct.IsCancellationRequested)
                            {
                                int cur = Interlocked.Increment(ref done2);
                                if (cur == total2 || cur % reportStep2 == 0)
                                    progress?.Report(new ScanProgress(cur, total2, "fp"));
                            }
                        }
                    }, CancellationToken.None));
                }

                await Task.WhenAll(fpTasks).ConfigureAwait(false);
            }
        }

        // 汇总与分类（先排序端口与 Web 列表，确保并发写入下输出完全确定）
        var results = hosts.Values.Where(h => h.IsAlive).ToList();
        foreach (var host in results)
        {
            host.Ports.Sort((a, b) => a.Port.CompareTo(b.Port));
            host.Web.Sort((a, b) =>
            {
                int tlsCmp = (a.Scheme != "https").CompareTo(b.Scheme != "https");
                return tlsCmp != 0 ? tlsCmp : a.Port.CompareTo(b.Port);
            });
            Classifier.Classify(host);
        }

        results.Sort((a, b) =>
        {
            int cmp = ScanConstants.ConfidenceRank(b.Confidence).CompareTo(ScanConstants.ConfidenceRank(a.Confidence));
            if (cmp != 0) return cmp;
            return NetworkDiscovery.IpToUInt(IPAddress.Parse(a.Ip))
                .CompareTo(NetworkDiscovery.IpToUInt(IPAddress.Parse(b.Ip)));
        });

        return results;
    }
}
