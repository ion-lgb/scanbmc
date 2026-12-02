using System.Diagnostics;
using System.Text;
using ScanBMC.Core;

namespace ScanBMC.Cli;

internal static class Program
{
    private const int MaxHosts = 8192;

    public static async Task<int> Main(string[] args)
    {
        PlatformRuntime.TryRaiseFileDescriptorLimit();

        CliOptions opts;
        try
        {
            opts = CliOptions.Parse(args);
        }
        catch (FormatException ex)
        {
            await Console.Error.WriteLineAsync($"参数错误：{ex.Message}");
            return 1;
        }

        if (opts.ShowHelp)
        {
            Console.WriteLine(CliOptions.UsageText);
            return 0;
        }

        if (opts.ShowVersion)
        {
            Console.WriteLine($"scanbmc-cli {ScanConstants.Version}");
            return 0;
        }

        using var cts = new CancellationTokenSource();
        Console.CancelKeyPress += (_, e) =>
        {
            e.Cancel = true;
            if (!cts.IsCancellationRequested)
                cts.Cancel();
        };

        try
        {
            List<string> usedSpecs = new(opts.Targets);
            if (usedSpecs.Count == 0)
            {
                var nets = NetworkDiscovery.DetectLocalNetworks();
                if (nets.Count == 0)
                {
                    await Console.Error.WriteLineAsync("错误：无法自动检测本机活动 IPv4 网段，请显式传入扫描目标（如 192.168.1.0/24）。");
                    return 1;
                }
                usedSpecs = nets.Select(n => n.ToString()).ToList();
            }

            List<string> targets;
            if (opts.ArpOnly)
            {
                var arpIps = await NetworkDiscovery.GetArpNeighborsAsync(cts.Token);
                var neighbors = NetworkDiscovery.FilterToSpecs(arpIps, usedSpecs);
                if (neighbors.Count == 0)
                {
                    await Console.Error.WriteLineAsync("提示：ARP 邻居表中没有落在目标范围内的地址。");
                    return 1;
                }
                targets = NetworkDiscovery.BuildTargets(neighbors, opts.Excludes, MaxHosts);
            }
            else
            {
                targets = NetworkDiscovery.BuildTargets(usedSpecs, opts.Excludes, MaxHosts);
            }

            if (targets.Count == 0)
            {
                await Console.Error.WriteLineAsync("错误：目标列表为空，请检查目标与排除参数。");
                return 1;
            }

            string portSpec = string.IsNullOrWhiteSpace(opts.PortsSpec)
                ? string.Join(",", ScanConstants.DefaultTcpPorts.Keys.OrderBy(p => p))
                : opts.PortsSpec;
            var tcpPorts = NetworkDiscovery.ParsePorts(portSpec);

            int concurrency = opts.Concurrency ?? PlatformRuntime.GetSafeConcurrency(256);
            var cfg = new ScanConfig
            {
                TcpPorts = tcpPorts,
                Concurrency = concurrency,
                Timeout = TimeSpan.FromSeconds(opts.TimeoutSeconds),
                Retries = opts.Retries,
                EnableUdp = opts.EnableUdp,
                EnableWeb = opts.EnableWeb,
                EnableRedfish = opts.EnableRedfish,
            };

            if (!opts.Quiet)
                await Console.Error.WriteLineAsync($"开始扫描 {string.Join(", ", usedSpecs)}（{targets.Count} 个地址，并发 {PlatformRuntime.GetSafeConcurrency(concurrency)}）…");

            var stats = new ProbeStats();
            var sw = Stopwatch.StartNew();
            int lastPercent = -1;
            string lastPhase = "";

            IProgress<ScanProgress>? progress = opts.Quiet
                ? null
                : new Progress<ScanProgress>(p =>
                {
                    int pct = p.Total > 0 ? (int)(p.Done * 100L / p.Total) : 100;
                    if (p.Phase != lastPhase || pct >= lastPercent + 10 || p.Done == p.Total)
                    {
                        lastPhase = p.Phase;
                        lastPercent = pct;
                        string phaseName = p.Phase == "probe" ? "端口/IPMI" : "Web/Redfish";
                        Console.Error.WriteLine($"[{phaseName}] {p.Done}/{p.Total} ({pct}%)");
                    }
                });

            var results = await Scanner.ScanAsync(targets, cfg, stats, progress, cts.Token);
            sw.Stop();

            IEnumerable<HostResult> scope = opts.WarningsOnly
                ? results.Where(r => r.IsBmc && r.HasWarnings)
                : results;

            int alive = results.Count;
            int bmc = results.Count(r => r.IsBmc);
            int warned = results.Count(r => r.IsBmc && r.HasWarnings);

            var meta = new
            {
                version = ScanConstants.Version,
                networks = usedSpecs,
                targets = targets.Count,
                elapsed_seconds = Math.Round(sw.Elapsed.TotalSeconds, 2),
                alive,
                bmc,
                degraded = stats.IsDegraded,
            };

            string outputText = opts.Format switch
            {
                OutputFormat.Json => Exporters.ToJson(scope, opts.ShowAll, meta),
                OutputFormat.Csv => Exporters.ToCsv(scope, opts.ShowAll),
                _ => FormatTable(scope, opts.ShowAll),
            };

            if (!string.IsNullOrWhiteSpace(opts.OutputPath))
            {
                var enc = opts.Format == OutputFormat.Csv ? new UTF8Encoding(true) : new UTF8Encoding(false);
                await File.WriteAllTextAsync(opts.OutputPath, outputText, enc);
                if (!opts.Quiet)
                    await Console.Error.WriteLineAsync($"结果已写入：{opts.OutputPath}");
            }
            else
            {
                Console.OutputEncoding = Encoding.UTF8;
                Console.Write(outputText);
                if (!outputText.EndsWith('\n'))
                    Console.WriteLine();
            }

            if (!opts.Quiet)
            {
                string proxyNote = stats.ProxyFiltered > 0
                    ? $" · 已过滤代理假开放 {stats.ProxyFiltered}"
                    : "";
                await Console.Error.WriteLineAsync($"完成：目标 {targets.Count} · 存活 {alive} · BMC {bmc} · 告警 {warned}{proxyNote} · 耗时 {sw.Elapsed.TotalSeconds:F1}s");
            }

            if (stats.IsDegraded && !cts.IsCancellationRequested)
            {
                await Console.Error.WriteLineAsync($"警告：本机侧有 {stats.SystemicRatio:P0} 的探测发包失败（网卡未连接 / 无路由 / 句柄受限），扫描结果不可信。");
                return 2;
            }

            return 0;
        }
        catch (OperationCanceledException)
        {
            await Console.Error.WriteLineAsync("扫描已取消。");
            return 1;
        }
        catch (Exception ex)
        {
            await Console.Error.WriteLineAsync($"错误：{ex.Message}");
            return 1;
        }
    }

    private static string FormatTable(IEnumerable<HostResult> results, bool showAll)
    {
        var rows = results.Where(r => showAll || r.IsBmc).ToList();
        if (rows.Count == 0)
            return showAll ? "未发现存活主机。\n" : "未发现 BMC 设备（可加 --all 查看全部存活主机）。\n";

        var sb = new StringBuilder();
        sb.AppendLine($"{"IP",-16} {"置信度",-6} {"设备类型",-24} {"开放端口",-24} 告警 / 依据");
        sb.AppendLine(new string('-', 96));

        foreach (var r in rows)
        {
            string conf = string.IsNullOrEmpty(r.Confidence) ? "存活" : r.Confidence;
            string vendor = string.IsNullOrEmpty(r.Vendor) ? "-" : r.Vendor;
            string ports = r.OpenPortsString();
            if (string.IsNullOrEmpty(ports)) ports = "-";

            string detail = r.Warnings.Count > 0
                ? string.Join(" | ", r.Warnings)
                : (r.Evidence.FirstOrDefault() ?? "-");

            sb.AppendLine($"{r.Ip,-16} {conf,-6} {Truncate(vendor, 24),-24} {Truncate(ports, 24),-24} {detail}");
        }
        return sb.ToString();
    }

    private static string Truncate(string s, int maxLen) =>
        s.Length <= maxLen ? s : s[..(maxLen - 1)] + "…";
}
