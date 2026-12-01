using System.Globalization;

namespace ScanBMC.Cli;

public enum OutputFormat
{
    Table,
    Json,
    Csv,
}

public sealed class CliOptions
{
    public List<string> Targets { get; } = new();
    public List<string> Excludes { get; } = new();
    public string? PortsSpec { get; private set; }
    public int? Concurrency { get; private set; }
    public double TimeoutSeconds { get; private set; } = 1.0;
    public int Retries { get; private set; }
    public bool ArpOnly { get; private set; }
    public bool EnableUdp { get; private set; } = true;
    public bool EnableWeb { get; private set; } = true;
    public bool EnableRedfish { get; private set; } = true;
    public bool ShowAll { get; private set; }
    public bool WarningsOnly { get; private set; }
    public OutputFormat Format { get; private set; } = OutputFormat.Table;
    public string? OutputPath { get; private set; }
    public bool Quiet { get; private set; }
    public bool ShowHelp { get; private set; }
    public bool ShowVersion { get; private set; }

    public const string UsageText = """
        用法: scanbmc-cli [选项] [目标...]

        目标:
          支持 CIDR (192.168.1.0/24)、IP 区间 (10.0.0.1-100)、单 IP，多个以空格或逗号分隔；
          省略目标时自动检测本机活动 IPv4 网段。

        选项:
          -t, --target <spec>       指定扫描目标（可重复或逗号分隔）
          -x, --exclude <spec>      排除目标（可重复或逗号分隔）
          -p, --ports <spec>        自定义 TCP 端口（默认: 80,443,623,5900,5985,5988,5989,17990）
          -c, --concurrency <n>     并发数（1~2048，默认按系统 FD 上限自动保护）
              --timeout <sec>       单次探测超时秒数（0.1~30，默认: 1.0）
              --retries <n>         重试次数（0~5，默认: 0）
              --arp-only            仅扫描 ARP 邻居表中的主机
              --no-udp              禁用 UDP/623 IPMI/ASF 探测
              --no-web              禁用 HTTP/HTTPS Web 指纹探测
              --no-redfish          禁用 /redfish/v1/ 探测
              --all                 输出全部存活主机（默认仅输出 BMC）
              --warnings-only       仅输出包含安全/证书告警的 BMC
              --format <type>       输出格式：table（默认）| json | csv
          -o, --output <file>       将结果写入指定文件（CSV 自动带 UTF-8 BOM）
          -q, --quiet               静默模式（不向 stderr 输出进度与摘要）
          -v, --version             显示版本号
          -h, --help                显示帮助信息
        """;

    public static CliOptions Parse(IReadOnlyList<string> args)
    {
        var opts = new CliOptions();

        for (int i = 0; i < args.Count; i++)
        {
            string arg = args[i];
            switch (arg)
            {
                case "-h":
                case "--help":
                    opts.ShowHelp = true;
                    break;
                case "-v":
                case "--version":
                    opts.ShowVersion = true;
                    break;
                case "-t":
                case "--target":
                    AddCsvTokens(opts.Targets, RequireValue(args, ref i, arg));
                    break;
                case "-x":
                case "--exclude":
                    AddCsvTokens(opts.Excludes, RequireValue(args, ref i, arg));
                    break;
                case "-p":
                case "--ports":
                    opts.PortsSpec = RequireValue(args, ref i, arg);
                    break;
                case "-c":
                case "--concurrency":
                {
                    string val = RequireValue(args, ref i, arg);
                    if (!int.TryParse(val, NumberStyles.Integer, CultureInfo.InvariantCulture, out int c) || c is < 1 or > 2048)
                        throw new FormatException($"无效并发数 '{val}'，需为 1~2048 的整数");
                    opts.Concurrency = c;
                    break;
                }
                case "--timeout":
                {
                    string val = RequireValue(args, ref i, arg);
                    if (!double.TryParse(val, NumberStyles.Float, CultureInfo.InvariantCulture, out double t) || !double.IsFinite(t) || t < 0.1 || t > 30)
                        throw new FormatException($"无效超时时间 '{val}'，需为 0.1~30 之间的秒数");
                    opts.TimeoutSeconds = t;
                    break;
                }
                case "--retries":
                {
                    string val = RequireValue(args, ref i, arg);
                    if (!int.TryParse(val, NumberStyles.Integer, CultureInfo.InvariantCulture, out int r) || r is < 0 or > 5)
                        throw new FormatException($"无效重试次数 '{val}'，需为 0~5 的整数");
                    opts.Retries = r;
                    break;
                }
                case "--arp-only":
                    opts.ArpOnly = true;
                    break;
                case "--no-udp":
                    opts.EnableUdp = false;
                    break;
                case "--no-web":
                    opts.EnableWeb = false;
                    break;
                case "--no-redfish":
                    opts.EnableRedfish = false;
                    break;
                case "--all":
                    opts.ShowAll = true;
                    break;
                case "--warnings-only":
                    opts.WarningsOnly = true;
                    break;
                case "--format":
                {
                    string val = RequireValue(args, ref i, arg).Trim().ToLowerInvariant();
                    opts.Format = val switch
                    {
                        "table" => OutputFormat.Table,
                        "json" => OutputFormat.Json,
                        "csv" => OutputFormat.Csv,
                        _ => throw new FormatException($"不支持的输出格式 '{val}'，可选：table | json | csv"),
                    };
                    break;
                }
                case "-o":
                case "--output":
                    opts.OutputPath = RequireValue(args, ref i, arg);
                    break;
                case "-q":
                case "--quiet":
                    opts.Quiet = true;
                    break;
                default:
                    if (arg.StartsWith('-'))
                        throw new FormatException($"未知选项：{arg}（使用 --help 查看用法）");
                    AddCsvTokens(opts.Targets, arg);
                    break;
            }
        }

        if (opts.ShowAll && opts.WarningsOnly)
            throw new FormatException("--all 与 --warnings-only 不能同时使用");

        return opts;
    }

    private static string RequireValue(IReadOnlyList<string> args, ref int index, string flag)
    {
        if (index + 1 >= args.Count)
            throw new FormatException($"选项 {flag} 缺少参数值");
        index++;
        return args[index];
    }

    private static void AddCsvTokens(List<string> dest, string raw)
    {
        foreach (var part in raw.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            if (!string.IsNullOrEmpty(part))
                dest.Add(part);
        }
    }
}
