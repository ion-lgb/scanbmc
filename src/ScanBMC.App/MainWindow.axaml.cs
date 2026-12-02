using System.Collections;
using System.Collections.ObjectModel;
using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Text;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Interactivity;
using Avalonia.Media;
using Avalonia.Media.Immutable;
using Avalonia.Platform.Storage;
using Avalonia.Threading;
using Avalonia.VisualTree;
using ScanBMC.App.Dialogs;
using ScanBMC.Core;

namespace ScanBMC.App;

public sealed class EvidenceItem
{
    public string Text { get; init; } = "";
    public IBrush Bg { get; init; } = Brushes.Transparent;
    public IBrush Border { get; init; } = Brushes.Transparent;
    public Thickness BorderThickness { get; init; } = new(0);
    public IBrush Fg { get; init; } = Brushes.Black;
    public IBrush Dot { get; init; } = Brushes.Gray;
}

public sealed class HostRow
{
    public HostResult Raw { get; }
    public string Ip => Raw.Ip;
    public uint IpSortKey { get; }
    public int ConfidenceRank => ScanConstants.ConfidenceRank(Raw.Confidence);
    public string ConfidenceDisplay => string.IsNullOrEmpty(Raw.Confidence) ? "存活" : Raw.Confidence;
    public string VendorDisplay => string.IsNullOrEmpty(Raw.Vendor) ? "—" : Raw.Vendor;
    public string OpenPorts { get; }
    public string CompactPorts { get; }
    public int WarningCount { get; }
    public bool HasWarning => WarningCount > 0;
    public string WarningShort { get; }
    public string ProtocolSummary { get; }

    public IBrush ConfidenceBg { get; }
    public IBrush ConfidenceFg { get; }
    public IBrush ConfidenceBorder { get; }

    public IBrush WarningBg { get; }
    public IBrush WarningFg { get; }
    public IBrush WarningBorder { get; }

    internal static readonly IBrush WarnAmberFgBrush = Solid(0x8A, 0x53, 0x00);
    internal static readonly IBrush WarnRedFgBrush = Solid(0xA4, 0x26, 0x2C);

    private static readonly IBrush ConfirmedBg = Solid(0xDF, 0xF6, 0xDD);
    private static readonly IBrush ConfirmedFg = Solid(0x10, 0x7C, 0x10);
    private static readonly IBrush ConfirmedBd = Solid(0xBC, 0xE8, 0xB7);

    private static readonly IBrush LikelyBg = Solid(0xE8, 0xF2, 0xFC);
    private static readonly IBrush LikelyFg = Solid(0x00, 0x5A, 0x9E);
    private static readonly IBrush LikelyBd = Solid(0xB8, 0xD7, 0xF5);

    private static readonly IBrush NeutralBg = Solid(0xF3, 0xF3, 0xF3);
    private static readonly IBrush NeutralFg = Solid(0x5E, 0x5E, 0x5E);
    private static readonly IBrush NeutralBd = Solid(0xE0, 0xE0, 0xE0);

    private static readonly IBrush WarnAmberBg = Solid(0xFF, 0xF4, 0xCE);
    private static readonly IBrush WarnAmberFg = WarnAmberFgBrush;
    private static readonly IBrush WarnAmberBd = Solid(0xF0, 0xD2, 0x8B);

    private static readonly IBrush WarnRedBg = Solid(0xFD, 0xE7, 0xE9);
    private static readonly IBrush WarnRedFg = WarnRedFgBrush;
    private static readonly IBrush WarnRedBd = Solid(0xF1, 0xB8, 0xBE);

    private static readonly IBrush NormalFg = Solid(0x2B, 0x2B, 0x2B);
    private static readonly IBrush NormalDot = Solid(0x00, 0x67, 0xC0);

    private static IBrush Solid(byte r, byte g, byte b) =>
        new ImmutableSolidColorBrush(Color.FromRgb(r, g, b));

    public HostRow(HostResult raw)
    {
        Raw = raw;
        IpSortKey = NetworkDiscovery.IpToUInt(IPAddress.Parse(raw.Ip));
        OpenPorts = raw.OpenPortsString();
        CompactPorts = BuildCompactPorts(raw);

        var warns = raw.Warnings;
        WarningCount = warns.Count;
        if (warns.Count > 0)
        {
            string first = warns[0].TrimStart('⚠', ' ');
            WarningShort = warns.Count > 1 ? $"{first} (+{warns.Count - 1})" : first;
            bool severe = warns.Any(w => w.Contains("已过期") || w.Contains("匿名登录"));
            (WarningBg, WarningFg, WarningBorder) = severe
                ? (WarnRedBg, WarnRedFg, WarnRedBd)
                : (WarnAmberBg, WarnAmberFg, WarnAmberBd);
        }
        else
        {
            WarningShort = "";
            (WarningBg, WarningFg, WarningBorder) = (Brushes.Transparent, Brushes.Transparent, Brushes.Transparent);
        }

        ProtocolSummary = BuildProtocolSummary(raw);

        (ConfidenceBg, ConfidenceFg, ConfidenceBorder) = raw.Confidence switch
        {
            ScanConstants.ConfConfirmed => (ConfirmedBg, ConfirmedFg, ConfirmedBd),
            ScanConstants.ConfLikely => (LikelyBg, LikelyFg, LikelyBd),
            _ => (NeutralBg, NeutralFg, NeutralBd),
        };
    }

    private static string BuildCompactPorts(HostResult r)
    {
        var list = new List<string>();
        if (r.Ipmi is not null || r.AsfPong || r.DeviceId is not null)
            list.Add("623/udp");
        list.AddRange(r.Ports.OrderBy(p => p.Port).Select(p => p.Port.ToString()));
        return list.Count > 0 ? string.Join(", ", list) : "—";
    }

    private static string BuildProtocolSummary(HostResult r)
    {
        var parts = new List<string>();
        if (r.Ipmi is { } ipmi)
        {
            string v = ipmi.Versions.Count > 0 ? $"v{string.Join("/", ipmi.Versions)}" : "";
            parts.Add($"IPMI {v}".Trim());
        }
        else if (r.AsfPong)
        {
            parts.Add("ASF Pong");
        }

        if (r.DeviceId is { CompletionCode: 0 } dev && !string.IsNullOrEmpty(dev.Firmware))
            parts.Add($"FW {dev.Firmware}");

        if (r.Redfish is { } rf)
            parts.Add(string.IsNullOrEmpty(rf.Version) ? $"Redfish ({rf.Status})" : $"Redfish {rf.Version}");

        CertInfo? cert = r.Redfish?.Cert ?? r.Web.FirstOrDefault(w => w.Cert is not null)?.Cert;
        if (cert is not null && !cert.Expired)
            parts.Add($"TLS 至 {cert.NotAfter}");

        if (parts.Count == 0)
        {
            var nonWarn = r.Evidence.Where(e => !e.StartsWith("⚠", StringComparison.Ordinal)).Take(2);
            return string.Join(" · ", nonWarn);
        }
        return string.Join("  ·  ", parts);
    }

    public List<EvidenceItem> BuildEvidenceItems()
    {
        var items = new List<EvidenceItem>();
        // 告警条目置顶显示，其余按原序排列
        var ordered = Raw.Evidence
            .OrderByDescending(e => e.StartsWith("⚠", StringComparison.Ordinal))
            .ToList();

        if (ordered.Count == 0)
        {
            items.Add(new EvidenceItem
            {
                Text = "无 BMC 特征证据（普通局域网存活主机）",
                Fg = NeutralFg,
                Dot = NeutralFg,
            });
            return items;
        }

        foreach (var ev in ordered)
        {
            if (ev.StartsWith("⚠", StringComparison.Ordinal))
            {
                bool severe = ev.Contains("已过期") || ev.Contains("匿名登录");
                items.Add(new EvidenceItem
                {
                    Text = ev.TrimStart('⚠', ' '),
                    Bg = severe ? WarnRedBg : WarnAmberBg,
                    Border = severe ? WarnRedBd : WarnAmberBd,
                    BorderThickness = new Thickness(1),
                    Fg = severe ? WarnRedFg : WarnAmberFg,
                    Dot = severe ? WarnRedFg : WarnAmberFg,
                });
            }
            else
            {
                items.Add(new EvidenceItem
                {
                    Text = ev,
                    Fg = NormalFg,
                    Dot = NormalDot,
                });
            }
        }
        return items;
    }

    public string FormatFullReport()
    {
        var sb = new StringBuilder();
        sb.AppendLine($"IP 地址  : {Raw.Ip}");
        sb.AppendLine($"置信度   : {ConfidenceDisplay}");
        sb.AppendLine($"设备类型 : {VendorDisplay}");
        sb.AppendLine($"开放端口 : {(string.IsNullOrEmpty(OpenPorts) ? "-" : OpenPorts)}");
        sb.AppendLine($"管理地址 : {Raw.PreferredUrl()}");
        sb.AppendLine();
        sb.AppendLine("判定依据:");
        foreach (var ev in Raw.Evidence)
            sb.AppendLine($"  - {ev}");
        return sb.ToString().TrimEnd();
    }
}

public partial class MainWindow : Window
{
    private const int MaxHosts = 8192;
    private static readonly IBrush DefaultTextPrimaryBrush = new ImmutableSolidColorBrush(Color.FromRgb(0x1A, 0x1A, 0x1A));

    private readonly ObservableCollection<HostRow> _visibleRows = new();
    private List<HostResult> _allResults = new();
    private object _lastMeta = new();
    private CancellationTokenSource? _cts;
    private bool _isScanning;
    private bool _isClosed;

    public MainWindow()
    {
        InitializeComponent();
        PortsBox.Text = string.Join(",", ScanConstants.DefaultTcpPorts.Keys.OrderBy(p => p));
        ConcurrencyBox.Text = PlatformRuntime.GetSafeConcurrency(256).ToString(CultureInfo.InvariantCulture);
        ResultsGrid.ItemsSource = _visibleRows;
        ConfigureColumnSorting();
        PropUrlBtn.IsEnabled = false;

        if (!string.IsNullOrEmpty(Environment.GetEnvironmentVariable("SCANBMC_GUI_SMOKE")))
        {
            var timer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(2) };
            timer.Tick += (_, _) => { timer.Stop(); Close(); };
            timer.Start();
        }
    }

    private void ConfigureColumnSorting()
    {
        if (ResultsGrid.Columns.Count < 6)
            return;

        ResultsGrid.Columns[0].CustomSortComparer = CompareRows(r => r.IpSortKey);
        ResultsGrid.Columns[1].CustomSortComparer = CompareRows(r => r.ConfidenceRank);
        ResultsGrid.Columns[2].CustomSortComparer = CompareRows(r => r.VendorDisplay, StringComparer.OrdinalIgnoreCase);
        ResultsGrid.Columns[3].CustomSortComparer = CompareRows(r => r.CompactPorts, StringComparer.OrdinalIgnoreCase);
        ResultsGrid.Columns[4].CustomSortComparer = CompareRows(r => r.WarningCount);
        ResultsGrid.Columns[5].CustomSortComparer = CompareRows(r => r.ProtocolSummary, StringComparer.OrdinalIgnoreCase);
    }

    private static IComparer CompareRows<TKey>(Func<HostRow, TKey> keySelector, IComparer<TKey>? comparer = null)
    {
        var cmp = comparer ?? Comparer<TKey>.Default;
        return Comparer<object?>.Create((a, b) => (a, b) switch
        {
            (HostRow ra, HostRow rb) => cmp.Compare(keySelector(ra), keySelector(rb)),
            (null, null) => 0,
            (null, _) => -1,
            (_, null) => 1,
            _ => 0,
        });
    }

    private IBrush GetPrimaryTextBrush() =>
        this.TryFindResource("TextPrimaryBrush", out var res) && res is IBrush brush
            ? brush
            : DefaultTextPrimaryBrush;

    private async Task ShowMessageAsync(string title, string message, DialogKind kind)
    {
        if (_isClosed) return;
        await MessageDialog.ShowAsync(this, title, message, kind);
    }

    private void DetectNetBtn_Click(object? sender, RoutedEventArgs e)
    {
        var nets = NetworkDiscovery.DetectLocalNetworks();
        if (nets.Count == 0)
        {
            StatusText.Text = "未检测到活动 IPv4 网段，请手动输入目标。";
            return;
        }
        TargetsBox.Text = string.Join(", ", nets.Select(n => n.ToString()));
        StatusText.Text = $"已检测到 {nets.Count} 个本机网段：{TargetsBox.Text}";
    }

    private void AdvancedToggle_Changed(object? sender, RoutedEventArgs e)
    {
        bool open = AdvancedToggle.IsChecked == true;
        AdvancedPanel.IsVisible = open;
        AdvancedToggleText.Text = open ? "选项 ▴" : "选项 ▾";
    }

    private void TargetsBox_KeyDown(object? sender, KeyEventArgs e)
    {
        if (e.Key == Key.Enter && !_isScanning)
            StartBtn_Click(sender, e);
    }

    private async void StartBtn_Click(object? sender, RoutedEventArgs e)
    {
        if (_isScanning) return;

        List<string> targets;
        List<int> tcpPorts;
        int concurrency;
        double timeoutSec;
        int retries;
        List<string> usedSpecs;

        try
        {
            usedSpecs = (TargetsBox.Text ?? "")
                .Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                .ToList();

            if (usedSpecs.Count == 0)
            {
                var nets = NetworkDiscovery.DetectLocalNetworks();
                if (nets.Count == 0)
                {
                    await ShowMessageAsync("提示", "无法自动检测本机活动网段，请在「扫描目标」手动输入（如 192.168.1.0/24）。", DialogKind.Warning);
                    return;
                }
                usedSpecs = nets.Select(n => n.ToString()).ToList();
            }

            var excludes = (ExcludeBox.Text ?? "")
                .Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                .ToList();

            if (ArpOnlyCheck.IsChecked == true)
            {
                var arpIps = await NetworkDiscovery.GetArpNeighborsAsync();
                if (_isClosed) return;
                var neighbors = NetworkDiscovery.FilterToSpecs(arpIps, usedSpecs);
                if (neighbors.Count == 0)
                {
                    await ShowMessageAsync("提示", "ARP 表中没有落在目标范围内的地址，请取消「仅扫描 ARP 邻居」或更换目标网段。", DialogKind.Warning);
                    return;
                }
                targets = NetworkDiscovery.BuildTargets(neighbors, excludes, MaxHosts);
            }
            else
            {
                targets = NetworkDiscovery.BuildTargets(usedSpecs, excludes, MaxHosts);
            }

            string portSpec = string.IsNullOrWhiteSpace(PortsBox.Text)
                ? string.Join(",", ScanConstants.DefaultTcpPorts.Keys.OrderBy(p => p))
                : PortsBox.Text;
            tcpPorts = NetworkDiscovery.ParsePorts(portSpec);

            if (!int.TryParse((ConcurrencyBox.Text ?? "").Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out concurrency) || concurrency < 1 || concurrency > 2048)
                throw new FormatException("并发数需为 1~2048 的整数");
            if (!double.TryParse((TimeoutBox.Text ?? "").Trim(), NumberStyles.Float, CultureInfo.InvariantCulture, out timeoutSec) || !double.IsFinite(timeoutSec) || timeoutSec < 0.1 || timeoutSec > 30)
                throw new FormatException("超时需为 0.1~30 之间的秒数");
            if (!int.TryParse((RetriesBox.Text ?? "").Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out retries) || retries < 0 || retries > 5)
                throw new FormatException("重试次数需为 0~5 的整数");
        }
        catch (Exception ex)
        {
            await ShowMessageAsync("错误", $"参数错误：{ex.Message}", DialogKind.Error);
            return;
        }

        if (targets.Count == 0)
        {
            await ShowMessageAsync("提示", "目标列表为空，请检查目标与排除设置。", DialogKind.Warning);
            return;
        }
        if (targets.Count > MaxHosts)
        {
            await ShowMessageAsync("提示", $"目标数 {targets.Count} 超过上限 {MaxHosts}，请缩小网段范围。", DialogKind.Warning);
            return;
        }

        var cfg = new ScanConfig
        {
            TcpPorts = tcpPorts,
            Concurrency = concurrency,
            Timeout = TimeSpan.FromSeconds(timeoutSec),
            Retries = retries,
            EnableUdp = UdpCheck.IsChecked == true,
            EnableWeb = WebCheck.IsChecked == true,
            EnableRedfish = RedfishCheck.IsChecked == true,
        };

        SetBusy(true);
        _allResults.Clear();
        _visibleRows.Clear();
        ClearInspector();
        UpdateSegmentCounts();
        EmptyTitle.Text = "正在扫描…";
        EmptySubtitle.Text = $"目标网段：{string.Join(", ", usedSpecs)}（共 {targets.Count} 个地址）";
        EmptyOverlay.IsVisible = true;
        SummaryText.Text = "";
        StatusText.Text = $"正在扫描 {string.Join(", ", usedSpecs)}（{targets.Count} 个地址）…";
        ScanProgressBar.IsVisible = true;
        ScanProgressBar.Value = 0;

        var scanCts = new CancellationTokenSource();
        _cts = scanCts;
        var stats = new ProbeStats();
        var sw = Stopwatch.StartNew();

        var progress = new Progress<ScanProgress>(p =>
        {
            if (_isClosed || !_isScanning || !ReferenceEquals(_cts, scanCts) || scanCts.IsCancellationRequested)
                return;
            string phaseName = p.Phase == "probe" ? "端口与 IPMI 发现" : "Web / Redfish 指纹识别";
            ScanProgressBar.Maximum = Math.Max(1, p.Total);
            ScanProgressBar.Value = p.Done;
            StatusText.Text = $"{phaseName}：{p.Done} / {p.Total}";
        });

        try
        {
            var results = await Scanner.ScanAsync(targets, cfg, stats, progress, scanCts.Token);
            sw.Stop();
            if (_isClosed) return;

            _allResults = results;
            int alive = results.Count;
            int bmc = results.Count(r => r.IsBmc);
            int warned = results.Count(r => r.IsBmc && r.HasWarnings);

            _lastMeta = new
            {
                version = ScanConstants.Version,
                networks = usedSpecs,
                targets = targets.Count,
                elapsed_seconds = Math.Round(sw.Elapsed.TotalSeconds, 2),
                alive,
                bmc,
                degraded = stats.IsDegraded,
            };

            UpdateSegmentCounts();
            RefreshFilteredRows();

            StatusText.Text = scanCts.IsCancellationRequested
                ? $"已停止（耗时 {sw.Elapsed.TotalSeconds:F1}s）"
                : $"扫描完成：{string.Join(", ", usedSpecs)}，耗时 {sw.Elapsed.TotalSeconds:F1}s";

            string proxyNote = stats.ProxyFiltered > 0
                ? $"   ·   已过滤代理假开放 {stats.ProxyFiltered}"
                : "";
            SummaryText.Text = $"目标 {targets.Count}   ·   存活 {alive}   ·   BMC {bmc}   ·   告警 {warned}{proxyNote}";

            if (stats.IsDegraded && !scanCts.IsCancellationRequested)
            {
                await ShowMessageAsync(
                    "扫描结果不可信",
                    $"本机侧有 {stats.SystemicRatio:P0} 的探测发包失败（网卡未连接 / 无路由 / 句柄受限），本次扫描结果不可信。",
                    DialogKind.Warning);
            }
        }
        catch (Exception ex)
        {
            if (!_isClosed)
            {
                await ShowMessageAsync("错误", $"扫描过程出错：{ex.Message}", DialogKind.Error);
                StatusText.Text = "扫描失败";
            }
        }
        finally
        {
            if (ReferenceEquals(_cts, scanCts))
                _cts = null;
            scanCts.Dispose();
            if (!_isClosed)
            {
                ScanProgressBar.IsVisible = false;
                SetBusy(false);
            }
            else
            {
                _isScanning = false;
            }
        }
    }

    private void StopBtn_Click(object? sender, RoutedEventArgs e)
    {
        if (_cts is not null && !_cts.IsCancellationRequested)
        {
            StatusText.Text = "正在停止…";
            _cts.Cancel();
        }
    }

    private void SetBusy(bool busy)
    {
        _isScanning = busy;
        StartBtn.IsEnabled = !busy;
        StopBtn.IsEnabled = busy;
        TargetsBox.IsEnabled = !busy;
        DetectNetBtn.IsEnabled = !busy;
        AdvancedPanel.IsEnabled = !busy;
    }

    private void UpdateSegmentCounts()
    {
        if (_allResults.Count == 0)
        {
            ModeBmcRadio.Content = "BMC";
            ModeWarnRadio.Content = "告警";
            ModeAllRadio.Content = "全部存活";
            return;
        }
        int bmc = _allResults.Count(r => r.IsBmc);
        int warn = _allResults.Count(r => r.IsBmc && r.HasWarnings);
        int alive = _allResults.Count;
        ModeBmcRadio.Content = $"BMC ({bmc})";
        ModeWarnRadio.Content = $"告警 ({warn})";
        ModeAllRadio.Content = $"全部 ({alive})";
    }

    private void FilterRadio_Changed(object? sender, RoutedEventArgs e)
    {
        if (!IsLoaded) return;
        if (sender is RadioButton rb && rb.IsChecked != true) return;
        RefreshFilteredRows();
    }

    private void FilterBox_TextChanged(object? sender, TextChangedEventArgs e)
    {
        if (!IsLoaded) return;
        RefreshFilteredRows();
    }

    private void RefreshFilteredRows()
    {
        string kw = (FilterBox.Text ?? "").Trim();
        bool modeAll = ModeAllRadio.IsChecked == true;
        bool modeWarn = ModeWarnRadio.IsChecked == true;

        _visibleRows.Clear();
        foreach (var host in _allResults)
        {
            if (!modeAll && !host.IsBmc) continue;
            if (modeWarn && !host.HasWarnings) continue;
            if (!string.IsNullOrEmpty(kw))
            {
                bool match = host.Ip.Contains(kw, StringComparison.OrdinalIgnoreCase)
                    || host.Vendor.Contains(kw, StringComparison.OrdinalIgnoreCase)
                    || host.OpenPortsString().Contains(kw, StringComparison.OrdinalIgnoreCase)
                    || host.Evidence.Any(ev => ev.Contains(kw, StringComparison.OrdinalIgnoreCase));
                if (!match) continue;
            }
            _visibleRows.Add(new HostRow(host));
        }

        if (_visibleRows.Count > 0)
        {
            EmptyOverlay.IsVisible = false;
            if (ResultsGrid.SelectedItem is null)
                ResultsGrid.SelectedIndex = 0;
        }
        else
        {
            ClearInspector();
            if (!_isScanning)
            {
                EmptyTitle.Text = _allResults.Count == 0 ? "未发现存活设备" : "无匹配筛选条件的设备";
                EmptySubtitle.Text = _allResults.Count == 0
                    ? "请确认目标网段可达，或适当增大超时时间后重试"
                    : "尝试清空搜索词或切换上方视图过滤选项";
                EmptyOverlay.IsVisible = true;
            }
        }
    }

    private void ResultsGrid_SelectionChanged(object? sender, SelectionChangedEventArgs e)
    {
        if (ResultsGrid.SelectedItem is not HostRow row)
        {
            ClearInspector();
            return;
        }

        var r = row.Raw;
        InspectorTitle.Text = r.Ip;
        InspectorVendor.Text = $"{row.VendorDisplay}  ·  {row.ConfidenceDisplay}";

        PropUrlText.Text = r.PreferredUrl();
        PropPortsText.Text = string.IsNullOrEmpty(row.OpenPorts) ? "—" : row.OpenPorts;

        if (r.Ipmi is { CompletionCode: 0 } ipmi)
        {
            string ver = ipmi.Versions.Count > 0 ? $"v{string.Join("/", ipmi.Versions)}" : "IPMI";
            string auth = ipmi.AuthTypes.Count > 0 ? $"  ({string.Join(", ", ipmi.AuthTypes)})" : "";
            PropIpmiText.Text = $"{ver} · 通道 {ipmi.Channel}{auth}";
        }
        else if (r.AsfPong)
        {
            PropIpmiText.Text = "仅响应 ASF Presence Pong";
        }
        else
        {
            PropIpmiText.Text = "—";
        }

        if (r.DeviceId is { CompletionCode: 0 } dev)
        {
            string prod = dev.ProductId != 0 ? $"  ·  产品 0x{dev.ProductId:X4}" : "";
            string state = dev.Available ? "" : "  [更新/不可用]";
            PropFirmwareText.Text = $"FW {dev.Firmware}  ·  IPMI {dev.IpmiVersion}{prod}{state}";
        }
        else
        {
            PropFirmwareText.Text = "—";
        }

        if (r.Redfish is { } rf)
        {
            var sb = new StringBuilder($"HTTP {rf.Status}");
            if (!string.IsNullOrEmpty(rf.Version)) sb.Append($" · v{rf.Version}");
            if (!string.IsNullOrEmpty(rf.Product)) sb.Append($" · {rf.Product}");
            PropRedfishText.Text = sb.ToString();
        }
        else
        {
            PropRedfishText.Text = "—";
        }

        CertInfo? cert = r.Redfish?.Cert ?? r.Web.FirstOrDefault(w => w.Cert is not null)?.Cert;
        if (cert is not null)
        {
            string cn = string.IsNullOrEmpty(cert.SubjectCn) ? "-" : cert.SubjectCn;
            PropCertText.Text = cert.Expired
                ? $"已过期 ({cert.NotAfter}) · CN={cn}"
                : $"有效期至 {cert.NotAfter}（剩余 {cert.DaysLeft} 天）· CN={cn}";
            PropCertText.Foreground = cert.Expired
                ? HostRow.WarnRedFgBrush
                : cert.DaysLeft <= 30
                    ? HostRow.WarnAmberFgBrush
                    : GetPrimaryTextBrush();
        }
        else
        {
            PropCertText.Text = "—";
            PropCertText.Foreground = GetPrimaryTextBrush();
        }

        EvidenceList.ItemsSource = row.BuildEvidenceItems();
        PropUrlBtn.IsEnabled = true;
        OpenBrowserBtn.IsEnabled = true;
        CopyIpBtn.IsEnabled = true;
        CopyDetailBtn.IsEnabled = true;
    }

    private void ClearInspector()
    {
        InspectorTitle.Text = "设备详情";
        InspectorVendor.Text = "";
        PropUrlText.Text = "—";
        PropUrlBtn.IsEnabled = false;
        PropPortsText.Text = "—";
        PropIpmiText.Text = "—";
        PropFirmwareText.Text = "—";
        PropRedfishText.Text = "—";
        PropCertText.Text = "—";
        PropCertText.Foreground = GetPrimaryTextBrush();
        EvidenceList.ItemsSource = null;
        OpenBrowserBtn.IsEnabled = false;
        CopyIpBtn.IsEnabled = false;
        CopyDetailBtn.IsEnabled = false;
    }

    private async void ResultsGrid_DoubleTapped(object? sender, TappedEventArgs e)
    {
        var rowElement = (e.Source as Visual)?.FindAncestorOfType<DataGridRow>();
        if (rowElement?.DataContext is HostRow row)
            await OpenUrlAsync(row.Raw.PreferredUrl());
    }

    private async void CtxOpenPreferred_Click(object? sender, RoutedEventArgs e)
    {
        if (ResultsGrid.SelectedItem is HostRow row)
            await OpenUrlAsync(row.Raw.PreferredUrl());
    }

    private async void CtxOpenHttps_Click(object? sender, RoutedEventArgs e)
    {
        if (ResultsGrid.SelectedItem is HostRow row)
            await OpenUrlAsync($"https://{row.Ip}/");
    }

    private async void CtxOpenHttp_Click(object? sender, RoutedEventArgs e)
    {
        if (ResultsGrid.SelectedItem is HostRow row)
            await OpenUrlAsync($"http://{row.Ip}/");
    }

    private async void CtxCopyIp_Click(object? sender, RoutedEventArgs e)
    {
        if (ResultsGrid.SelectedItem is HostRow row)
            await TrySetClipboardTextAsync(row.Ip, $"已复制 IP：{row.Ip}");
    }

    private async void CtxCopyDetails_Click(object? sender, RoutedEventArgs e)
    {
        if (ResultsGrid.SelectedItem is HostRow row)
            await TrySetClipboardTextAsync(row.FormatFullReport(), $"已复制 {row.Ip} 的完整设备报告");
    }

    private async Task TrySetClipboardTextAsync(string text, string successStatus)
    {
        var clipboard = TopLevel.GetTopLevel(this)?.Clipboard;
        if (clipboard is null)
        {
            StatusText.Text = "当前桌面环境不支持剪贴板写入。";
            return;
        }

        for (int attempt = 0; attempt < 3; attempt++)
        {
            try
            {
                await clipboard.SetTextAsync(text);
                StatusText.Text = successStatus;
                return;
            }
            catch
            {
                if (attempt < 2)
                    await Task.Delay(30);
            }
        }
        StatusText.Text = "剪贴板正被其他程序占用，复制失败，请稍后重试。";
    }

    private async Task OpenUrlAsync(string url)
    {
        try
        {
            var topLevel = TopLevel.GetTopLevel(this);
            if (topLevel is not null && await topLevel.Launcher.LaunchUriAsync(new Uri(url)))
            {
                StatusText.Text = $"已在浏览器中打开 {url}";
                return;
            }

            if (OperatingSystem.IsWindows())
            {
                Process.Start(new ProcessStartInfo(url) { UseShellExecute = true });
            }
            else if (OperatingSystem.IsMacOS())
            {
                Process.Start(new ProcessStartInfo("open", url) { UseShellExecute = false });
            }
            else
            {
                Process.Start(new ProcessStartInfo("xdg-open", url) { UseShellExecute = false });
            }
            StatusText.Text = $"已在浏览器中打开 {url}";
        }
        catch (Exception ex)
        {
            await ShowMessageAsync("错误", $"无法打开浏览器：{ex.Message}", DialogKind.Error);
        }
    }

    private IEnumerable<HostResult> GetExportScope(out bool showAll)
    {
        showAll = ModeAllRadio.IsChecked == true;
        if (ModeWarnRadio.IsChecked == true)
            return _allResults.Where(r => r.IsBmc && r.HasWarnings);
        return _allResults;
    }

    private async void ExportJsonBtn_Click(object? sender, RoutedEventArgs e)
    {
        if (_allResults.Count == 0)
        {
            await ShowMessageAsync("导出 JSON", "还没有可导出的扫描结果，请先运行扫描。", DialogKind.Info);
            return;
        }

        var topLevel = TopLevel.GetTopLevel(this);
        if (topLevel is null) return;

        var file = await topLevel.StorageProvider.SaveFilePickerAsync(new FilePickerSaveOptions
        {
            Title = "导出为 JSON 数据",
            SuggestedFileName = "scanbmc-results.json",
            DefaultExtension = "json",
            FileTypeChoices = new[]
            {
                new FilePickerFileType("JSON 文件") { Patterns = new[] { "*.json" } },
            },
        });
        if (file is null) return;

        try
        {
            var scope = GetExportScope(out bool showAll);
            string json = Exporters.ToJson(scope, showAll, _lastMeta);
            await using var stream = await file.OpenWriteAsync();
            if (stream.CanSeek) stream.SetLength(0);
            await using var writer = new StreamWriter(stream, new UTF8Encoding(false));
            await writer.WriteAsync(json);
            StatusText.Text = $"已导出 JSON：{file.Name}";
        }
        catch (Exception ex)
        {
            await ShowMessageAsync("错误", $"写入失败：{ex.Message}", DialogKind.Error);
        }
    }

    private async void ExportCsvBtn_Click(object? sender, RoutedEventArgs e)
    {
        if (_allResults.Count == 0)
        {
            await ShowMessageAsync("导出 CSV", "还没有可导出的扫描结果，请先运行扫描。", DialogKind.Info);
            return;
        }

        var topLevel = TopLevel.GetTopLevel(this);
        if (topLevel is null) return;

        var file = await topLevel.StorageProvider.SaveFilePickerAsync(new FilePickerSaveOptions
        {
            Title = "导出为 CSV 表格（Excel 兼容）",
            SuggestedFileName = "scanbmc-results.csv",
            DefaultExtension = "csv",
            FileTypeChoices = new[]
            {
                new FilePickerFileType("CSV 文件") { Patterns = new[] { "*.csv" } },
            },
        });
        if (file is null) return;

        try
        {
            var scope = GetExportScope(out bool showAll);
            string csv = Exporters.ToCsv(scope, showAll);
            await using var stream = await file.OpenWriteAsync();
            if (stream.CanSeek) stream.SetLength(0);
            await using var writer = new StreamWriter(stream, new UTF8Encoding(true));
            await writer.WriteAsync(csv);
            StatusText.Text = $"已导出 CSV：{file.Name}";
        }
        catch (Exception ex)
        {
            await ShowMessageAsync("错误", $"写入失败：{ex.Message}", DialogKind.Error);
        }
    }

    protected override void OnClosed(EventArgs e)
    {
        _isClosed = true;
        _cts?.Cancel();
        base.OnClosed(e);
    }
}
