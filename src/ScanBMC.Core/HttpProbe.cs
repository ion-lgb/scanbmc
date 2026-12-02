using System.IO.Compression;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace ScanBMC.Core;

public static partial class HttpProbe
{
    private static readonly TimeSpan UnframedIdleReadTimeout = TimeSpan.FromMilliseconds(350);

    private readonly record struct HttpFrameStatus(
        bool HeadersComplete,
        bool IsComplete,
        bool HasKnownFraming,
        bool CanReuseConnection);

    private sealed class HttpConnection : IAsyncDisposable
    {
        public TcpClient Tcp { get; }
        public SslStream? Ssl { get; }
        public Stream Stream { get; }
        public CertInfo? Cert { get; }
        public bool UsedLegacyTls { get; }

        public HttpConnection(TcpClient tcp, SslStream? ssl, Stream stream, CertInfo? cert, bool usedLegacyTls)
        {
            Tcp = tcp;
            Ssl = ssl;
            Stream = stream;
            Cert = cert;
            UsedLegacyTls = usedLegacyTls;
        }

        public async ValueTask DisposeAsync()
        {
            if (Ssl is not null)
                await Ssl.DisposeAsync().ConfigureAwait(false);
            Tcp.Dispose();
        }
    }
    [GeneratedRegex(@"HTTP/\d\.\d\s+(\d{3})")]
    private static partial Regex StatusLineRegex();

    [GeneratedRegex(@"<title[^>]*>(.{0,200}?)</title>", RegexOptions.IgnoreCase | RegexOptions.Singleline)]
    private static partial Regex TitleRegex();

    [GeneratedRegex(@"\s+")]
    private static partial Regex MultiSpaceRegex();

    public sealed class RawHttpResponse
    {
        public int Status { get; init; }
        public Dictionary<string, string> Headers { get; init; } = new(StringComparer.OrdinalIgnoreCase);
        public string Title { get; init; } = "";
        public string Body { get; init; } = "";
        public CertInfo? Cert { get; init; }
    }

    public static byte[] Dechunk(byte[] body)
    {
        using var ms = new MemoryStream();
        int pos = 0;
        while (pos < body.Length)
        {
            int crlf = IndexOfCrlf(body, pos);
            if (crlf < 0) break;

            string line = Encoding.ASCII.GetString(body, pos, crlf - pos);
            int semi = line.IndexOf(';');
            if (semi >= 0) line = line[..semi];
            if (!int.TryParse(line.Trim(), System.Globalization.NumberStyles.HexNumber, null, out int size) || size <= 0)
                break;

            int dataStart = crlf + 2;
            int available = Math.Min(size, body.Length - dataStart);
            if (available > 0)
                ms.Write(body, dataStart, available);
            if (available < size)
                break;

            pos = dataStart + size;
            while (pos < body.Length && (body[pos] == '\r' || body[pos] == '\n'))
                pos++;
        }
        return ms.ToArray();
    }

    private static int IndexOfCrlf(byte[] buf, int start)
    {
        for (int i = start; i + 1 < buf.Length; i++)
        {
            if (buf[i] == '\r' && buf[i + 1] == '\n')
                return i;
        }
        return -1;
    }

    /// <summary>解 chunked + 解压 gzip/deflate（兼容截断响应，尽量解出已收到的前半段文本）。</summary>
    public static byte[] DecodeBody(IReadOnlyDictionary<string, string> headers, byte[] body)
    {
        if (headers.TryGetValue("transfer-encoding", out var te) &&
            te.Contains("chunked", StringComparison.OrdinalIgnoreCase))
        {
            body = Dechunk(body);
        }

        if (!headers.TryGetValue("content-encoding", out var ce) ||
            string.IsNullOrWhiteSpace(ce) ||
            body.Length == 0)
        {
            return body;
        }

        if (ce.Contains("gzip", StringComparison.OrdinalIgnoreCase))
        {
            var decoded = TryDecompressPartial(body, s => new GZipStream(s, CompressionMode.Decompress));
            if (decoded.Length > 0) return decoded;
        }
        else if (ce.Contains("deflate", StringComparison.OrdinalIgnoreCase))
        {
            var decoded = TryDecompressPartial(body, s => new ZLibStream(s, CompressionMode.Decompress));
            if (decoded.Length > 0) return decoded;
            decoded = TryDecompressPartial(body, s => new DeflateStream(s, CompressionMode.Decompress));
            if (decoded.Length > 0) return decoded;
        }

        return body;
    }

    private static byte[] TryDecompressPartial(byte[] data, Func<Stream, Stream> wrap)
    {
        using var input = new MemoryStream(data);
        using var output = new MemoryStream();
        try
        {
            using var ds = wrap(input);
            byte[] buf = new byte[1024];
            int n;
            while ((n = ds.Read(buf, 0, buf.Length)) > 0)
            {
                output.Write(buf, 0, n);
                if (output.Length >= 32768) break;
            }
        }
        catch
        {
            // 截断的 gzip/deflate 流末尾会抛异常，保留已解压出的部分
        }
        return output.ToArray();
    }

    public static CertInfo? ExtractCertInfo(X509Certificate? remoteCert)
    {
        if (remoteCert is null) return null;
        X509Certificate2? ownedCert = null;
        try
        {
            if (remoteCert is not X509Certificate2 cert2)
            {
                ownedCert = new X509Certificate2(remoteCert);
                cert2 = ownedCert;
            }
            DateTime notAfterUtc = cert2.NotAfter.ToUniversalTime();
            int daysLeft = (int)Math.Floor((notAfterUtc - DateTime.UtcNow).TotalDays);
            string cn = cert2.GetNameInfo(X509NameType.SimpleName, false) ?? "";
            string issuer = cert2.GetNameInfo(X509NameType.SimpleName, true) ?? cert2.Issuer;
            return new CertInfo
            {
                SubjectCn = cn.Trim(),
                Issuer = issuer.Trim(),
                NotAfter = notAfterUtc.ToString("yyyy-MM-dd"),
                DaysLeft = daysLeft,
                Expired = daysLeft < 0,
            };
        }
        catch
        {
            return null;
        }
        finally
        {
            ownedCert?.Dispose();
        }
    }

    public static Task<RawHttpResponse?> SendRequestAsync(
        string ip,
        int port,
        bool tls,
        string path,
        TimeSpan timeout,
        CancellationToken ct) =>
        SendSingleRequestAsync(ip, port, tls, preferLegacyTls: false, path, timeout, timeout, ct);

    private static async Task<RawHttpResponse?> SendSingleRequestAsync(
        string ip,
        int port,
        bool tls,
        bool preferLegacyTls,
        string path,
        TimeSpan timeout,
        TimeSpan connectTimeout,
        CancellationToken ct)
    {
        var deadline = DateTime.UtcNow + timeout;
        var (conn, effectiveDeadline) = await OpenConnectionWithFallbackAsync(
            ip, port, tls, preferLegacyTls, connectTimeout, deadline, ct).ConfigureAwait(false);
        if (conn is null)
            return null;

        try
        {
            var (resp, _) = await SendRequestOnConnectionAsync(
                conn, ip, path, keepAlive: false, effectiveDeadline, ct).ConfigureAwait(false);
            return resp;
        }
        finally
        {
            await conn.DisposeAsync().ConfigureAwait(false);
        }
    }

    private static async Task<(HttpConnection? Connection, DateTime EffectiveDeadline)> OpenConnectionWithFallbackAsync(
        string ip,
        int port,
        bool tls,
        bool preferLegacyTls,
        TimeSpan connectTimeout,
        DateTime deadline,
        CancellationToken ct)
    {
        var (conn, tlsFailed) = await OpenConnectionOnceAsync(
            ip, port, tls, preferLegacyTls, connectTimeout, deadline, ct).ConfigureAwait(false);
        if (conn is not null || !tls || preferLegacyTls || !tlsFailed || ct.IsCancellationRequested)
            return (conn, deadline);

        var remain = deadline - DateTime.UtcNow;
        var fallbackTimeout = remain > TimeSpan.FromMilliseconds(300) ? remain : TimeSpan.FromMilliseconds(300);
        var fallbackDeadline = DateTime.UtcNow + fallbackTimeout;
        var (fallbackConn, _) = await OpenConnectionOnceAsync(
            ip, port, tls: true, legacyTlsFallback: true, connectTimeout, fallbackDeadline, ct).ConfigureAwait(false);
        return (fallbackConn, fallbackDeadline);
    }

    private static async Task<(HttpConnection? Connection, bool TlsHandshakeFailed)> OpenConnectionOnceAsync(
        string ip,
        int port,
        bool tls,
        bool legacyTlsFallback,
        TimeSpan connectTimeout,
        DateTime deadline,
        CancellationToken ct)
    {
        var remaining = deadline - DateTime.UtcNow;
        if (remaining <= TimeSpan.Zero || ct.IsCancellationRequested)
            return (null, false);

        var tcp = new TcpClient(AddressFamily.InterNetwork);
        SslStream? ssl = null;
        bool tlsAuthenticating = false;
        try
        {
            TimeSpan tcpTimeout = connectTimeout < remaining ? connectTimeout : remaining;
            using (var connectCts = CancellationTokenSource.CreateLinkedTokenSource(ct))
            {
                connectCts.CancelAfter(tcpTimeout);
                if (IPAddress.TryParse(ip, out var ipAddr))
                    await tcp.ConnectAsync(ipAddr, port, connectCts.Token).ConfigureAwait(false);
                else
                    await tcp.ConnectAsync(ip, port, connectCts.Token).ConfigureAwait(false);
            }

            Stream stream = tcp.GetStream();
            CertInfo? certInfo = null;

            if (tls)
            {
                var authRemaining = deadline - DateTime.UtcNow;
                if (authRemaining <= TimeSpan.Zero)
                {
                    tcp.Dispose();
                    return (null, false);
                }

                ssl = new SslStream(stream, leaveInnerStreamOpen: true, (_, cert, _, _) =>
                {
                    certInfo = ExtractCertInfo(cert);
                    return true;
                });

                SslClientAuthenticationOptions sslOpts;
                if (!legacyTlsFallback)
                {
                    // 首选系统默认现代 TLS 协商，避免 macOS SecureTransport / Linux OpenSSL 3 拒绝显式弱协议组合
                    sslOpts = new SslClientAuthenticationOptions
                    {
                        TargetHost = ip,
                        EnabledSslProtocols = SslProtocols.None,
                        CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
                    };
                }
                else
                {
#pragma warning disable SYSLIB0039 // 兜底兼容老旧 BMC 的 TLS 1.0/1.1
                    sslOpts = new SslClientAuthenticationOptions
                    {
                        TargetHost = "",
                        EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls11 | SslProtocols.Tls,
                        CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
                    };
#pragma warning restore SYSLIB0039
                }

                using var authCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                authCts.CancelAfter(authRemaining);
                tlsAuthenticating = true;
                await ssl.AuthenticateAsClientAsync(sslOpts, authCts.Token).ConfigureAwait(false);
                tlsAuthenticating = false;
                certInfo ??= ExtractCertInfo(ssl.RemoteCertificate);
                stream = ssl;
            }

            return (new HttpConnection(tcp, ssl, stream, certInfo, legacyTlsFallback), false);
        }
        catch (Exception ex) when (tlsAuthenticating && ex is AuthenticationException or IOException or PlatformNotSupportedException)
        {
            if (ssl is not null)
                await ssl.DisposeAsync().ConfigureAwait(false);
            tcp.Dispose();
            return (null, true);
        }
        catch
        {
            if (ssl is not null)
                await ssl.DisposeAsync().ConfigureAwait(false);
            tcp.Dispose();
            return (null, false);
        }
    }

    private static byte[] BuildRequestBytes(string ip, string path, bool keepAlive)
    {
        string host = ip.Contains(':') ? $"[{ip}]" : ip;
        string connHeader = keepAlive ? "keep-alive" : "close";
        return Encoding.ASCII.GetBytes(
            $"GET {path} HTTP/1.1\r\n" +
            $"Host: {host}\r\n" +
            $"User-Agent: scanbmc/{ScanConstants.Version}\r\n" +
            "Accept: */*\r\n" +
            "Accept-Encoding: gzip, deflate\r\n" +
            $"Connection: {connHeader}\r\n\r\n");
    }

    private static async Task<(RawHttpResponse? Response, bool CanReuse)> SendRequestOnConnectionAsync(
        HttpConnection conn,
        string ip,
        string path,
        bool keepAlive,
        DateTime deadline,
        CancellationToken ct)
    {
        var remaining = deadline - DateTime.UtcNow;
        if (remaining <= TimeSpan.Zero || ct.IsCancellationRequested)
            return (null, false);

        try
        {
            byte[] reqBytes = BuildRequestBytes(ip, path, keepAlive);
            using (var writeCts = CancellationTokenSource.CreateLinkedTokenSource(ct))
            {
                writeCts.CancelAfter(remaining);
                await conn.Stream.WriteAsync(reqBytes, writeCts.Token).ConfigureAwait(false);
                await conn.Stream.FlushAsync(writeCts.Token).ConfigureAwait(false);
            }

            return await ReadHttpResponseAsync(conn.Stream, deadline, conn.Cert, ct).ConfigureAwait(false);
        }
        catch
        {
            return (null, false);
        }
    }

    private static async Task<(RawHttpResponse? Response, bool CanReuse)> ReadHttpResponseAsync(
        Stream stream,
        DateTime deadline,
        CertInfo? certInfo,
        CancellationToken ct)
    {
        using var ms = new MemoryStream();
        byte[] buffer = new byte[4096];
        HttpFrameStatus frame = default;
        bool eof = false;

        while (ms.Length < 16384)
        {
            var remaining = deadline - DateTime.UtcNow;
            if (remaining <= TimeSpan.Zero)
                break;

            // 无 Content-Length / chunked 的响应若服务端未主动断开，短空闲即视为已收完，避免死等完整超时
            TimeSpan readTimeout = frame.HeadersComplete && !frame.HasKnownFraming && remaining > UnframedIdleReadTimeout
                ? UnframedIdleReadTimeout
                : remaining;

            using var readCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            readCts.CancelAfter(readTimeout);

            int read;
            try
            {
                read = await stream.ReadAsync(buffer, readCts.Token).ConfigureAwait(false);
            }
            catch
            {
                break;
            }

            if (read <= 0)
            {
                eof = true;
                break;
            }

            ms.Write(buffer, 0, read);
            frame = InspectHttpFrame(ms);
            if (frame.IsComplete)
                break;
        }

        byte[] raw = ms.ToArray();
        if (raw.Length == 0)
            return (null, false);

        bool canReuse = !eof && frame.IsComplete && frame.CanReuseConnection;
        return (ParseRawHttp(raw, certInfo), canReuse);
    }

    public static RawHttpResponse ParseRawHttp(byte[] raw, CertInfo? certInfo)
    {
        int sepIdx = -1;
        for (int i = 0; i + 3 < raw.Length; i++)
        {
            if (raw[i] == '\r' && raw[i + 1] == '\n' && raw[i + 2] == '\r' && raw[i + 3] == '\n')
            {
                sepIdx = i;
                break;
            }
        }

        byte[] headBytes = sepIdx >= 0 ? raw[..sepIdx] : raw;
        byte[] bodyBytes = sepIdx >= 0 ? raw[(sepIdx + 4)..] : Array.Empty<byte>();

        string headText = Encoding.Latin1.GetString(headBytes);
        string[] lines = headText.Split("\r\n");
        string statusLine = lines.Length > 0 ? lines[0] : "";

        var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        for (int i = 1; i < lines.Length; i++)
        {
            int colon = lines[i].IndexOf(':');
            if (colon <= 0) continue;
            string k = lines[i][..colon].Trim().ToLowerInvariant();
            string v = lines[i][(colon + 1)..].Trim();
            headers[k] = headers.TryGetValue(k, out var existing) ? $"{existing}; {v}" : v;
        }

        int status = 0;
        var sm = StatusLineRegex().Match(statusLine);
        if (sm.Success)
            int.TryParse(sm.Groups[1].Value, out status);

        byte[] decodedBody = DecodeBody(headers, bodyBytes);
        string bodyStr = Encoding.UTF8.GetString(decodedBody, 0, Math.Min(decodedBody.Length, 8192));

        string title = "";
        var tm = TitleRegex().Match(bodyStr);
        if (tm.Success)
            title = MultiSpaceRegex().Replace(tm.Groups[1].Value, " ").Trim();

        return new RawHttpResponse
        {
            Status = status,
            Headers = headers,
            Title = title,
            Body = bodyStr,
            Cert = certInfo,
        };
    }

    private static HttpFrameStatus InspectHttpFrame(MemoryStream ms)
    {
        if (!ms.TryGetBuffer(out var seg))
            return default;

        ReadOnlySpan<byte> data = seg.AsSpan();
        int sepIdx = data.IndexOf("\r\n\r\n"u8);
        if (sepIdx < 0)
            return default;

        int bodyStart = sepIdx + 4;
        int bodyLen = data.Length - bodyStart;
        string headText = Encoding.Latin1.GetString(data[..sepIdx]);
        string[] lines = headText.Split("\r\n");
        string statusLine = lines.Length > 0 ? lines[0] : "";

        bool isHttp10 = statusLine.StartsWith("HTTP/1.0", StringComparison.OrdinalIgnoreCase);
        int status = 0;
        var sm = StatusLineRegex().Match(statusLine);
        if (sm.Success)
            int.TryParse(sm.Groups[1].Value, out status);

        long contentLength = -1;
        bool isChunked = false;
        bool connClose = false;
        bool connKeepAlive = false;

        for (int i = 1; i < lines.Length; i++)
        {
            int colon = lines[i].IndexOf(':');
            if (colon <= 0) continue;
            string name = lines[i][..colon].Trim();
            string val = lines[i][(colon + 1)..].Trim();
            if (name.Equals("Content-Length", StringComparison.OrdinalIgnoreCase))
            {
                if (long.TryParse(val, out long len) && len >= 0)
                    contentLength = len;
            }
            else if (name.Equals("Transfer-Encoding", StringComparison.OrdinalIgnoreCase) &&
                     val.Contains("chunked", StringComparison.OrdinalIgnoreCase))
            {
                isChunked = true;
            }
            else if (name.Equals("Connection", StringComparison.OrdinalIgnoreCase))
            {
                if (val.Contains("close", StringComparison.OrdinalIgnoreCase))
                    connClose = true;
                if (val.Contains("keep-alive", StringComparison.OrdinalIgnoreCase))
                    connKeepAlive = true;
            }
        }

        bool serverRequestsClose = connClose || (isHttp10 && !connKeepAlive);

        // RFC 9112: 1xx / 204 / 304 响应无消息体
        if ((status >= 100 && status < 200) || status == 204 || status == 304)
            return new HttpFrameStatus(true, true, true, !serverRequestsClose && bodyLen == 0);

        if (contentLength >= 0)
            return new HttpFrameStatus(true, bodyLen >= contentLength, true, !serverRequestsClose && bodyLen == contentLength);

        if (isChunked)
        {
            ReadOnlySpan<byte> body = data[bodyStart..];
            bool chunkDone = bodyLen >= 5 && (body.StartsWith("0\r\n\r\n"u8) || body.IndexOf("\r\n0\r\n\r\n"u8) >= 0);
            bool cleanEnd = chunkDone && (body.SequenceEqual("0\r\n\r\n"u8) || body.EndsWith("\r\n0\r\n\r\n"u8));
            return new HttpFrameStatus(true, chunkDone, true, !serverRequestsClose && cleanEnd);
        }

        return new HttpFrameStatus(true, false, false, false);
    }

    private static WebInfo BuildWebInfo(int port, bool tls, RawHttpResponse resp)
    {
        resp.Headers.TryGetValue("server", out var server);
        resp.Headers.TryGetValue("location", out var location);
        resp.Headers.TryGetValue("www-authenticate", out var realm);
        resp.Headers.TryGetValue("set-cookie", out var cookie);

        string bodySnippet = resp.Body.Length > 4096 ? resp.Body[..4096] : resp.Body;
        string haystack = string.Join(" ", server ?? "", resp.Title, location ?? "", realm ?? "", cookie ?? "", bodySnippet);

        return new WebInfo
        {
            Port = port,
            Scheme = tls ? "https" : "http",
            Status = resp.Status,
            Server = server ?? "",
            Title = resp.Title,
            Location = location ?? "",
            Realm = realm ?? "",
            Cert = resp.Cert,
            Haystack = haystack,
        };
    }

    public static async Task<WebInfo?> ProbeWebAsync(
        string ip, int port, bool tls, TimeSpan timeout, int retries, CancellationToken ct)
    {
        RawHttpResponse? resp = null;
        for (int i = 0; i <= retries; i++)
        {
            if (ct.IsCancellationRequested) return null;
            resp = await SendRequestAsync(ip, port, tls, "/", timeout, ct).ConfigureAwait(false);
            if (resp is not null) break;
        }
        return resp is null ? null : BuildWebInfo(port, tls, resp);
    }

    private static readonly string[] RedfishCollectionKeys =
    {
        "Systems", "Managers", "Chassis", "SessionService",
        "AccountService", "UpdateService", "EventService",
    };

    public static RedfishInfo? ParseRedfishResponse(int port, RawHttpResponse resp)
    {
        if (resp.Status is not (200 or 401 or 403))
            return null;

        resp.Headers.TryGetValue("content-type", out var ctype);
        string body = resp.Body.Trim();
        bool looksJson = (ctype?.Contains("json", StringComparison.OrdinalIgnoreCase) ?? false) || body.StartsWith('{');
        if (!looksJson) return null;

        resp.Headers.TryGetValue("server", out var server);
        resp.Headers.TryGetValue("odata-version", out var odataVersion);
        resp.Headers.TryGetValue("www-authenticate", out var wwwAuth);

        bool hasEvidence =
            !string.IsNullOrWhiteSpace(odataVersion) ||
            (!string.IsNullOrEmpty(server) && (server.Contains("redfish", StringComparison.OrdinalIgnoreCase) || !string.IsNullOrEmpty(Classifier.MatchSignature(server)))) ||
            (!string.IsNullOrEmpty(wwwAuth) && wwwAuth.Contains("redfish", StringComparison.OrdinalIgnoreCase));

        string vendor = "";
        string product = "";
        string version = "";
        var oemKeys = new List<string>();

        try
        {
            using var doc = JsonDocument.Parse(body);
            if (doc.RootElement.ValueKind == JsonValueKind.Object)
            {
                var root = doc.RootElement;
                if (root.TryGetProperty("Vendor", out var vEl) && vEl.ValueKind == JsonValueKind.String)
                    vendor = Classifier.CleanValue(vEl.GetString());
                if (root.TryGetProperty("Product", out var pEl) && pEl.ValueKind == JsonValueKind.String)
                    product = Classifier.CleanValue(pEl.GetString());
                if (root.TryGetProperty("RedfishVersion", out var rvEl) && rvEl.ValueKind == JsonValueKind.String)
                {
                    version = rvEl.GetString() ?? "";
                    if (!string.IsNullOrWhiteSpace(version))
                        hasEvidence = true;
                }
                if (root.TryGetProperty("@odata.type", out var odataType) && odataType.ValueKind == JsonValueKind.String)
                {
                    string t = odataType.GetString() ?? "";
                    if (t.Contains("ServiceRoot", StringComparison.OrdinalIgnoreCase) ||
                        t.Contains("Redfish", StringComparison.OrdinalIgnoreCase) ||
                        t.StartsWith('#'))
                    {
                        hasEvidence = true;
                    }
                }
                if (root.TryGetProperty("@odata.id", out var odataId) && odataId.ValueKind == JsonValueKind.String &&
                    (odataId.GetString() ?? "").Contains("/redfish/v1", StringComparison.OrdinalIgnoreCase))
                {
                    hasEvidence = true;
                }
                if (root.TryGetProperty("@odata.context", out var odataCtx) && odataCtx.ValueKind == JsonValueKind.String &&
                    (odataCtx.GetString() ?? "").Contains("/redfish/v1", StringComparison.OrdinalIgnoreCase))
                {
                    hasEvidence = true;
                }
                if (!hasEvidence)
                {
                    foreach (var key in RedfishCollectionKeys)
                    {
                        if (root.TryGetProperty(key, out var colEl) &&
                            colEl.ValueKind == JsonValueKind.Object &&
                            colEl.TryGetProperty("@odata.id", out _))
                        {
                            hasEvidence = true;
                            break;
                        }
                    }
                }
                if (!hasEvidence && root.TryGetProperty("error", out var errEl) && errEl.ValueKind == JsonValueKind.Object)
                {
                    if (errEl.TryGetProperty("@Message.ExtendedInfo", out _))
                        hasEvidence = true;
                    else if (errEl.TryGetProperty("code", out var codeEl) && codeEl.ValueKind == JsonValueKind.String)
                    {
                        string code = codeEl.GetString() ?? "";
                        if (code.StartsWith("Base.", StringComparison.OrdinalIgnoreCase) ||
                            code.Contains("Redfish", StringComparison.OrdinalIgnoreCase))
                        {
                            hasEvidence = true;
                        }
                    }
                }
                if (root.TryGetProperty("Oem", out var oemEl) && oemEl.ValueKind == JsonValueKind.Object)
                {
                    foreach (var prop in oemEl.EnumerateObject().Take(5))
                    {
                        if (!string.IsNullOrEmpty(Classifier.CleanValue(prop.Name)))
                            oemKeys.Add(prop.Name);
                    }
                }
            }
        }
        catch
        {
            // 截断 JSON 时凭明确的 Redfish/OData 协议标记兜底确认
            if (!hasEvidence && (
                body.Contains("\"RedfishVersion\"", StringComparison.OrdinalIgnoreCase) ||
                body.Contains("\"@odata.type\"", StringComparison.OrdinalIgnoreCase) ||
                body.Contains("\"@odata.id\"", StringComparison.OrdinalIgnoreCase) ||
                body.Contains("/redfish/v1", StringComparison.OrdinalIgnoreCase) ||
                body.Contains("\"@Message.ExtendedInfo\"", StringComparison.OrdinalIgnoreCase)))
            {
                hasEvidence = true;
            }
        }

        if (!hasEvidence)
            return null;

        string bodySnippet = body.Length > 4096 ? body[..4096] : body;
        return new RedfishInfo
        {
            Port = port,
            Status = resp.Status,
            Server = server ?? "",
            Vendor = vendor,
            Product = product,
            Version = version,
            OemKeys = oemKeys,
            Cert = resp.Cert,
            Haystack = $"{server ?? ""} {bodySnippet}",
        };
    }

    public static async Task<RedfishInfo?> ProbeRedfishAsync(
        string ip, int port, bool tls, TimeSpan timeout, int retries, CancellationToken ct)
    {
        RawHttpResponse? resp = null;
        for (int i = 0; i <= retries; i++)
        {
            if (ct.IsCancellationRequested) return null;
            resp = await SendRequestAsync(ip, port, tls, "/redfish/v1/", timeout, ct).ConfigureAwait(false);
            if (resp is not null) break;
        }
        return resp is null ? null : ParseRedfishResponse(port, resp);
    }

    public static async Task<(WebInfo? Web, RedfishInfo? Redfish)> ProbePortAsync(
        string ip,
        int port,
        bool tls,
        bool probeWeb,
        bool probeRedfish,
        bool skipRedfishOnHttpsRedirect,
        TimeSpan timeout,
        TimeSpan connectTimeout,
        int retries,
        CancellationToken ct)
    {
        if (!probeWeb && !probeRedfish)
            return (null, null);

        if (!probeWeb)
        {
            RawHttpResponse? rfOnly = null;
            for (int i = 0; i <= retries; i++)
            {
                if (ct.IsCancellationRequested) return (null, null);
                rfOnly = await SendSingleRequestAsync(
                    ip, port, tls, preferLegacyTls: false, "/redfish/v1/", timeout, connectTimeout, ct).ConfigureAwait(false);
                if (rfOnly is not null) break;
            }
            return (null, rfOnly is null ? null : ParseRedfishResponse(port, rfOnly));
        }

        if (!probeRedfish)
        {
            RawHttpResponse? webOnly = null;
            for (int i = 0; i <= retries; i++)
            {
                if (ct.IsCancellationRequested) return (null, null);
                webOnly = await SendSingleRequestAsync(
                    ip, port, tls, preferLegacyTls: false, "/", timeout, connectTimeout, ct).ConfigureAwait(false);
                if (webOnly is not null) break;
            }
            return (webOnly is null ? null : BuildWebInfo(port, tls, webOnly), null);
        }

        RawHttpResponse? webResp = null;
        HttpConnection? reusableConn = null;
        bool usedLegacyTls = false;

        for (int i = 0; i <= retries; i++)
        {
            if (ct.IsCancellationRequested) return (null, null);
            var deadline = DateTime.UtcNow + timeout;
            var (conn, effectiveDeadline) = await OpenConnectionWithFallbackAsync(
                ip, port, tls, preferLegacyTls: false, connectTimeout, deadline, ct).ConfigureAwait(false);
            if (conn is null)
                continue;

            usedLegacyTls = conn.UsedLegacyTls;
            var (resp, canReuse) = await SendRequestOnConnectionAsync(
                conn, ip, "/", keepAlive: true, effectiveDeadline, ct).ConfigureAwait(false);
            if (resp is not null)
            {
                webResp = resp;
                if (canReuse)
                    reusableConn = conn;
                else
                    await conn.DisposeAsync().ConfigureAwait(false);
                break;
            }

            await conn.DisposeAsync().ConfigureAwait(false);
        }

        if (webResp is null)
            return (null, null);

        var web = BuildWebInfo(port, tls, webResp);

        if (skipRedfishOnHttpsRedirect && !tls &&
            web.Status is 301 or 302 or 307 or 308 &&
            web.Location.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
        {
            if (reusableConn is not null)
                await reusableConn.DisposeAsync().ConfigureAwait(false);
            return (web, null);
        }

        RawHttpResponse? rfResp = null;
        if (reusableConn is not null)
        {
            try
            {
                var rfDeadline = DateTime.UtcNow + timeout;
                (rfResp, _) = await SendRequestOnConnectionAsync(
                    reusableConn, ip, "/redfish/v1/", keepAlive: false, rfDeadline, ct).ConfigureAwait(false);
            }
            finally
            {
                await reusableConn.DisposeAsync().ConfigureAwait(false);
            }
        }

        if (rfResp is null && !ct.IsCancellationRequested)
        {
            for (int i = 0; i <= retries; i++)
            {
                if (ct.IsCancellationRequested) break;
                rfResp = await SendSingleRequestAsync(
                    ip, port, tls, preferLegacyTls: usedLegacyTls, "/redfish/v1/", timeout, connectTimeout, ct).ConfigureAwait(false);
                if (rfResp is not null) break;
            }
        }

        return (web, rfResp is null ? null : ParseRedfishResponse(port, rfResp));
    }
}
