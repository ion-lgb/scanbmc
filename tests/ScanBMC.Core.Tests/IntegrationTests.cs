using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using ScanBMC.Core;
using Xunit;

namespace ScanBMC.Core.Tests;

public class IntegrationTests
{
    [Fact]
    public async Task ScanAsync_DetectsLocalFakeBmcEndToEnd()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));

        // 1) 启动假 UDP IPMI/ASF 服务
        using var udpServer = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        int udpPort = ((IPEndPoint)udpServer.Client.LocalEndPoint!).Port;
        var udpTask = Task.Run(async () =>
        {
            while (!cts.IsCancellationRequested)
            {
                UdpReceiveResult req;
                try
                {
                    req = await udpServer.ReceiveAsync(cts.Token);
                }
                catch
                {
                    break;
                }

                if (req.Buffer.Length > 3 && req.Buffer[3] == 0x07)
                {
                    if (req.Buffer.Length > 19 && req.Buffer[19] == 0x01)
                    {
                        byte[] payload = { 0x20, 0x01, 0x06, 0x26, 0x02, 0x00, 0x7C, 0x2A, 0x00, 0x00, 0x01 };
                        byte[] body = new byte[] { 0x81, 0x1C, 0x63, 0x20, 0x00, 0x01, 0x00 }.Concat(payload).ToArray();
                        byte[] resp = new byte[] { 0x06, 0x00, 0xFF, 0x07 }.Concat(new byte[9]).Concat(new[] { (byte)body.Length }).Concat(body).ToArray();
                        await udpServer.SendAsync(resp, req.RemoteEndPoint, cts.Token);
                    }
                    else
                    {
                        byte[] payload = { 0x01, 0x95, 0x02, 0x02, 0x7C, 0x2A, 0x00, 0x00 };
                        byte[] body = new byte[] { 0x81, 0x1C, 0x63, 0x20, 0x00, 0x38, 0x00 }.Concat(payload).ToArray();
                        byte[] resp = new byte[] { 0x06, 0x00, 0xFF, 0x07 }.Concat(new byte[9]).Concat(new[] { (byte)body.Length }).Concat(body).ToArray();
                        await udpServer.SendAsync(resp, req.RemoteEndPoint, cts.Token);
                    }
                }
                else if (req.Buffer.Length > 3 && req.Buffer[3] == 0x06)
                {
                    byte[] pong = new byte[] { 0x06, 0x00, 0xFF, 0x06, 0x00, 0x00, 0x11, 0xBE, 0x40, req.Buffer[9], 0x00, 0x10, 0x00, 0x00, 0x11, 0xBE, 0, 0, 0, 0, 0x81, 0, 0, 0, 0, 0, 0, 0 };
                    await udpServer.SendAsync(pong, req.RemoteEndPoint, cts.Token);
                }
            }
        });

        // 2) 启动假 HTTP + Redfish 服务
        var tcpListener = new TcpListener(IPAddress.Loopback, 0);
        tcpListener.Start();
        int httpPort = ((IPEndPoint)tcpListener.LocalEndpoint).Port;
        var httpTask = Task.Run(async () =>
        {
            while (!cts.IsCancellationRequested)
            {
                TcpClient client;
                try
                {
                    client = await tcpListener.AcceptTcpClientAsync(cts.Token);
                }
                catch
                {
                    break;
                }
                _ = Task.Run(async () =>
                {
                    using (client)
                    {
                        var stream = client.GetStream();
                        byte[] buf = new byte[1024];
                        int n = await stream.ReadAsync(buf, cts.Token);
                        string reqText = Encoding.ASCII.GetString(buf, 0, n);
                        string respStr = reqText.StartsWith("GET /redfish/v1/")
                            ? "HTTP/1.1 401 Unauthorized\r\nServer: AMI MegaRAC Redfish Service\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n{\"Vendor\":\"Dell\",\"RedfishVersion\":\"1.6.0\"}"
                            : "HTTP/1.1 200 OK\r\nServer: Mbedthis-Appweb/2.4.2\r\nContent-Type: text/html\r\nConnection: close\r\n\r\n<html><head><title>iDRAC9 Login</title></head></html>";
                        byte[] outBytes = Encoding.UTF8.GetBytes(respStr);
                        await stream.WriteAsync(outBytes, cts.Token);
                    }
                });
            }
        });

        try
        {
            var cfg = new ScanConfig
            {
                TcpPorts = new List<int> { httpPort },
                Concurrency = 16,
                Timeout = TimeSpan.FromSeconds(1),
                Retries = 0,
                EnableUdp = true,
                EnableWeb = true,
                EnableRedfish = true,
                IpmiUdpPort = udpPort,
                WebPortsOverride = new Dictionary<int, bool> { [httpPort] = false },
                RedfishPortsOverride = new HashSet<int> { httpPort },
            };

            var results = await Scanner.ScanAsync(new[] { "127.0.0.1" }, cfg, ct: cts.Token);
            Assert.Single(results);
            var host = results[0];
            Assert.Equal(ScanConstants.ConfConfirmed, host.Confidence);
            Assert.Equal("Supermicro BMC", host.Vendor);
            Assert.NotNull(host.Ipmi);
            Assert.NotNull(host.DeviceId);
            Assert.Equal("6.26", host.DeviceId!.Firmware);
            Assert.NotNull(host.Redfish);
            Assert.Equal(401, host.Redfish!.Status);
            Assert.True(host.HasWarnings);
        }
        finally
        {
            cts.Cancel();
            tcpListener.Stop();
            await Task.WhenAll(udpTask, httpTask);
        }
    }

    [Fact]
    public async Task SendRequestAsync_ReturnsPromptlyOnKeepAliveContentLength()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;

        var serverTask = Task.Run(async () =>
        {
            try
            {
                using var client = await listener.AcceptTcpClientAsync(cts.Token);
                var stream = client.GetStream();
                byte[] buf = new byte[512];
                _ = await stream.ReadAsync(buf, cts.Token);
                string body = "{\"RedfishVersion\":\"1.15.0\"}";
                string resp =
                    $"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {Encoding.UTF8.GetByteCount(body)}\r\nConnection: keep-alive\r\n\r\n{body}";
                await stream.WriteAsync(Encoding.UTF8.GetBytes(resp), cts.Token);
                await stream.FlushAsync(cts.Token);
                // 故意保持连接不关闭，模拟忽略 Connection: close 的设备
                await Task.Delay(TimeSpan.FromSeconds(5), cts.Token);
            }
            catch
            {
            }
        });

        try
        {
            var sw = System.Diagnostics.Stopwatch.StartNew();
            var resp = await HttpProbe.SendRequestAsync("127.0.0.1", port, false, "/redfish/v1/", TimeSpan.FromSeconds(3), cts.Token);
            sw.Stop();

            Assert.NotNull(resp);
            Assert.Equal(200, resp!.Status);
            Assert.Contains("1.15.0", resp.Body);
            Assert.True(sw.Elapsed < TimeSpan.FromSeconds(1.5), $"预期收到 Content-Length 完整正文后立刻返回，实际耗时 {sw.Elapsed.TotalMilliseconds:F0}ms");
        }
        finally
        {
            cts.Cancel();
            listener.Stop();
            await serverTask;
        }
    }

    [Fact]
    public async Task SendRequestAsync_HandlesSelfSignedHttpsAndExtractsCert()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        using var rsa = RSA.Create(2048);
        var certReq = new CertificateRequest("CN=bmc-https-test.local", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using var ephemeralCert = certReq.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(90));
        byte[] pfxBytes = ephemeralCert.Export(X509ContentType.Pfx);
        using var serverCert = new X509Certificate2(pfxBytes, "", X509KeyStorageFlags.Exportable);

        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;

        var serverTask = Task.Run(async () =>
        {
            while (!cts.IsCancellationRequested)
            {
                TcpClient client;
                try
                {
                    client = await listener.AcceptTcpClientAsync(cts.Token);
                }
                catch
                {
                    break;
                }

                _ = Task.Run(async () =>
                {
                    try
                    {
                        using (client)
                        using (var ssl = new SslStream(client.GetStream(), leaveInnerStreamOpen: false))
                        {
                            await ssl.AuthenticateAsServerAsync(serverCert, clientCertificateRequired: false, checkCertificateRevocation: false);
                            byte[] buf = new byte[512];
                            _ = await ssl.ReadAsync(buf, cts.Token);
                            string body = "{\"@odata.type\":\"#ServiceRoot.v1_5_0.ServiceRoot\",\"RedfishVersion\":\"1.14.0\",\"Vendor\":\"Lenovo\"}";
                            string resp =
                                $"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {Encoding.UTF8.GetByteCount(body)}\r\nConnection: close\r\n\r\n{body}";
                            await ssl.WriteAsync(Encoding.UTF8.GetBytes(resp), cts.Token);
                            await ssl.FlushAsync(cts.Token);
                        }
                    }
                    catch
                    {
                    }
                });
            }
        });

        try
        {
            var rf = await HttpProbe.ProbeRedfishAsync("127.0.0.1", port, tls: true, TimeSpan.FromSeconds(3), retries: 0, cts.Token);
            Assert.NotNull(rf);
            Assert.Equal(200, rf!.Status);
            Assert.Equal("1.14.0", rf.Version);
            Assert.Equal("Lenovo", rf.Vendor);
            Assert.NotNull(rf.Cert);
            Assert.Equal("bmc-https-test.local", rf.Cert!.SubjectCn);
            Assert.False(rf.Cert.Expired);
        }
        finally
        {
            cts.Cancel();
            listener.Stop();
            await serverTask;
        }
    }

    [Fact]
    public async Task ProbePortAsync_ReusesKeepAliveConnectionForWebAndRedfish()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        int acceptCount = 0;

        var serverTask = Task.Run(async () =>
        {
            while (!cts.IsCancellationRequested)
            {
                TcpClient client;
                try
                {
                    client = await listener.AcceptTcpClientAsync(cts.Token);
                }
                catch
                {
                    break;
                }

                Interlocked.Increment(ref acceptCount);
                _ = Task.Run(async () =>
                {
                    try
                    {
                        using (client)
                        {
                            var stream = client.GetStream();
                            byte[] buf = new byte[2048];
                            for (int reqIdx = 0; reqIdx < 2; reqIdx++)
                            {
                                int n = await stream.ReadAsync(buf, cts.Token);
                                if (n <= 0) break;

                                string reqText = Encoding.ASCII.GetString(buf, 0, n);
                                string resp;
                                if (reqText.StartsWith("GET /redfish/v1/", StringComparison.Ordinal))
                                {
                                    string body = "{\"RedfishVersion\":\"1.15.0\",\"Vendor\":\"Dell\"}";
                                    resp =
                                        $"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {Encoding.UTF8.GetByteCount(body)}\r\nConnection: close\r\n\r\n{body}";
                                }
                                else
                                {
                                    string body = "<html><head><title>iDRAC9</title></head></html>";
                                    resp =
                                        $"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {Encoding.UTF8.GetByteCount(body)}\r\nConnection: keep-alive\r\n\r\n{body}";
                                }

                                await stream.WriteAsync(Encoding.UTF8.GetBytes(resp), cts.Token);
                                await stream.FlushAsync(cts.Token);
                            }
                        }
                    }
                    catch
                    {
                    }
                });
            }
        });

        try
        {
            var (web, rf) = await HttpProbe.ProbePortAsync(
                "127.0.0.1",
                port,
                tls: false,
                probeWeb: true,
                probeRedfish: true,
                skipRedfishOnHttpsRedirect: false,
                timeout: TimeSpan.FromSeconds(2),
                connectTimeout: TimeSpan.FromSeconds(1),
                retries: 0,
                cts.Token);

            Assert.Equal(1, Volatile.Read(ref acceptCount));
            Assert.NotNull(web);
            Assert.Equal("iDRAC9", web!.Title);
            Assert.NotNull(rf);
            Assert.Equal("1.15.0", rf!.Version);
            Assert.Equal("Dell", rf.Vendor);
        }
        finally
        {
            cts.Cancel();
            listener.Stop();
            await serverTask;
        }
    }

    [Fact]
    public async Task SendRequestAsync_ReturnsPromptlyOnBodylessAndIdleUnframedResponses()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;

        var serverTask = Task.Run(async () =>
        {
            while (!cts.IsCancellationRequested)
            {
                TcpClient client;
                try
                {
                    client = await listener.AcceptTcpClientAsync(cts.Token);
                }
                catch
                {
                    break;
                }

                _ = Task.Run(async () =>
                {
                    try
                    {
                        using (client)
                        {
                            var stream = client.GetStream();
                            byte[] buf = new byte[1024];
                            int n = await stream.ReadAsync(buf, cts.Token);
                            string reqText = Encoding.ASCII.GetString(buf, 0, n);

                            string resp = reqText.StartsWith("GET /no-content", StringComparison.Ordinal)
                                ? "HTTP/1.1 204 No Content\r\nServer: iBMC\r\nConnection: keep-alive\r\n\r\n"
                                : "HTTP/1.0 200 OK\r\nContent-Type: text/html\r\n\r\n<html><head><title>Legacy BMC</title></head></html>";

                            await stream.WriteAsync(Encoding.UTF8.GetBytes(resp), cts.Token);
                            await stream.FlushAsync(cts.Token);
                            await Task.Delay(TimeSpan.FromSeconds(5), cts.Token);
                        }
                    }
                    catch
                    {
                    }
                });
            }
        });

        try
        {
            var sw204 = Stopwatch.StartNew();
            var resp204 = await HttpProbe.SendRequestAsync("127.0.0.1", port, false, "/no-content", TimeSpan.FromSeconds(3), cts.Token);
            sw204.Stop();

            Assert.NotNull(resp204);
            Assert.Equal(204, resp204!.Status);
            Assert.True(sw204.Elapsed < TimeSpan.FromSeconds(1.2), $"204 无响应体应立即返回，实际耗时 {sw204.Elapsed.TotalMilliseconds:F0}ms");

            var swUnframed = Stopwatch.StartNew();
            var respUnframed = await HttpProbe.SendRequestAsync("127.0.0.1", port, false, "/", TimeSpan.FromSeconds(3), cts.Token);
            swUnframed.Stop();

            Assert.NotNull(respUnframed);
            Assert.Equal(200, respUnframed!.Status);
            Assert.Equal("Legacy BMC", respUnframed.Title);
            Assert.True(swUnframed.Elapsed < TimeSpan.FromSeconds(1.5), $"无 Content-Length 空闲响应应短超时返回，实际耗时 {swUnframed.Elapsed.TotalMilliseconds:F0}ms");
        }
        finally
        {
            cts.Cancel();
            listener.Stop();
            await serverTask;
        }
    }

    [Fact]
    public async Task ScanAsync_SkipsHttpRedfishWhenHttpsRedfishAlreadyDetected()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        using var rsa = RSA.Create(2048);
        var certReq = new CertificateRequest("CN=ilo-test.local", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using var ephemeralCert = certReq.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(90));
        using var serverCert = new X509Certificate2(ephemeralCert.Export(X509ContentType.Pfx), "", X509KeyStorageFlags.Exportable);

        var httpsListener = new TcpListener(IPAddress.Loopback, 0);
        httpsListener.Start();
        int httpsPort = ((IPEndPoint)httpsListener.LocalEndpoint).Port;

        var httpListener = new TcpListener(IPAddress.Loopback, 0);
        httpListener.Start();
        int httpPort = ((IPEndPoint)httpListener.LocalEndpoint).Port;

        var httpPaths = new ConcurrentBag<string>();

        var httpsTask = Task.Run(async () =>
        {
            while (!cts.IsCancellationRequested)
            {
                TcpClient client;
                try
                {
                    client = await httpsListener.AcceptTcpClientAsync(cts.Token);
                }
                catch
                {
                    break;
                }

                _ = Task.Run(async () =>
                {
                    try
                    {
                        using (client)
                        using (var ssl = new SslStream(client.GetStream(), leaveInnerStreamOpen: false))
                        {
                            await ssl.AuthenticateAsServerAsync(serverCert, clientCertificateRequired: false, checkCertificateRevocation: false);
                            byte[] buf = new byte[1024];
                            int n = await ssl.ReadAsync(buf, cts.Token);
                            if (n <= 0) return;

                            string reqText = Encoding.ASCII.GetString(buf, 0, n);
                            string body = reqText.StartsWith("GET /redfish/v1/", StringComparison.Ordinal)
                                ? "{\"RedfishVersion\":\"1.16.0\",\"Vendor\":\"HPE\"}"
                                : "<html><head><title>iLO 5</title></head></html>";
                            string ctype = reqText.StartsWith("GET /redfish/v1/", StringComparison.Ordinal)
                                ? "application/json"
                                : "text/html";
                            string resp =
                                $"HTTP/1.1 200 OK\r\nContent-Type: {ctype}\r\nContent-Length: {Encoding.UTF8.GetByteCount(body)}\r\nConnection: close\r\n\r\n{body}";

                            await ssl.WriteAsync(Encoding.UTF8.GetBytes(resp), cts.Token);
                            await ssl.FlushAsync(cts.Token);
                        }
                    }
                    catch
                    {
                    }
                });
            }
        });

        var httpTask = Task.Run(async () =>
        {
            while (!cts.IsCancellationRequested)
            {
                TcpClient client;
                try
                {
                    client = await httpListener.AcceptTcpClientAsync(cts.Token);
                }
                catch
                {
                    break;
                }

                _ = Task.Run(async () =>
                {
                    try
                    {
                        using (client)
                        {
                            var stream = client.GetStream();
                            byte[] buf = new byte[1024];
                            int n = await stream.ReadAsync(buf, cts.Token);
                            if (n <= 0) return;

                            string reqText = Encoding.ASCII.GetString(buf, 0, n);
                            string firstLine = reqText.Split("\r\n")[0];
                            var parts = firstLine.Split(' ');
                            if (parts.Length >= 2)
                                httpPaths.Add(parts[1]);

                            string body = "<html><head><title>iLO 5</title></head></html>";
                            string resp =
                                $"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {Encoding.UTF8.GetByteCount(body)}\r\nConnection: close\r\n\r\n{body}";
                            await stream.WriteAsync(Encoding.UTF8.GetBytes(resp), cts.Token);
                            await stream.FlushAsync(cts.Token);
                        }
                    }
                    catch
                    {
                    }
                });
            }
        });

        try
        {
            var cfg = new ScanConfig
            {
                TcpPorts = new List<int> { httpPort, httpsPort },
                Concurrency = 16,
                Timeout = TimeSpan.FromSeconds(1),
                Retries = 0,
                EnableUdp = false,
                EnableWeb = true,
                EnableRedfish = true,
                WebPortsOverride = new Dictionary<int, bool>
                {
                    [httpsPort] = true,
                    [httpPort] = false,
                },
                RedfishPortsOverride = new HashSet<int> { httpsPort, httpPort },
            };

            var results = await Scanner.ScanAsync(new[] { "127.0.0.1" }, cfg, ct: cts.Token);
            Assert.Single(results);
            var host = results[0];
            Assert.NotNull(host.Redfish);
            Assert.Equal(httpsPort, host.Redfish!.Port);
            Assert.Equal("HPE", host.Redfish.Vendor);
            Assert.Contains("/", httpPaths);
            Assert.DoesNotContain("/redfish/v1/", httpPaths);
        }
        finally
        {
            cts.Cancel();
            httpsListener.Stop();
            httpListener.Stop();
            await Task.WhenAll(httpsTask, httpTask);
        }
    }

    [Fact]
    public async Task ProbeUdpBmcAsync_StaggersSilentHostAndDetectsAsfOnly()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));

        // 1) 静默主机：绑定本地端口但不回复，模拟防火墙丢包
        using var silentUdp = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        int silentPort = ((IPEndPoint)silentUdp.Client.LocalEndPoint!).Port;

        var swSilent = Stopwatch.StartNew();
        var (sIpmi, sDev, sAsf) = await Scanner.ProbeUdpBmcAsync(
            "127.0.0.1", silentPort, TimeSpan.FromMilliseconds(800), retries: 0, stats: null, cts.Token);
        swSilent.Stop();

        Assert.Null(sIpmi);
        Assert.Null(sDev);
        Assert.Null(sAsf);
        Assert.True(swSilent.Elapsed < TimeSpan.FromMilliseconds(1800),
            $"静默主机错峰等待应显著快于 3x 串行超时 (2400ms)，实际耗时 {swSilent.Elapsed.TotalMilliseconds:F0}ms");

        // 2) 仅支持 ASF 的主机：忽略 IPMI (0x07)，仅回复 ASF Presence Pong (0x06)
        using var asfServer = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        int asfPort = ((IPEndPoint)asfServer.Client.LocalEndPoint!).Port;
        var asfTask = Task.Run(async () =>
        {
            while (!cts.IsCancellationRequested)
            {
                UdpReceiveResult req;
                try
                {
                    req = await asfServer.ReceiveAsync(cts.Token);
                }
                catch
                {
                    break;
                }

                if (req.Buffer.Length > 9 && req.Buffer[3] == 0x06)
                {
                    // IANA = 674 (0x000002A2, Dell), Supported Interactions byte[20] = 0x80 (IPMI supported)
                    byte[] pong =
                    {
                        0x06, 0x00, 0xFF, 0x06,
                        0x00, 0x00, 0x11, 0xBE,
                        0x40, req.Buffer[9], 0x00, 0x10,
                        0x00, 0x00, 0x02, 0xA2,
                        0x00, 0x00, 0x00, 0x00,
                        0x80, 0x00, 0x00, 0x00,
                        0x00, 0x00, 0x00, 0x00,
                    };
                    await asfServer.SendAsync(pong, req.RemoteEndPoint, cts.Token);
                }
            }
        });

        try
        {
            var (aIpmi, aDev, aAsf) = await Scanner.ProbeUdpBmcAsync(
                "127.0.0.1", asfPort, TimeSpan.FromMilliseconds(800), retries: 0, stats: null, cts.Token);

            Assert.Null(aIpmi);
            Assert.Null(aDev);
            Assert.NotNull(aAsf);
            Assert.True(aAsf!.AsfPong);
            Assert.Equal(674u, aAsf.OemIana);
            Assert.True(aAsf.IpmiSupported);
        }
        finally
        {
            cts.Cancel();
            asfServer.Close();
            await asfTask;
        }
    }

    [Fact]
    public async Task ScanAsync_FiltersTransparentProxyFakeOpenHostUsingCanaryPorts()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var listeners = new List<TcpListener>();
        var acceptTasks = new List<Task>();

        static (TcpListener Listener, int Port, Task AcceptTask) StartClosingListener(CancellationToken token)
        {
            var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            int port = ((IPEndPoint)listener.LocalEndpoint).Port;
            var task = Task.Run(async () =>
            {
                while (!token.IsCancellationRequested)
                {
                    try
                    {
                        using var client = await listener.AcceptTcpClientAsync(token);
                    }
                    catch
                    {
                        break;
                    }
                }
            });
            return (listener, port, task);
        }

        try
        {
            var tcpPorts = new List<int>();
            for (int i = 0; i < 3; i++)
            {
                var (l, p, t) = StartClosingListener(cts.Token);
                listeners.Add(l);
                acceptTasks.Add(t);
                tcpPorts.Add(p);
            }

            var (canary1Listener, canary1Port, canary1Task) = StartClosingListener(cts.Token);
            listeners.Add(canary1Listener);
            acceptTasks.Add(canary1Task);

            var (canary2Listener, canary2Port, canary2Task) = StartClosingListener(cts.Token);
            listeners.Add(canary2Listener);
            acceptTasks.Add(canary2Task);

            var cfg = new ScanConfig
            {
                TcpPorts = tcpPorts,
                Concurrency = 16,
                Timeout = TimeSpan.FromMilliseconds(500),
                Retries = 0,
                EnableUdp = false,
                EnableWeb = false,
                EnableRedfish = false,
                CanaryPortsOverride = new[] { canary1Port, canary2Port },
            };

            // 1) 两个金丝雀端口全部连通 -> 判定为透明代理假开放并过滤
            var statsFiltered = new ProbeStats();
            var filteredResults = await Scanner.ScanAsync(new[] { "127.0.0.1" }, cfg, statsFiltered, ct: cts.Token);
            Assert.Empty(filteredResults);
            Assert.Equal(1, statsFiltered.ProxyFiltered);

            // 2) 关闭其中一个金丝雀端口 -> 真实设备不会所有随机闭端口都通，不应过滤
            canary2Listener.Stop();
            var statsKept = new ProbeStats();
            var keptResults = await Scanner.ScanAsync(new[] { "127.0.0.1" }, cfg, statsKept, ct: cts.Token);
            Assert.Single(keptResults);
            Assert.Equal(0, statsKept.ProxyFiltered);
            Assert.Equal(3, keptResults[0].Ports.Count);
        }
        finally
        {
            cts.Cancel();
            foreach (var l in listeners)
            {
                try { l.Stop(); } catch { }
            }
            await Task.WhenAll(acceptTasks);
        }
    }
}
