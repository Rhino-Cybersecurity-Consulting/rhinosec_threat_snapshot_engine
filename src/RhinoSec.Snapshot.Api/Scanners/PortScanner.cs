using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Extensions.Options;
using RhinoSec.Snapshot.Api.Domain;

namespace RhinoSec.Snapshot.Api.Scanners;

/// <summary>TCP connect scan + lightweight banner grab. Only ever called for verified targets in Active mode.</summary>
public class PortScanner(IOptions<ScanOptions> options)
{
    static readonly Dictionary<int, string> Services = new()
    {
        [21] = "ftp", [22] = "ssh", [23] = "telnet", [25] = "smtp", [53] = "dns", [80] = "http", [110] = "pop3",
        [111] = "rpcbind", [135] = "msrpc", [139] = "netbios", [143] = "imap", [443] = "https", [445] = "smb",
        [465] = "smtps", [587] = "submission", [993] = "imaps", [995] = "pop3s", [1433] = "mssql", [1521] = "oracle",
        [2375] = "docker", [3306] = "mysql", [3389] = "rdp", [5432] = "postgresql", [5900] = "vnc", [6379] = "redis",
        [8000] = "http-alt", [8080] = "http-alt", [8443] = "https-alt", [8888] = "http-alt", [9200] = "elasticsearch",
        [11211] = "memcached", [27017] = "mongodb"
    };

    static readonly HashSet<int> TlsPorts = [443, 465, 993, 995, 8443];
    static readonly HashSet<int> HttpPorts = [80, 8000, 8080, 8888];

    public async Task<Dictionary<string, List<PortResult>>> ScanAsync(IEnumerable<string> ips, CancellationToken ct)
    {
        var o = options.Value;
        var gate = new SemaphoreSlim(o.PortConcurrency);

        async Task<(string Ip, PortResult? Result)> Probe(string ip, int port)
        {
            await gate.WaitAsync(ct);
            try
            {
                using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                cts.CancelAfter(o.ConnectTimeoutMs);
                using var tcp = new TcpClient();
                try { await tcp.ConnectAsync(IPAddress.Parse(ip), port, cts.Token); }
                catch (Exception) when (!ct.IsCancellationRequested) { return (ip, null); }

                var banner = await GrabBannerAsync(tcp, port, ct);
                return (ip, new PortResult(port, Services.GetValueOrDefault(port), banner));
            }
            finally { gate.Release(); }
        }

        var tasks = ips.Distinct().SelectMany(ip => o.Ports.Select(p => Probe(ip, p))).ToList();
        var all = await Task.WhenAll(tasks);

        return all.Where(x => x.Result is not null)
                  .GroupBy(x => x.Ip)
                  .ToDictionary(g => g.Key, g => g.Select(x => x.Result!).OrderBy(r => r.Port).ToList());
    }

    static async Task<string?> GrabBannerAsync(TcpClient tcp, int port, CancellationToken ct)
    {
        if (TlsPorts.Contains(port)) return null; // handled by CertAnalyzer

        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(1500);
        try
        {
            var stream = tcp.GetStream();
            if (HttpPorts.Contains(port))
                await stream.WriteAsync(Encoding.ASCII.GetBytes("HEAD / HTTP/1.0\r\n\r\n"), cts.Token);

            var buf = new byte[512];
            var n = await stream.ReadAsync(buf, cts.Token);
            if (n <= 0) return null;

            var text = Regex.Replace(Encoding.ASCII.GetString(buf, 0, n), @"[^\x20-\x7E\r\n]", ".").Trim();
            return text.Length == 0 ? null : (text.Length > 200 ? text[..200] : text);
        }
        catch (Exception) when (!ct.IsCancellationRequested) { return null; }
    }
}
