using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Text.RegularExpressions;

namespace RhinoSec.Snapshot.Api.Services;

/// <summary>Input validation and SSRF protection. Every outbound probe goes through these checks.</summary>
public static partial class TargetGuard
{
    [GeneratedRegex(@"^(?!-)[a-z0-9-]{1,63}(?<!-)$")]
    private static partial Regex LabelRx();

    static readonly string[] BlockedSuffixes = [".local", ".internal", ".localhost", ".lan", ".corp", ".home", ".arpa"];

    public static bool TryNormalizeDomain(string? input, out string domain, out string? error)
    {
        domain = "";
        error = null;
        var d = (input ?? "").Trim().ToLowerInvariant().TrimEnd('.');

        if (d.Length is 0 or > 253 || d.Contains("://") || d.Contains('/') || d.Contains(':') || d.Contains(' '))
        { error = "Enter a bare domain name such as example.com (no scheme, path or port)."; return false; }

        if (IPAddress.TryParse(d, out _))
        { error = "IP addresses are not supported; enter a domain name."; return false; }

        var labels = d.Split('.');
        if (labels.Length < 2 || !labels.All(l => LabelRx().IsMatch(l)) || !Regex.IsMatch(labels[^1], "^[a-z]{2,63}$"))
        { error = "That does not look like a valid public domain name."; return false; }

        if (d == "localhost" || BlockedSuffixes.Any(s => d.EndsWith(s)))
        { error = "Internal or reserved domain names are not allowed."; return false; }

        domain = d;
        return true;
    }

    public static bool IsPublic(IPAddress ip)
    {
        if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
        if (IPAddress.IsLoopback(ip)) return false;

        if (ip.AddressFamily == AddressFamily.InterNetwork)
        {
            var b = ip.GetAddressBytes();
            return !(b[0] == 0 || b[0] == 10 || b[0] == 127
                || (b[0] == 100 && b[1] is >= 64 and <= 127)       // CGNAT
                || (b[0] == 169 && b[1] == 254)                     // link-local / cloud metadata
                || (b[0] == 172 && b[1] is >= 16 and <= 31)
                || (b[0] == 192 && b[1] == 168)
                || (b[0] == 192 && b[1] == 0 && b[2] == 0)
                || (b[0] == 192 && b[1] == 0 && b[2] == 2)
                || (b[0] == 198 && b[1] is 18 or 19)
                || (b[0] == 198 && b[1] == 51 && b[2] == 100)
                || (b[0] == 203 && b[1] == 0 && b[2] == 113)
                || b[0] >= 224);
        }

        if (ip.AddressFamily == AddressFamily.InterNetworkV6)
        {
            var b = ip.GetAddressBytes();
            return !(ip.Equals(IPAddress.IPv6Any) || ip.IsIPv6LinkLocal || ip.IsIPv6SiteLocal
                || ip.IsIPv6Multicast || (b[0] & 0xFE) == 0xFC /* ULA */ || (b[0] == 0x20 && b[1] == 0x01 && b[2] == 0x0d && b[3] == 0xb8));
        }

        return false;
    }

    /// <summary>
    /// SocketsHttpHandler.ConnectCallback: re-validates the resolved address at connect time so DNS rebinding
    /// or a hostile record cannot steer the scanner at internal ranges.
    /// </summary>
    public static async ValueTask<Stream> SafeConnectAsync(SocketsHttpConnectionContext ctx, CancellationToken ct)
    {
        var addrs = await Dns.GetHostAddressesAsync(ctx.DnsEndPoint.Host, ct);
        if (addrs.Length == 0 || !addrs.All(IsPublic))
            throw new HttpRequestException("Blocked: target resolves to a non-public address.");

        var socket = new Socket(SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
        try
        {
            await socket.ConnectAsync(new IPEndPoint(addrs[0], ctx.DnsEndPoint.Port), ct);
            return new NetworkStream(socket, ownsSocket: true);
        }
        catch
        {
            socket.Dispose();
            throw;
        }
    }
}
