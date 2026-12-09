using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using System.Text.RegularExpressions;
using RhinoSec.Snapshot.Api.Domain;

namespace RhinoSec.Snapshot.Api.Scanners;

public partial class CertAnalyzer
{
    [GeneratedRegex(@"DNS(?: Name)?[=:]\s*([^,\s]+)", RegexOptions.IgnoreCase)]
    private static partial Regex SanRx();

    [GeneratedRegex(@"CN=([^,]+)")]
    private static partial Regex CnRx();

    public async Task<CertInfo?> AnalyzeAsync(string host, string ip, int port, CancellationToken ct)
    {
        try
        {
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(TimeSpan.FromSeconds(8));

            using var tcp = new TcpClient();
            await tcp.ConnectAsync(IPAddress.Parse(ip), port, cts.Token);
            using var ssl = new SslStream(tcp.GetStream(), false);
            await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
            {
                TargetHost = host,
                RemoteCertificateValidationCallback = (_, _, _, _) => true // we analyse the cert ourselves
            }, cts.Token);

            if (ssl.RemoteCertificate is null) return null;
            using var cert = new X509Certificate2(ssl.RemoteCertificate);

            using var chain = new X509Chain();
            chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
            var trusted = chain.Build(cert);

            var sans = SanRx().Matches(cert.Extensions["2.5.29.17"]?.Format(false) ?? "")
                              .Select(m => m.Groups[1].Value.ToLowerInvariant()).Distinct().ToList();
            var names = sans.Count > 0
                ? sans
                : CnRx().Match(cert.Subject) is { Success: true } cn ? [cn.Groups[1].Value.ToLowerInvariant()] : [];

            var keySize = 0;
            using (var rsa = cert.GetRSAPublicKey()) keySize = rsa?.KeySize ?? 0;
            if (keySize == 0) using (var ec = cert.GetECDsaPublicKey()) keySize = ec?.KeySize ?? 0;

            var notAfter = cert.NotAfter.ToUniversalTime();
            return new CertInfo(
                cert.Subject, cert.Issuer, cert.NotBefore.ToUniversalTime(), notAfter,
                (int)Math.Floor((notAfter - DateTime.UtcNow).TotalDays),
                cert.SignatureAlgorithm.FriendlyName ?? cert.SignatureAlgorithm.Value ?? "unknown",
                cert.PublicKey.Oid.FriendlyName ?? "unknown", keySize, sans,
                cert.Subject == cert.Issuer, trusted, Matches(host.ToLowerInvariant(), names),
                ssl.SslProtocol.ToString(), ip, port);
        }
        catch (Exception) when (!ct.IsCancellationRequested)
        {
            return null;
        }
    }

    static bool Matches(string host, IEnumerable<string> names) => names.Any(n =>
        n.StartsWith("*.")
            ? host.EndsWith(n[1..]) && host.Count(c => c == '.') == n.Count(c => c == '.')
            : n == host);
}
