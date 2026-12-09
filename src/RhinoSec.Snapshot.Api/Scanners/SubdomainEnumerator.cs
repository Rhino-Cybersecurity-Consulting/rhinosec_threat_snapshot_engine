using System.Text.Json;
using System.Text.RegularExpressions;
using DnsClient;
using Microsoft.Extensions.Options;
using RhinoSec.Snapshot.Api.Domain;

namespace RhinoSec.Snapshot.Api.Scanners;

public partial class SubdomainEnumerator(
    ILookupClient dns, IHttpClientFactory httpFactory, IOptions<ScanOptions> options, ILogger<SubdomainEnumerator> log)
{
    static readonly string[] Words = ("www mail smtp imap pop webmail remote vpn portal admin api dev test staging stage uat qa beta demo " +
        "app apps dashboard login sso auth id accounts account secure cdn static assets media img images files download downloads docs " +
        "help support status blog shop store pay payments billing git gitlab jenkins ci build grafana kibana monitor prometheus jira " +
        "confluence wiki intranet internal corp ns1 ns2 mx autodiscover owa exchange ftp sftp db sql mysql postgres redis mongo elastic " +
        "search backup old new v1 v2 m mobile crm erp hr vault proxy gateway gw fw firewall router cpanel whm panel sandbox preview " +
        "web web1 web2 host server cloud k8s kube registry docker nexus sonar").Split(' ');

    [GeneratedRegex(@"^[a-z0-9.-]+$")]
    private static partial Regex HostRx();

    static bool InScope(string host, string domain) =>
        HostRx().IsMatch(host) && (host == domain || host.EndsWith("." + domain));

    /// <summary>Passive: Certificate Transparency via crt.sh. No traffic to the target.</summary>
    public async Task<HashSet<string>> FromCertificateTransparencyAsync(string domain, CancellationToken ct)
    {
        var found = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        try
        {
            var http = httpFactory.CreateClient("intel");
            using var resp = await http.GetAsync($"https://crt.sh/?q=%25.{domain}&output=json", ct);
            if (!resp.IsSuccessStatusCode)
            {
                log.LogWarning("crt.sh returned {Status} for {Domain}", (int)resp.StatusCode, domain);
                return found;
            }

            await using var stream = await resp.Content.ReadAsStreamAsync(ct);
            using var doc = await JsonDocument.ParseAsync(stream, cancellationToken: ct);
            foreach (var row in doc.RootElement.EnumerateArray())
            {
                if (!row.TryGetProperty("name_value", out var nv)) continue;
                foreach (var raw in (nv.GetString() ?? "").Split('\n'))
                {
                    var h = raw.Trim().ToLowerInvariant().TrimStart('*', '.');
                    if (InScope(h, domain)) found.Add(h);
                }
                if (found.Count >= 5000) break;
            }
        }
        catch (Exception ex) when (!ct.IsCancellationRequested)
        {
            log.LogWarning(ex, "crt.sh lookup failed for {Domain}", domain);
        }
        return found;
    }

    public IEnumerable<string> BruteCandidates(string domain) => Words.Select(w => $"{w}.{domain}");

    /// <summary>Resolve a random label; if it answers, the zone has a wildcard and brute-force hits must be filtered.</summary>
    public async Task<HashSet<string>> DetectWildcardAsync(string domain, CancellationToken ct)
    {
        var probe = $"rs-{Guid.NewGuid():N}"[..16] + "." + domain;
        var r = await LookupAsync(probe, ct);
        return r is null ? [] : new HashSet<string>(r.Value.Ips);
    }

    public async Task<(List<string> Ips, string? Cname)?> LookupAsync(string host, CancellationToken ct)
    {
        try
        {
            var ips = new List<string>();
            string? cname = null;
            foreach (var qt in new[] { QueryType.A, QueryType.AAAA })
            {
                var r = await dns.QueryAsync(host, qt, cancellationToken: ct);
                ips.AddRange(r.Answers.ARecords().Select(x => x.Address.ToString()));
                ips.AddRange(r.Answers.AaaaRecords().Select(x => x.Address.ToString()));
                cname ??= r.Answers.CnameRecords().FirstOrDefault()?.CanonicalName.Value.TrimEnd('.');
            }
            ips = ips.Distinct().ToList();
            if (ips.Count == 0 && cname is null) return null;
            return (ips, cname);
        }
        catch (Exception ex) when (!ct.IsCancellationRequested)
        {
            log.LogDebug(ex, "DNS lookup failed for {Host}", host);
            return null;
        }
    }

    public async Task<List<Asset>> ResolveAsync(
        IEnumerable<(string Host, string Source)> hosts, HashSet<string> wildcardIps, CancellationToken ct)
    {
        var gate = new SemaphoreSlim(options.Value.DnsConcurrency);

        async Task<Asset?> One((string Host, string Source) h)
        {
            await gate.WaitAsync(ct);
            try
            {
                var r = await LookupAsync(h.Host, ct);
                if (r is null) return null;
                var (ips, cname) = r.Value;
                if (h.Source == "bruteforce" && ips.Count > 0 && ips.All(wildcardIps.Contains)) return null;
                return new Asset
                {
                    Host = h.Host, Ips = ips, Cname = cname, Source = h.Source,
                    DanglingCname = cname is not null && ips.Count == 0
                };
            }
            finally { gate.Release(); }
        }

        var results = await Task.WhenAll(hosts.Select(One));
        return results.Where(a => a is not null).Select(a => a!).ToList();
    }
}
