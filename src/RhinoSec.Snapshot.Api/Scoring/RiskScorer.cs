using System.Net;
using RhinoSec.Snapshot.Api.Domain;
using RhinoSec.Snapshot.Api.Services;

namespace RhinoSec.Snapshot.Api.Scoring;

/// <summary>
/// Scanners only collect data; every judgement lives here so rules can change without touching probes.
/// Score = 100 * (1 - e^(-weightedSum/60)): one critical ≈ 49, two criticals ≈ 74, saturates toward 100.
/// </summary>
public static class RiskScorer
{
    static readonly Dictionary<int, (Severity Sev, string Why)> RiskyPorts = new()
    {
        [21] = (Severity.High, "FTP sends credentials in cleartext."),
        [23] = (Severity.Critical, "Telnet is unencrypted and should not be internet-facing."),
        [111] = (Severity.Medium, "RPC portmapper is exposed."),
        [135] = (Severity.High, "Microsoft RPC endpoint mapper is exposed."),
        [139] = (Severity.High, "NetBIOS session service is exposed."),
        [445] = (Severity.Critical, "SMB is exposed to the internet."),
        [1433] = (Severity.High, "Microsoft SQL Server is reachable from the internet."),
        [1521] = (Severity.High, "Oracle listener is reachable from the internet."),
        [2375] = (Severity.Critical, "Docker API (unencrypted) is exposed; typically means remote code execution."),
        [3306] = (Severity.High, "MySQL is reachable from the internet."),
        [3389] = (Severity.Critical, "RDP is exposed to the internet."),
        [5432] = (Severity.High, "PostgreSQL is reachable from the internet."),
        [5900] = (Severity.High, "VNC is exposed to the internet."),
        [6379] = (Severity.High, "Redis is reachable from the internet."),
        [9200] = (Severity.High, "Elasticsearch is reachable from the internet."),
        [11211] = (Severity.High, "Memcached is reachable from the internet."),
        [27017] = (Severity.High, "MongoDB is reachable from the internet."),
    };

    static int Weight(Severity s) => s switch
    {
        Severity.Critical => 40, Severity.High => 20, Severity.Medium => 8, Severity.Low => 3, _ => 0
    };

    public static int Score(IEnumerable<Finding> findings)
    {
        var sum = findings.DistinctBy(f => (f.Host, f.Title)).Sum(f => Weight(f.Severity));
        return (int)Math.Round(100 * (1 - Math.Exp(-sum / 60.0)));
    }

    static Severity Lower(Severity s) => (Severity)Math.Max(0, (int)s - 1);
    static Severity Raise(Severity s) => (Severity)Math.Min((int)Severity.Critical, (int)s + 1);

    /// <summary>
    /// CVE severity: KEV is always Critical. Otherwise start from CVSS, drop one step because the match comes from
    /// service banners and is not verified, then raise one step if EPSS says exploitation is likely (>= 10%).
    /// </summary>
    static Severity CveSeverity(CveDetail d)
    {
        if (d.Kev) return Severity.Critical;
        var sev = d.CvssScore switch
        {
            null => Severity.Medium,
            >= 9.0 => Severity.Critical,
            >= 7.0 => Severity.High,
            >= 4.0 => Severity.Medium,
            _ => Severity.Low
        };
        sev = Lower(sev);
        if (d.Epss is >= 0.10) sev = Raise(sev);
        return sev;
    }

    static string CveText(CveDetail d)
    {
        var parts = new List<string>();
        if (d.CvssScore is { } s) parts.Add($"CVSS {d.CvssVersion} {s:0.0}" + (d.CvssSeverity is { } sv ? $" ({sv})" : ""));
        if (d.Epss is { } e) parts.Add($"EPSS {e:P1} (percentile {d.EpssPercentile:P0})");
        if (d.Kev) parts.Add("listed in CISA KEV");
        var summary = d.Summary is { Length: > 220 } ? d.Summary[..220] + "…" : d.Summary;
        return $"Potential match from service banners, not verified. {string.Join(" · ", parts)}. {summary}".Trim();
    }

    public static List<Finding> Evaluate(ScanMode mode, IEnumerable<Asset> assets, WhoisInfo? whois)
    {
        var f = new List<Finding>();

        if (whois?.DaysToExpiry is int d)
        {
            if (d < 0) f.Add(new(Severity.Critical, "Domain registration has expired", whois.QueriedDomain, $"Expired {-d} day(s) ago.", "rdap"));
            else if (d < 30) f.Add(new(Severity.High, "Domain registration expires soon", whois.QueriedDomain, $"Expires in {d} day(s).", "rdap"));
            else if (d < 90) f.Add(new(Severity.Medium, "Domain registration expires within 90 days", whois.QueriedDomain, $"Expires in {d} day(s).", "rdap"));
        }

        foreach (var a in assets)
        {
            if (a.DanglingCname)
                f.Add(new(Severity.High, "Possible subdomain takeover (dangling CNAME)", a.Host,
                    $"CNAME points to {a.Cname} which does not resolve. If that service is unclaimed, an attacker may be able to register it.", "dns"));

            if (a.Ips.Any(ip => IPAddress.TryParse(ip, out var p) && !TargetGuard.IsPublic(p)))
                f.Add(new(Severity.Info, "Public DNS record points to a private address", a.Host,
                    "Internal addressing is exposed in public DNS. Not scanned.", "dns"));

            foreach (var p in a.Ports)
                if (RiskyPorts.TryGetValue(p.Port, out var r))
                    f.Add(new(r.Sev, $"Exposed service: {p.Service ?? "port"} ({p.Port}/tcp)", a.Host, r.Why, "scan"));

            if (a.Intel is { } i)
            {
                var verified = a.Ports.Select(p => p.Port).ToHashSet();
                if (mode == ScanMode.Passive)
                    foreach (var port in i.ObservedPorts.Where(p => RiskyPorts.ContainsKey(p)))
                        f.Add(new(Lower(RiskyPorts[port].Sev), $"Exposed service reported by Shodan ({port}/tcp)", a.Host,
                            RiskyPorts[port].Why + " Reported by third-party data; not verified by a live scan.", "shodan-internetdb"));
                else
                {
                    var stale = i.ObservedPorts.Where(p => !verified.Contains(p)).ToList();
                    if (stale.Count > 0)
                        f.Add(new(Severity.Info, "Ports seen by Shodan but closed in this scan", a.Host,
                            $"Ports: {string.Join(", ", stale)}. May indicate a recent change or filtering from the scanner's IP.", "shodan-internetdb"));
                }

                // Enriched CVEs: top 10 individually (already sorted KEV, CVSS, EPSS), the rest rolled up.
                var top = i.CveDetails.Take(10).ToList();
                foreach (var cve in top)
                    f.Add(new(CveSeverity(cve),
                        cve.Kev ? $"Known exploited vulnerability: {cve.Id}" : $"Potential vulnerability: {cve.Id}",
                        a.Host, CveText(cve), cve.Kev ? "cisa-kev" : "nvd-epss",
                        cve.Cwes.Count > 0 ? cve.Cwes : null));

                var covered = top.Select(c => c.Id).ToHashSet(StringComparer.OrdinalIgnoreCase);

                // Fallback if enrichment was skipped or failed: keep the original KEV behaviour.
                foreach (var kevId in i.KevVulns.Where(v => !covered.Contains(v)))
                    f.Add(new(Severity.Critical, $"Known exploited vulnerability: {kevId}", a.Host,
                        "Listed in the CISA Known Exploited Vulnerabilities catalogue; reported against this IP by Shodan.", "cisa-kev"));

                var rest = i.Vulns.Except(i.KevVulns).Where(v => !covered.Contains(v)).ToList();
                if (rest.Count > 0)
                    f.Add(new(i.CveDetails.Count == 0 ? Severity.Medium : Severity.Low,
                        $"{rest.Count} more potential CVE(s) reported by Shodan (unverified)", a.Host,
                        "Banner-based matches, often false positives: " + string.Join(", ", rest.Take(10)) + (rest.Count > 10 ? ", …" : ""),
                        "shodan-internetdb"));
            }

            if (a.Certificate is { } c)
            {
                if (c.DaysToExpiry < 0) f.Add(new(Severity.Critical, "TLS certificate expired", a.Host, $"Expired {-c.DaysToExpiry} day(s) ago.", "scan"));
                else if (c.DaysToExpiry < 14) f.Add(new(Severity.High, "TLS certificate expires in under 14 days", a.Host, $"{c.DaysToExpiry} day(s) left.", "scan"));
                else if (c.DaysToExpiry < 30) f.Add(new(Severity.Medium, "TLS certificate expires in under 30 days", a.Host, $"{c.DaysToExpiry} day(s) left.", "scan"));

                if (c.SelfSigned) f.Add(new(Severity.Medium, "Self-signed TLS certificate", a.Host, c.Subject, "scan"));
                else if (!c.ChainTrusted) f.Add(new(Severity.Medium, "TLS certificate chain not trusted", a.Host, $"Issuer: {c.Issuer}. May be a missing intermediate.", "scan"));
                if (!c.HostnameMatches) f.Add(new(Severity.Medium, "TLS certificate does not match hostname", a.Host, $"Names: {string.Join(", ", c.Sans)}", "scan"));
                if (c.SignatureAlgorithm.Contains("sha1", StringComparison.OrdinalIgnoreCase) || c.SignatureAlgorithm.Contains("md5", StringComparison.OrdinalIgnoreCase))
                    f.Add(new(Severity.High, "Weak certificate signature algorithm", a.Host, c.SignatureAlgorithm, "scan"));
                if (c.KeyAlgorithm.Contains("RSA", StringComparison.OrdinalIgnoreCase) && c.KeySize is > 0 and < 2048)
                    f.Add(new(Severity.High, "Weak RSA key size", a.Host, $"{c.KeySize}-bit key.", "scan"));
                if (c.TlsProtocol is "Tls" or "Tls11" or "Ssl3")
                    f.Add(new(Severity.High, "Legacy TLS version negotiated", a.Host, c.TlsProtocol, "scan"));
            }

            if (a.Web is { } w)
            {
                if (w.MissingSecurityHeaders.Count > 0)
                    f.Add(new(Severity.Low, "Missing HTTP security headers", a.Host, string.Join(", ", w.MissingSecurityHeaders), "scan"));
                if (w.Server is { } s && s.Any(char.IsDigit) && s.Contains('/'))
                    f.Add(new(Severity.Low, "Server version disclosed in HTTP headers", a.Host, s, "scan"));
            }
        }

        return f.DistinctBy(x => (x.Host, x.Title)).Select(WithCwe)
                .OrderByDescending(x => x.Severity).ThenBy(x => x.Host).ToList();
    }

    /// <summary>
    /// CWE tags for rule-based findings (misconfigurations, not CVEs). CVE findings already carry NVD's CWEs.
    /// Findings without a clean mapping (e.g. subdomain takeover) are left untagged on purpose.
    /// </summary>
    static Finding WithCwe(Finding f)
    {
        if (f.Cwe is { Count: > 0 }) return f;
        var t = f.Title;
        string? cwe = t switch
        {
            _ when t.StartsWith("Exposed service") && (t.Contains("(21/tcp)") || t.Contains("(23/tcp)")) => "CWE-319", // cleartext transmission
            _ when t.StartsWith("Exposed service") => "CWE-668",                                                          // exposure to wrong sphere
            _ when t.StartsWith("TLS certificate expire") => "CWE-324",                                                   // key used past expiration
            "Self-signed TLS certificate" or "TLS certificate chain not trusted" => "CWE-295",                            // improper certificate validation
            "TLS certificate does not match hostname" => "CWE-297",                                                       // host mismatch
            "Weak certificate signature algorithm" or "Legacy TLS version negotiated" => "CWE-327",                       // broken/risky crypto
            "Weak RSA key size" => "CWE-326",                                                                             // inadequate encryption strength
            "Missing HTTP security headers" => "CWE-693",                                                                 // protection mechanism failure
            "Server version disclosed in HTTP headers" => "CWE-200",                                                      // information exposure
            _ => null
        };
        return cwe is null ? f : f with { Cwe = [cwe] };
    }
}