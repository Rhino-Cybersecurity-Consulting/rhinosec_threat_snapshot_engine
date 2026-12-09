using System.Collections.Concurrent;
using System.Net;
using Microsoft.Extensions.Options;
using RhinoSec.Snapshot.Api.Domain;
using RhinoSec.Snapshot.Api.Intel;
using RhinoSec.Snapshot.Api.Scanners;
using RhinoSec.Snapshot.Api.Scoring;

namespace RhinoSec.Snapshot.Api.Services;

public class ScanPipeline(
//    SubdomainEnumerator enumerator, PortScanner ports, CertAnalyzer certs, Fingerprinter fingerprinter,
  //  IntelClient intel, RdapClient rdap, IOptions<ScanOptions> options)
   SubdomainEnumerator enumerator, PortScanner ports, CertAnalyzer certs, Fingerprinter fingerprinter,
    IntelClient intel, RdapClient rdap, CveEnricher cveEnricher, IOptions<ScanOptions> options)
{
    static IEnumerable<string> PublicIps(Asset a) =>
        a.Ips.Where(ip => IPAddress.TryParse(ip, out var p) && TargetGuard.IsPublic(p));

    public async Task<SnapshotResult> RunAsync(string domain, ScanMode mode, Func<string, Task> stage, CancellationToken ct)
    {
        var o = options.Value;
        var active = mode == ScanMode.Active;

        // 1. WHOIS (RDAP) — passive
        await stage("whois");
        var whois = await rdap.LookupAsync(domain, ct);

        // 2. Enumeration — CT logs always; DNS brute force only in Active mode
        await stage("subdomain-enumeration");
        var seeds = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { [domain] = "apex" };
        foreach (var h in await enumerator.FromCertificateTransparencyAsync(domain, ct)) seeds.TryAdd(h, "crt.sh");

        HashSet<string> wildcard = [];
        if (active && o.BruteForce)
        {
            wildcard = await enumerator.DetectWildcardAsync(domain, ct);
            foreach (var h in enumerator.BruteCandidates(domain)) seeds.TryAdd(h, "bruteforce");
        }

        // 3. Resolution
        await stage("dns-resolution");
        var assets = (await enumerator.ResolveAsync(seeds.Select(kv => (kv.Key, kv.Value)), wildcard, ct))
            .OrderBy(a => a.Host).Take(o.MaxAssets).ToList();

        // 4. Threat intelligence (third-party datasets, no traffic to the target)
        await stage("threat-intelligence");
        var ipIntel = new ConcurrentDictionary<string, IntelInfo>();
        var intelIps = assets.SelectMany(PublicIps).Distinct().Take(o.MaxIntelIps).ToList();
        await Parallel.ForEachAsync(intelIps, new ParallelOptions { MaxDegreeOfParallelism = 5, CancellationToken = ct },
            async (ip, token) =>
            {
                var i = await intel.LookupIpAsync(ip, token);
                if (i is not null) ipIntel[ip] = i;
            });

        foreach (var a in assets)
        {
            var parts = PublicIps(a).Where(ipIntel.ContainsKey).Select(ip => ipIntel[ip]).ToList();
            if (parts.Count == 0) continue;
            a.Intel = new IntelInfo
            {
                ObservedPorts = parts.SelectMany(p => p.ObservedPorts).Distinct().Order().ToList(),
                Vulns = parts.SelectMany(p => p.Vulns).Distinct().ToList(),
                KevVulns = parts.SelectMany(p => p.KevVulns).Distinct().ToList(),
                Tags = parts.SelectMany(p => p.Tags).Distinct().ToList(),
                Cpes = parts.SelectMany(p => p.Cpes).Distinct().ToList(),
                ShodanOrg = parts.Select(p => p.ShodanOrg).FirstOrDefault(x => x is not null),
                ShodanOs = parts.Select(p => p.ShodanOs).FirstOrDefault(x => x is not null),
                CensysServices = parts.SelectMany(p => p.CensysServices).Distinct().ToList(),
                Sources = parts.SelectMany(p => p.Sources).Distinct().ToList(),
            };
        }

        

        // 5. Active probing (verified targets only)
        var ipPorts = new Dictionary<string, List<PortResult>>();
        if (active)
        {
            await stage("port-scan");
            ipPorts = await ports.ScanAsync(assets.SelectMany(PublicIps).Distinct(), ct);

            foreach (var a in assets)
                a.Ports = PublicIps(a).SelectMany(ip => ipPorts.GetValueOrDefault(ip) ?? [])
                    .DistinctBy(p => p.Port).OrderBy(p => p.Port).ToList();

            await stage("tls-and-fingerprinting");
            await Parallel.ForEachAsync(assets.Where(a => a.Ports.Count > 0),
                new ParallelOptions { MaxDegreeOfParallelism = o.ProbeConcurrency, CancellationToken = ct },
                async (a, token) =>
                {
                    var tech = a.Ports.SelectMany(p => fingerprinter.FromBanner(p.Banner)).ToList();

                    var tlsPort = new[] { 443, 8443 }.FirstOrDefault(p => a.Ports.Any(x => x.Port == p));
                    if (tlsPort != 0)
                    {
                        var tlsIp = PublicIps(a).First(x => ipPorts.GetValueOrDefault(x)?.Any(y => y.Port == tlsPort) == true);
                        a.Certificate = await certs.AnalyzeAsync(a.Host, tlsIp, tlsPort, token);
                    }

                    var webPort = new[] { 443, 80, 8443, 8080 }.FirstOrDefault(p => a.Ports.Any(x => x.Port == p));
                    if (webPort != 0)
                    {
                        var (info, webTech) = await fingerprinter.ProbeAsync(a.Host, webPort, token);
                        a.Web = info;
                        tech.AddRange(webTech);
                    }

                    a.Fingerprints = tech.Distinct().ToList();
                });
        }

        // 6. Scoring
        await stage("risk-scoring");
        var findings = RiskScorer.Evaluate(mode, assets, whois);
        foreach (var a in assets) a.Risk = RiskScorer.Score(findings.Where(f => f.Host == a.Host));

        return new SnapshotResult
        {
            Domain = domain, Mode = mode, Whois = whois, Assets = assets, Findings = findings,
            RiskScore = RiskScorer.Score(findings),
            Stats = new()
            {
                ["assets"] = assets.Count,
                ["openPorts"] = assets.Sum(a => a.Ports.Count),
                ["critical"] = findings.Count(x => x.Severity == Severity.Critical),
                ["high"] = findings.Count(x => x.Severity == Severity.High),
                ["medium"] = findings.Count(x => x.Severity == Severity.Medium),
                ["low"] = findings.Count(x => x.Severity == Severity.Low),
            }
        };
    }
}
