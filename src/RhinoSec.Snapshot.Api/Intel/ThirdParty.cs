using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Options;
using RhinoSec.Snapshot.Api.Domain;

namespace RhinoSec.Snapshot.Api.Intel;

static class JsonHelpers
{
    public static List<string> Strings(JsonElement e, string name) =>
        e.TryGetProperty(name, out var p) && p.ValueKind == JsonValueKind.Array
            ? p.EnumerateArray().Where(x => x.ValueKind == JsonValueKind.String).Select(x => x.GetString()!).ToList() : [];

    public static List<int> Ints(JsonElement e, string name) =>
        e.TryGetProperty(name, out var p) && p.ValueKind == JsonValueKind.Array
            ? p.EnumerateArray().Where(x => x.ValueKind == JsonValueKind.Number).Select(x => x.GetInt32()).ToList() : [];

    public static string? Str(JsonElement e, string name) =>
        e.TryGetProperty(name, out var p) && p.ValueKind == JsonValueKind.String ? p.GetString() : null;
}

/// <summary>CISA Known Exploited Vulnerabilities catalogue (free, no key). Cached in memory.</summary>
public class KevCatalog(IHttpClientFactory factory, ILogger<KevCatalog> log)
{
    const string Url = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
    HashSet<string> _set = new(StringComparer.OrdinalIgnoreCase);
    DateTime _loadedAt = DateTime.MinValue;
    readonly SemaphoreSlim _lock = new(1, 1);

    public async Task<bool> ContainsAsync(string cve, CancellationToken ct)
    {
        await EnsureLoadedAsync(ct);
        return _set.Contains(cve);
    }

    async Task EnsureLoadedAsync(CancellationToken ct)
    {
        if (DateTime.UtcNow - _loadedAt < TimeSpan.FromHours(12)) return;
        await _lock.WaitAsync(ct);
        try
        {
            if (DateTime.UtcNow - _loadedAt < TimeSpan.FromHours(12)) return;
            try
            {
                var json = await factory.CreateClient("intel").GetStringAsync(Url, ct);
                using var doc = JsonDocument.Parse(json);
                _set = doc.RootElement.GetProperty("vulnerabilities").EnumerateArray()
                    .Select(v => v.GetProperty("cveID").GetString()!)
                    .ToHashSet(StringComparer.OrdinalIgnoreCase);
                _loadedAt = DateTime.UtcNow;
            }
            catch (Exception ex) when (!ct.IsCancellationRequested)
            {
                log.LogWarning(ex, "Could not load CISA KEV catalogue");
                _loadedAt = DateTime.UtcNow - TimeSpan.FromHours(12) + TimeSpan.FromMinutes(15); // retry in 15 min
            }
        }
        finally { _lock.Release(); }
    }
}

/// <summary>WHOIS replacement: RDAP is free, structured and keyless.</summary>
public class RdapClient(IHttpClientFactory factory, ILogger<RdapClient> log)
{
    public async Task<WhoisInfo?> LookupAsync(string domain, CancellationToken ct)
    {
        var labels = domain.Split('.');
        // Try the domain, then its parents (RDAP only knows registered domains). Max 3 attempts.
        for (var i = 0; i < Math.Min(3, labels.Length - 1); i++)
        {
            var candidate = string.Join('.', labels.Skip(i));
            try
            {
                using var resp = await factory.CreateClient("intel").GetAsync($"https://rdap.org/domain/{candidate}", ct);
                if (resp.StatusCode == HttpStatusCode.NotFound) continue;
                if (!resp.IsSuccessStatusCode) return null;

                using var doc = JsonDocument.Parse(await resp.Content.ReadAsStringAsync(ct));
                return Parse(candidate, doc.RootElement);
            }
            catch (Exception ex) when (!ct.IsCancellationRequested)
            {
                log.LogWarning(ex, "RDAP lookup failed for {Domain}", candidate);
                return null;
            }
        }
        return null;
    }

    static WhoisInfo Parse(string domain, JsonElement root)
    {
        DateTime? created = null, expires = null, updated = null;
        if (root.TryGetProperty("events", out var events))
            foreach (var ev in events.EnumerateArray())
            {
                var action = JsonHelpers.Str(ev, "eventAction");
                if (!DateTime.TryParse(JsonHelpers.Str(ev, "eventDate"), null,
                        System.Globalization.DateTimeStyles.AdjustToUniversal | System.Globalization.DateTimeStyles.AssumeUniversal, out var d)) continue;
                switch (action)
                {
                    case "registration": created = d; break;
                    case "expiration": expires = d; break;
                    case "last changed": updated = d; break;
                }
            }

        string? registrar = null;
        if (root.TryGetProperty("entities", out var entities))
            foreach (var ent in entities.EnumerateArray())
            {
                if (!JsonHelpers.Strings(ent, "roles").Contains("registrar")) continue;
                if (ent.TryGetProperty("vcardArray", out var vc) && vc.GetArrayLength() > 1)
                    foreach (var item in vc[1].EnumerateArray())
                        if (item.GetArrayLength() > 3 && item[0].GetString() == "fn") registrar = item[3].GetString();
            }

        var ns = new List<string>();
        if (root.TryGetProperty("nameservers", out var nsArr))
            foreach (var n in nsArr.EnumerateArray())
                if (JsonHelpers.Str(n, "ldhName") is { } name) ns.Add(name.ToLowerInvariant());

        int? days = expires is null ? null : (int)Math.Floor((expires.Value - DateTime.UtcNow).TotalDays);
        return new WhoisInfo(domain, registrar, created, expires, updated, days, ns, JsonHelpers.Strings(root, "status"));
    }
}

/// <summary>
/// Per-IP enrichment. Always: Shodan InternetDB (free, keyless) + CISA KEV.
/// Optional (only if keys configured): Shodan host API, Censys hosts API.
/// </summary>
public class IntelClient(
    IHttpClientFactory factory, KevCatalog kev, IOptions<ThirdPartyOptions> options, ILogger<IntelClient> log)
{
    public async Task<IntelInfo?> LookupIpAsync(string ip, CancellationToken ct)
    {
        var info = new IntelInfo();
        var http = factory.CreateClient("intel");
        var tp = options.Value;

        // 1) Shodan InternetDB — free, no key.
        try
        {
            using var resp = await http.GetAsync($"https://internetdb.shodan.io/{ip}", ct);
            if (resp.IsSuccessStatusCode)
            {
                using var doc = JsonDocument.Parse(await resp.Content.ReadAsStringAsync(ct));
                info.ObservedPorts.AddRange(JsonHelpers.Ints(doc.RootElement, "ports"));
                info.Vulns.AddRange(JsonHelpers.Strings(doc.RootElement, "vulns"));
                info.Tags.AddRange(JsonHelpers.Strings(doc.RootElement, "tags"));
                info.Cpes.AddRange(JsonHelpers.Strings(doc.RootElement, "cpes"));
                info.Sources.Add("shodan-internetdb");
            }
        }
        catch (Exception ex) when (!ct.IsCancellationRequested) { log.LogDebug(ex, "InternetDB failed for {Ip}", ip); }

        // 2) Shodan host API — optional.
        if (!string.IsNullOrWhiteSpace(tp.ShodanApiKey))
        {
            try
            {
                using var resp = await http.GetAsync(
                    $"https://api.shodan.io/shodan/host/{ip}?key={Uri.EscapeDataString(tp.ShodanApiKey)}", ct);
                if (resp.IsSuccessStatusCode)
                {
                    using var doc = JsonDocument.Parse(await resp.Content.ReadAsStringAsync(ct));
                    info.ShodanOrg = JsonHelpers.Str(doc.RootElement, "org");
                    info.ShodanOs = JsonHelpers.Str(doc.RootElement, "os");
                    foreach (var p in JsonHelpers.Ints(doc.RootElement, "ports"))
                        if (!info.ObservedPorts.Contains(p)) info.ObservedPorts.Add(p);
                    info.Sources.Add("shodan-api");
                }
            }
            catch (Exception ex) when (!ct.IsCancellationRequested) { log.LogDebug("Shodan host API failed for {Ip}: {Type}", ip, ex.GetType().Name); }
        }

        // 3) Censys — optional. Uses the legacy Search v2 hosts endpoint with API ID/secret (basic auth).
        //    Censys has been migrating to a new Platform API; verify against current docs before relying on it.
        if (!string.IsNullOrWhiteSpace(tp.CensysApiId) && !string.IsNullOrWhiteSpace(tp.CensysApiSecret))
        {
            try
            {
                using var req = new HttpRequestMessage(HttpMethod.Get, $"https://search.censys.io/api/v2/hosts/{ip}");
                req.Headers.Authorization = new AuthenticationHeaderValue("Basic",
                    Convert.ToBase64String(Encoding.ASCII.GetBytes($"{tp.CensysApiId}:{tp.CensysApiSecret}")));
                using var resp = await http.SendAsync(req, ct);
                if (resp.IsSuccessStatusCode)
                {
                    using var doc = JsonDocument.Parse(await resp.Content.ReadAsStringAsync(ct));
                    if (doc.RootElement.TryGetProperty("result", out var result) &&
                        result.TryGetProperty("services", out var services))
                        foreach (var s in services.EnumerateArray())
                            if (s.TryGetProperty("port", out var port))
                                info.CensysServices.Add($"{port.GetInt32()}/{JsonHelpers.Str(s, "service_name") ?? "unknown"}");
                    info.Sources.Add("censys");
                }
            }
            catch (Exception ex) when (!ct.IsCancellationRequested) { log.LogDebug("Censys failed for {Ip}: {Type}", ip, ex.GetType().Name); }
        }

        // 4) Correlate CVEs with CISA KEV.
        foreach (var cve in info.Vulns)
            if (await kev.ContainsAsync(cve, ct)) info.KevVulns.Add(cve);

        return info.Sources.Count == 0 ? null : info;
    }
}
