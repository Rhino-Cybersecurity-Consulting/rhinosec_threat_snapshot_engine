using System.Collections.Concurrent;
using System.Globalization;
using System.Net;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Extensions.Options;
using RhinoSec.Snapshot.Api.Domain;

namespace RhinoSec.Snapshot.Api.Intel;

/// <summary>
/// Adds CVSS + CWE (NVD API 2.0), exploit probability (FIRST EPSS) and CISA KEV status to CVE IDs.
/// NVD is rate limited (about 5 requests per 30 s without a key, 50 with one), so lookups are throttled,
/// capped per scan (prioritising KEV and high EPSS) and cached for 24 h in memory.
/// </summary>
public partial class CveEnricher(
    IHttpClientFactory factory, KevCatalog kev, IOptions<ThirdPartyOptions> thirdParty,
    IOptions<ScanOptions> scan, ILogger<CveEnricher> log)
{
    record Nvd(double? Score, string? Version, string? Severity, string? Vector, List<string> Cwes, string? Summary);

    [GeneratedRegex(@"^CVE-\d{4}-\d{4,}$", RegexOptions.IgnoreCase)]
    private static partial Regex CveRx();

    static readonly TimeSpan CacheTtl = TimeSpan.FromHours(24);
    readonly ConcurrentDictionary<string, (DateTime At, Nvd Data)> _cache = new(StringComparer.OrdinalIgnoreCase);
    readonly SemaphoreSlim _gate = new(1, 1);
    DateTime _lastCall = DateTime.MinValue;
    DateTime _backoffUntil = DateTime.MinValue;

    public async Task<Dictionary<string, CveDetail>> EnrichAsync(IEnumerable<string> cveIds, CancellationToken ct)
    {
        var ids = cveIds.Where(id => CveRx().IsMatch(id)).Distinct(StringComparer.OrdinalIgnoreCase).ToList();

        var kevFlags = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
        foreach (var id in ids) kevFlags[id] = await kev.ContainsAsync(id, ct);

        var epss = await GetEpssAsync(ids, ct);

        // Spend the limited NVD budget on the CVEs that matter most.
        var nvd = new Dictionary<string, Nvd>(StringComparer.OrdinalIgnoreCase);
        var priority = ids.OrderByDescending(id => kevFlags[id])
                          .ThenByDescending(id => epss.TryGetValue(id, out var e) ? e.Score : 0)
                          .Take(scan.Value.MaxCveEnrichment);
        foreach (var id in priority)
        {
            if (DateTime.UtcNow < _backoffUntil) break;
            var n = await GetNvdAsync(id, ct);
            if (n is not null) nvd[id] = n;
        }

        CveDetail Build(string id)
        {
            nvd.TryGetValue(id, out var n);
            double? es = null, pct = null;
            if (epss.TryGetValue(id, out var e)) { es = e.Score; pct = e.Pct; }
            return new CveDetail(id, n?.Score, n?.Version, n?.Severity, n?.Vector, n?.Cwes ?? [], es, pct, kevFlags[id], n?.Summary);
        }

        return ids.ToDictionary(id => id, Build, StringComparer.OrdinalIgnoreCase);
    }

    async Task<Nvd?> GetNvdAsync(string id, CancellationToken ct)
    {
        if (_cache.TryGetValue(id, out var cached) && DateTime.UtcNow - cached.At < CacheTtl) return cached.Data;

        await _gate.WaitAsync(ct);
        try
        {
            if (DateTime.UtcNow < _backoffUntil) return null;

            var key = thirdParty.Value.NvdApiKey;
            var gap = string.IsNullOrWhiteSpace(key) ? TimeSpan.FromSeconds(6.5) : TimeSpan.FromMilliseconds(700);
            var wait = _lastCall + gap - DateTime.UtcNow;
            if (wait > TimeSpan.Zero) await Task.Delay(wait, ct);
            _lastCall = DateTime.UtcNow;

            using var req = new HttpRequestMessage(HttpMethod.Get, $"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={id}");
            if (!string.IsNullOrWhiteSpace(key)) req.Headers.Add("apiKey", key); // header, so it never appears in logged URLs

            using var resp = await factory.CreateClient("intel").SendAsync(req, ct);
            if (resp.StatusCode is HttpStatusCode.Forbidden or HttpStatusCode.TooManyRequests or HttpStatusCode.ServiceUnavailable)
            {
                _backoffUntil = DateTime.UtcNow.AddMinutes(2);
                log.LogWarning("NVD rate limited or unavailable ({Status}); skipping NVD for 2 minutes", (int)resp.StatusCode);
                return null;
            }
            if (!resp.IsSuccessStatusCode) return null;

            using var doc = JsonDocument.Parse(await resp.Content.ReadAsStringAsync(ct));
            if (!doc.RootElement.TryGetProperty("vulnerabilities", out var vulns) || vulns.GetArrayLength() == 0) return null;
            var cve = vulns[0].GetProperty("cve");

            // Prefer CVSS 3.1, then 4.0, 3.0, 2.0 (3.1 is what most people compare against).
            double? score = null; string? ver = null, sev = null, vec = null;
            if (cve.TryGetProperty("metrics", out var metrics))
                foreach (var k in new[] { "cvssMetricV31", "cvssMetricV40", "cvssMetricV30", "cvssMetricV2" })
                    if (metrics.TryGetProperty(k, out var arr) && arr.ValueKind == JsonValueKind.Array && arr.GetArrayLength() > 0)
                    {
                        var metric = arr.EnumerateArray().FirstOrDefault(x => JsonHelpers.Str(x, "type") == "Primary");
                        if (metric.ValueKind == JsonValueKind.Undefined) metric = arr[0];
                        var data = metric.GetProperty("cvssData");
                        score = data.TryGetProperty("baseScore", out var bs) && bs.ValueKind == JsonValueKind.Number ? bs.GetDouble() : null;
                        ver = JsonHelpers.Str(data, "version");
                        vec = JsonHelpers.Str(data, "vectorString");
                        sev = JsonHelpers.Str(data, "baseSeverity") ?? JsonHelpers.Str(metric, "baseSeverity");
                        break;
                    }

            var cwes = new List<string>();
            if (cve.TryGetProperty("weaknesses", out var weaknesses))
                foreach (var w in weaknesses.EnumerateArray())
                    if (w.TryGetProperty("description", out var descs))
                        foreach (var d in descs.EnumerateArray())
                            if (JsonHelpers.Str(d, "value") is { } v && v.StartsWith("CWE-")) cwes.Add(v);

            string? summary = null;
            if (cve.TryGetProperty("descriptions", out var ds))
                summary = ds.EnumerateArray().Where(x => JsonHelpers.Str(x, "lang") == "en")
                            .Select(x => JsonHelpers.Str(x, "value")).FirstOrDefault();

            var result = new Nvd(score, ver, sev, vec, cwes.Distinct().ToList(), summary);
            _cache[id] = (DateTime.UtcNow, result);
            return result;
        }
        catch (Exception ex) when (!ct.IsCancellationRequested)
        {
            log.LogDebug("NVD lookup failed for {Cve}: {Type}", id, ex.GetType().Name);
            return null;
        }
        finally { _gate.Release(); }
    }

    async Task<Dictionary<string, (double Score, double Pct)>> GetEpssAsync(List<string> ids, CancellationToken ct)
    {
        var result = new Dictionary<string, (double, double)>(StringComparer.OrdinalIgnoreCase);
        foreach (var batch in ids.Chunk(50))
        {
            try
            {
                var json = await factory.CreateClient("intel")
                    .GetStringAsync($"https://api.first.org/data/v1/epss?cve={string.Join(',', batch)}", ct);
                using var doc = JsonDocument.Parse(json);
                if (!doc.RootElement.TryGetProperty("data", out var data)) continue;
                foreach (var row in data.EnumerateArray())
                {
                    var cve = JsonHelpers.Str(row, "cve");
                    if (cve is null ||
                        !double.TryParse(JsonHelpers.Str(row, "epss"), NumberStyles.Float, CultureInfo.InvariantCulture, out var s)) continue;
                    double.TryParse(JsonHelpers.Str(row, "percentile"), NumberStyles.Float, CultureInfo.InvariantCulture, out var p);
                    result[cve] = (s, p);
                }
            }
            catch (Exception ex) when (!ct.IsCancellationRequested)
            {
                log.LogWarning("EPSS lookup failed: {Type}", ex.GetType().Name);
            }
        }
        return result;
    }
}