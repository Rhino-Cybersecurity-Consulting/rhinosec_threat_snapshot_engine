using System.Net;
using System.Text;
using System.Text.RegularExpressions;
using RhinoSec.Snapshot.Api.Domain;

namespace RhinoSec.Snapshot.Api.Scanners;

public partial class Fingerprinter(IHttpClientFactory factory)
{
    static readonly (Regex Rx, string Label)[] BannerRules =
    [
        (new(@"SSH-2\.0-OpenSSH_([\w\.]+)"), "OpenSSH $1"),
        (new(@"SSH-2\.0-dropbear"), "Dropbear SSH"),
        (new(@"vsFTPd ([\d\.]+)", RegexOptions.IgnoreCase), "vsftpd $1"),
        (new(@"ProFTPD"), "ProFTPD"),
        (new(@"Postfix"), "Postfix"),
        (new(@"Exim ([\d\.]+)"), "Exim $1"),
        (new(@"Microsoft ESMTP"), "Microsoft Exchange/SMTP"),
        (new(@"Server:\s*nginx/?([\d\.]*)", RegexOptions.IgnoreCase), "nginx $1"),
        (new(@"Server:\s*Apache/?([\d\.]*)", RegexOptions.IgnoreCase), "Apache httpd $1"),
        (new(@"Server:\s*Microsoft-IIS/?([\d\.]*)", RegexOptions.IgnoreCase), "Microsoft IIS $1"),
        (new(@"Server:\s*lighttpd", RegexOptions.IgnoreCase), "lighttpd"),
    ];

    static readonly string[] SecurityHeaders =
        ["strict-transport-security", "content-security-policy", "x-content-type-options", "x-frame-options", "referrer-policy"];

    [GeneratedRegex(@"<title[^>]*>(.*?)</title>", RegexOptions.IgnoreCase | RegexOptions.Singleline)]
    private static partial Regex TitleRx();

    public IEnumerable<string> FromBanner(string? banner)
    {
        if (string.IsNullOrEmpty(banner)) yield break;
        foreach (var (rx, label) in BannerRules)
        {
            var m = rx.Match(banner);
            if (m.Success) yield return m.Result(label).Trim();
        }
    }

    public async Task<(WebInfo? Info, List<string> Tech)> ProbeAsync(string host, int port, CancellationToken ct)
    {
        var https = port is 443 or 8443;
        var url = $"{(https ? "https" : "http")}://{host}{(port is 80 or 443 ? "" : ":" + port)}/";
        var tech = new List<string>();

        try
        {
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(TimeSpan.FromSeconds(10));

            var client = factory.CreateClient("scan");
            using var resp = await client.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, cts.Token);

            var h = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (var kv in resp.Headers.Concat(resp.Content.Headers)) h[kv.Key] = string.Join(",", kv.Value);

            var buf = new byte[65536];
            var total = 0;
            await using (var s = await resp.Content.ReadAsStreamAsync(cts.Token))
            {
                int n;
                while (total < buf.Length && (n = await s.ReadAsync(buf.AsMemory(total), cts.Token)) > 0) total += n;
            }
            var body = Encoding.UTF8.GetString(buf, 0, total);

            h.TryGetValue("server", out var server);
            h.TryGetValue("x-powered-by", out var powered);
            if (!string.IsNullOrWhiteSpace(server)) tech.AddRange(FromBanner("Server: " + server));
            if (!string.IsNullOrWhiteSpace(powered)) tech.Add(powered);
            if (h.ContainsKey("cf-ray")) tech.Add("Cloudflare");
            if (h.ContainsKey("x-azure-ref") || h.ContainsKey("x-ms-request-id")) tech.Add("Microsoft Azure");
            if (h.ContainsKey("x-amz-cf-id")) tech.Add("Amazon CloudFront");
            if (h.ContainsKey("x-vercel-id")) tech.Add("Vercel");
            if (h.ContainsKey("x-github-request-id")) tech.Add("GitHub Pages");
            if (body.Contains("wp-content", StringComparison.OrdinalIgnoreCase)) tech.Add("WordPress");
            if (body.Contains("Drupal", StringComparison.OrdinalIgnoreCase)) tech.Add("Drupal");
            if (body.Contains("ng-version=", StringComparison.OrdinalIgnoreCase)) tech.Add("Angular");
            if (body.Contains("__NEXT_DATA__")) tech.Add("Next.js");

            var title = TitleRx().Match(body) is { Success: true } t
                ? WebUtility.HtmlDecode(t.Groups[1].Value).Trim() : null;
            if (title is { Length: > 120 }) title = title[..120];

            var status = (int)resp.StatusCode;
            var missing = https && status is >= 200 and < 400
                ? SecurityHeaders.Where(x => !h.ContainsKey(x)).ToList() : [];
            h.TryGetValue("location", out var location);

            return (new WebInfo(url, status, title, server, location, missing), tech.Distinct().ToList());
        }
        catch (Exception) when (!ct.IsCancellationRequested)
        {
            return (null, tech);
        }
    }
}
