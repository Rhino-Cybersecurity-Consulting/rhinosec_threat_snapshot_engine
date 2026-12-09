using System.Net;
using System.Text.Json;

namespace RhinoSec.Snapshot.Api.Services;

/// <summary>Cloudflare Turnstile server-side check. Disabled (always passes) when no secret key is configured.</summary>
public class TurnstileVerifier(IHttpClientFactory factory, IConfiguration cfg, ILogger<TurnstileVerifier> log)
{
    public async Task<bool> VerifyAsync(string? token, string? remoteIp, CancellationToken ct)
    {
        var secret = cfg["Turnstile:SecretKey"];
        if (string.IsNullOrWhiteSpace(secret)) return true;

        if (string.IsNullOrWhiteSpace(token))
        {
            log.LogWarning("Turnstile: request arrived without a token");
            return false;
        }

        try
        {
            var form = new Dictionary<string, string> { ["secret"] = secret.Trim(), ["response"] = token };
            // Optional extra signal. Behind Docker or a proxy the address can be an internal one, so only send public IPs.
            if (IPAddress.TryParse(remoteIp, out var ip) && TargetGuard.IsPublic(ip)) form["remoteip"] = ip.ToString();

            using var content = new FormUrlEncodedContent(form);
            using var resp = await factory.CreateClient("intel")
                .PostAsync("https://challenges.cloudflare.com/turnstile/v0/siteverify", content, ct);
            using var doc = JsonDocument.Parse(await resp.Content.ReadAsStringAsync(ct));
            var root = doc.RootElement;

            var ok = root.TryGetProperty("success", out var s) && s.GetBoolean();
            if (!ok)
            {
                var codes = root.TryGetProperty("error-codes", out var c) ? c.ToString() : "none";
                log.LogWarning("Turnstile rejected the token. error-codes={Codes}", codes);
            }
            return ok;
        }
        catch (Exception ex) when (!ct.IsCancellationRequested)
        {
            log.LogWarning("Turnstile verification call failed: {Type}", ex.GetType().Name);
            return false;
        }
    }
}