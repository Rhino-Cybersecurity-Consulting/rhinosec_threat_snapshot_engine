using Microsoft.AspNetCore.Http;

namespace RhinoSec.Snapshot.Api.Functions;

public static class ClientContext
{
    /// Anonymous per-browser id sent by the website. Null if missing or malformed.
    public static string? VisitorOwner(HttpRequest req) =>
        Guid.TryParse(req.Headers["X-Visitor-Id"].FirstOrDefault(), out var g) ? $"anon-{g:N}" : null;
    
    /// Client IP for rate limiting. Azure's front end appends the real client address to X-Forwarded-For,
    /// so the LAST entry is the trustworthy one (earlier entries are client-controlled).
    public static string ClientIp(HttpRequest req)
    {
        var xff = req.Headers["X-Forwarded-For"].FirstOrDefault();
        if (!string.IsNullOrWhiteSpace(xff))
            return StripPort(xff.Split(',').Last());
        return req.HttpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown";
    }

    static string StripPort(string s)
    {
        s = s.Trim();
        if (s.StartsWith('[')) { var end = s.IndexOf(']'); return end > 0 ? s[1..end] : s; }
        var idx = s.LastIndexOf(':');
        return idx > 0 && s.IndexOf(':') == idx ? s[..idx] : s; // IPv4:port, but leave bare IPv6 alone
    }
}