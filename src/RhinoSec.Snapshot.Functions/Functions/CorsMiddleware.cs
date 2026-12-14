using Microsoft.Azure.Functions.Worker;
using Microsoft.Azure.Functions.Worker.Http;
using Microsoft.Azure.Functions.Worker.Middleware;
using Microsoft.Extensions.Configuration;

namespace RhinoSec.Snapshot.Api.Functions;

public sealed class CorsMiddleware(IConfiguration cfg) : IFunctionsWorkerMiddleware
{
    private readonly string[] _allowed = (cfg["Cors:AllowedOrigins"] ?? "")
        .Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

    public async Task Invoke(FunctionContext ctx, FunctionExecutionDelegate next)
    {
        var http = ctx.GetHttpContext();
        var origin = http?.Request.Headers.Origin.ToString();

        if (http is not null && !string.IsNullOrEmpty(origin)
                             && _allowed.Contains(origin, StringComparer.OrdinalIgnoreCase))
        {
            var h = http.Response.Headers;
            h["Access-Control-Allow-Origin"] = origin;
            h["Vary"] = "Origin";
            h["Access-Control-Allow-Headers"] = "Content-Type, X-Visitor-Id";
            h["Access-Control-Allow-Methods"] = "GET, POST, DELETE, OPTIONS";
            h["Access-Control-Max-Age"] = "600";
        }

        await next(ctx);
    }
}