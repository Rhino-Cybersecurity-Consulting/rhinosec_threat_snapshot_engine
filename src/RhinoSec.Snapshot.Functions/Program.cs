using System.Net.Security;
using DnsClient;
using Microsoft.Azure.Functions.Worker;
using Microsoft.Azure.Functions.Worker.Builder;
using Microsoft.EntityFrameworkCore;
using RhinoSec.Snapshot.Api.Data;
using RhinoSec.Snapshot.Api.Domain;
using RhinoSec.Snapshot.Api.Intel;
using RhinoSec.Snapshot.Api.Scanners;
using RhinoSec.Snapshot.Api.Services;
using RhinoSec.Snapshot.Api.Functions;

const string userAgent = "RhinoSec-AttackSurfaceSnapshot/1.0 (+https://www.rhinosec.sbs)";

var builder = FunctionsApplication.CreateBuilder(args);
builder.ConfigureFunctionsWebApplication();

// CORS
builder.ConfigureFunctionsWebApplication();
builder.UseMiddleware<CorsMiddleware>();

// Debug
const string pink = "\u001b[38;5;213m";
const string reset = "\u001b[0m";
Console.WriteLine($"{pink}========== CONFIGURATION DEBUG =========={reset}");

Console.WriteLine(
    $"{pink}Default connection configured: " +
    $"{builder.Configuration.GetConnectionString("Default") is not null}{reset}");

Console.WriteLine(
    $"{pink}Environment variable configured: " +
    $"{Environment.GetEnvironmentVariable("ConnectionStrings__Default") is not null}{reset}");

Console.WriteLine($"{pink}=========================================={reset}");
// end debug
builder.Services.AddApplicationInsightsTelemetryWorkerService();
builder.Services.ConfigureFunctionsApplicationInsights();
builder.Services.Configure<LoggerFilterOptions>(options =>
{
    // By default, the App Insights provider hides Information logs, it removes that rule.
    var rule = options.Rules.FirstOrDefault(r =>
        r.ProviderName == "Microsoft.Extensions.Logging.ApplicationInsights.ApplicationInsightsLoggerProvider");
    if (rule is not null) options.Rules.Remove(rule);
});

// ---- options & data
builder.Services.Configure<ScanOptions>(builder.Configuration.GetSection("Scan"));
builder.Services.Configure<ThirdPartyOptions>(builder.Configuration.GetSection("ThirdParty"));

var conn = builder.Configuration.GetConnectionString($"Default")
           ?? throw new InvalidOperationException("ConnectionStrings__Default is not configured.");
builder.Services.AddDbContextFactory<SnapshotDb>(o =>
    o.UseNpgsql(conn, npg => npg.EnableRetryOnFailure(3, TimeSpan.FromSeconds(5), null))); // Neon may be waking up

// ---- scanning components
builder.Services.AddSingleton<ILookupClient>(_ => new LookupClient(
    new LookupClientOptions(NameServer.Cloudflare, NameServer.GooglePublicDns)
        { UseCache = false, Timeout = TimeSpan.FromSeconds(4), Retries = 1 }));

builder.Services.AddHttpClient("intel", c =>
{
    c.Timeout = TimeSpan.FromSeconds(30);
    c.DefaultRequestHeaders.UserAgent.ParseAdd(userAgent);
});

// "scan" client talks to the target: no redirects, connect-time public-IP enforcement.
builder.Services.AddHttpClient("scan", c =>
{
    c.Timeout = TimeSpan.FromSeconds(10);
    c.DefaultRequestHeaders.UserAgent.ParseAdd(userAgent);
}).ConfigurePrimaryHttpMessageHandler(() => new SocketsHttpHandler
{
    AllowAutoRedirect = false,
    MaxResponseHeadersLength = 32,
    ConnectCallback = TargetGuard.SafeConnectAsync,
    SslOptions = new SslClientAuthenticationOptions { RemoteCertificateValidationCallback = (_, _, _, _) => true }
});

builder.Services.AddSingleton<KevCatalog>();
builder.Services.AddSingleton<CveEnricher>();
builder.Services.AddScoped<RdapClient>();
builder.Services.AddScoped<IntelClient>();
builder.Services.AddScoped<SubdomainEnumerator>();
builder.Services.AddScoped<PortScanner>();
builder.Services.AddScoped<CertAnalyzer>();
builder.Services.AddScoped<Fingerprinter>();
builder.Services.AddScoped<DomainVerifier>();
builder.Services.AddScoped<TurnstileVerifier>();
builder.Services.AddScoped<ScanPipeline>();
builder.Services.AddScoped<RateLimiter>();

var host = builder.Build();

// One-time schema creation. Uses the DIRECT db connection (not the pooler), then you switch the flag off.
if (builder.Configuration.GetValue<bool>("Database:AutoCreate"))
{
    var direct = builder.Configuration.GetConnectionString("Direct") ?? conn;
    var opts = new DbContextOptionsBuilder<SnapshotDb>().UseNpgsql(direct).Options;
    await using var db = new SnapshotDb(opts);
    await db.Database.EnsureCreatedAsync();
}

host.Run();