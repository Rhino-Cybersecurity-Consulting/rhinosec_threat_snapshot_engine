using System.Net.Security;
using System.Security.Claims;
using System.Text.Json.Serialization;
using System.Threading.RateLimiting;
using DnsClient;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.EntityFrameworkCore;
using RhinoSec.Snapshot.Api;
using RhinoSec.Snapshot.Api.Data;
using RhinoSec.Snapshot.Api.Domain;
using RhinoSec.Snapshot.Api.Intel;
using RhinoSec.Snapshot.Api.Scanners;
using RhinoSec.Snapshot.Api.Services;

var builder = WebApplication.CreateBuilder(args);
var cfg = builder.Configuration;
const string UserAgent = "RhinoSec-AttackSurfaceSnapshot/1.0 (+https://www.rhinosec.sbs)";

// ---- options & data
builder.Services.Configure<ScanOptions>(cfg.GetSection("Scan"));
builder.Services.Configure<ThirdPartyOptions>(cfg.GetSection("ThirdParty"));
builder.Services.AddDbContext<SnapshotDb>(o => o.UseNpgsql(cfg.GetConnectionString("Default")));
builder.Services.ConfigureHttpJsonOptions(o => o.SerializerOptions.Converters.Add(new JsonStringEnumConverter()));
builder.Services.AddSingleton<CveEnricher>();
builder.Services.AddScoped<TurnstileVerifier>();

// ---- scanning components
builder.Services.AddSingleton<ILookupClient>(_ => new LookupClient(
    new LookupClientOptions(NameServer.Cloudflare, NameServer.GooglePublicDns)
    { UseCache = false, Timeout = TimeSpan.FromSeconds(4), Retries = 1 }));

builder.Services.AddHttpClient("intel", c =>
{
    c.Timeout = TimeSpan.FromSeconds(30);
    c.DefaultRequestHeaders.UserAgent.ParseAdd(UserAgent);
});

// "scan" client talks to the target: no redirects, connect-time public-IP enforcement.
builder.Services.AddHttpClient("scan", c =>
{
    c.Timeout = TimeSpan.FromSeconds(10);
    c.DefaultRequestHeaders.UserAgent.ParseAdd(UserAgent);
}).ConfigurePrimaryHttpMessageHandler(() => new SocketsHttpHandler
{
    AllowAutoRedirect = false,
    MaxResponseHeadersLength = 32,
    ConnectCallback = TargetGuard.SafeConnectAsync,
    SslOptions = new SslClientAuthenticationOptions { RemoteCertificateValidationCallback = (_, _, _, _) => true }
});

builder.Services.AddSingleton<KevCatalog>();
builder.Services.AddScoped<RdapClient>();
builder.Services.AddScoped<IntelClient>();
builder.Services.AddScoped<SubdomainEnumerator>();
builder.Services.AddScoped<PortScanner>();
builder.Services.AddScoped<CertAnalyzer>();
builder.Services.AddScoped<Fingerprinter>();
builder.Services.AddScoped<DomainVerifier>();
builder.Services.AddScoped<ScanPipeline>();
builder.Services.AddHostedService<SnapshotWorker>();

// ---- auth (Entra ID or any OIDC provider issuing JWTs)
var devBypass = builder.Environment.IsDevelopment() && cfg.GetValue<bool>("Auth:DevBypass");
var authConfigured = !string.IsNullOrWhiteSpace(cfg["Auth:Authority"]);

var authBuilder = builder.Services.AddAuthentication(o =>
{
    if (authConfigured) o.DefaultScheme = JwtBearerDefaults.AuthenticationScheme;
});
if (authConfigured)
    authBuilder.AddJwtBearer(JwtBearerDefaults.AuthenticationScheme, o =>
    {
        o.Authority = cfg["Auth:Authority"];
        o.Audience = cfg["Auth:Audience"];
        o.MapInboundClaims = false;
    });
builder.Services.AddAuthorization();

// ---- CORS, rate limiting, proxy headers
var origins = cfg.GetSection("Cors:Origins").Get<string[]>() ?? [];
builder.Services.AddCors(o => o.AddDefaultPolicy(p => p.WithOrigins(origins).AllowAnyHeader().AllowAnyMethod()));
// Visitors are limited by IP (their visitor id is client-generated, so it can't be trusted for limits).
static string ClientKey(HttpContext ctx) =>
    ctx.User.FindFirstValue("anon") is not null
        ? "ip:" + ctx.Connection.RemoteIpAddress
        : ctx.User.FindFirstValue("oid") ?? ctx.User.FindFirstValue("sub") ?? "ip:" + ctx.Connection.RemoteIpAddress;

builder.Services.AddRateLimiter(o =>
{
    o.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
    o.AddPolicy("api", ctx => RateLimitPartition.GetFixedWindowLimiter(ClientKey(ctx),
        _ => new FixedWindowRateLimiterOptions { PermitLimit = 120, Window = TimeSpan.FromMinutes(1) }));
    o.AddPolicy("verify", ctx => RateLimitPartition.GetFixedWindowLimiter("v:" + ClientKey(ctx),
        _=> new FixedWindowRateLimiterOptions {PermitLimit = 30, Window = TimeSpan.FromHours(1) }));
    o.AddPolicy("write", ctx => RateLimitPartition.GetFixedWindowLimiter("w:" + ClientKey(ctx),
        _ => new FixedWindowRateLimiterOptions
        {
            PermitLimit = ctx.User.FindFirstValue("anon") is not null ? 10 : 60,
            Window = TimeSpan.FromHours(1)
        }));
});

builder.Services.Configure<ForwardedHeadersOptions>(o =>
{
    // Runs behind Azure Container Apps ingress, which terminates TLS.
    o.ForwardedHeaders = ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedProto;
    o.KnownIPNetworks.Clear();
    o.KnownProxies.Clear();
});

var app = builder.Build();

// ---- database
if (cfg.GetValue("Database:AutoMigrate", true))
{
    using var scope = app.Services.CreateScope();
    var db = scope.ServiceProvider.GetRequiredService<SnapshotDb>();
    if (db.Database.GetMigrations().Any()) await db.Database.MigrateAsync();
    else await db.Database.EnsureCreatedAsync(); // until you add EF migrations (see README)
}

// ---- pipeline
app.UseForwardedHeaders();
if (!app.Environment.IsDevelopment()) app.UseHsts();
app.UseCors();
app.UseAuthentication();

if (devBypass)
    app.Use(async (ctx, next) =>
{
    if (ctx.Request.Path.StartsWithSegments("/api/v1/attack-surface") && ctx.User.Identity?.IsAuthenticated != true)
    {
        if (Guid.TryParse(ctx.Request.Headers["X-Visitor-Id"].FirstOrDefault(), out var visitorId))
            ctx.User = new ClaimsPrincipal(new ClaimsIdentity(
                [new Claim("sub", $"anon-{visitorId:N}"), new Claim("anon", "true")], "Visitor"));
        else if (devBypass)
            ctx.User = new ClaimsPrincipal(new ClaimsIdentity([new Claim("sub", "dev-user")], "DevBypass"));
        else
        {
            ctx.Response.StatusCode = StatusCodes.Status401Unauthorized;
            await ctx.Response.WriteAsJsonAsync(new { error = "Missing or invalid credentials." });
            return;
        }
    }
    await next();
});

app.UseRateLimiter();
app.UseAuthorization();

Endpoints.Map(app);
app.Run();
