using System.Text.Json;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Azure.Functions.Worker;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using RhinoSec.Snapshot.Api.Data;
using RhinoSec.Snapshot.Api.Domain;
using RhinoSec.Snapshot.Api.Services;

namespace RhinoSec.Snapshot.Api.Functions;

public record CreateTargetRequest(string Domain);
public record StartScanRequest(ScanMode Mode = ScanMode.Passive, bool AuthorizationConfirmed = false, string? TurnstileToken = null);
public record VerificationDto(string RecordType, string Name, string Value);
public record TargetDto(Guid Id, string Domain, bool Verified, DateTime CreatedAt, VerificationDto? Verification);
public record SnapshotSummaryDto(Guid Id, ScanMode Mode, ScanStatus Status, string? Stage, DateTime CreatedAt, DateTime? CompletedAt, int RiskScore, string? Error);

/// Return type for StartSnapshot: the HTTP response plus an optional queue message.
public class StartScanOutput
{
    [QueueOutput("scan-requests")]
    public string? QueueMessage { get; set; }

    [HttpResult]
    public IActionResult Result { get; set; } = default!;
}

public class ApiFunctions(
    IDbContextFactory<SnapshotDb> dbf, DomainVerifier verifier, TurnstileVerifier turnstile,
    RateLimiter limiter, IOptions<ScanOptions> options)
{
    const string Base = "v1/attack-surface";
    static readonly TimeSpan Hour = TimeSpan.FromHours(1);

    // ----- helpers
    static IActionResult Reply(object body, int status = StatusCodes.Status200OK) => new ContentResult
    {
        Content = JsonSerializer.Serialize(body, Json.Options),
        ContentType = "application/json",
        StatusCode = status,
    };

    static IActionResult Error(string message, int status) => Reply(new { error = message }, status);
    static IActionResult NoVisitor() => Error("Missing visitor id.", StatusCodes.Status401Unauthorized);

    static async Task<T?> ReadBody<T>(HttpRequest req, CancellationToken ct) where T : class
    {
        try { return await JsonSerializer.DeserializeAsync<T>(req.Body, Json.Options, ct); }
        catch (JsonException) { return null; }
    }

    static TargetDto ToDto(Target t) => new(t.Id, t.Domain, t.Verified, t.CreatedAt,
        t.Verified ? null : new VerificationDto("TXT", DomainVerifier.RecordName(t.Domain), t.VerificationToken));

    // ----- health
    [Function("Health")]
    public IActionResult Health([HttpTrigger(AuthorizationLevel.Anonymous, "get", Route = "health")] HttpRequest req) =>
        Reply(new { status = "ok" });

    [Function("HealthReady")]
    public async Task<IActionResult> HealthReady(
        [HttpTrigger(AuthorizationLevel.Anonymous, "get", Route = "health/ready")] HttpRequest req, CancellationToken ct)
    {
        await using var db = await dbf.CreateDbContextAsync(ct);
        return await db.Database.CanConnectAsync(ct) ? Reply(new { status = "ready" }) : Error("Database unavailable.", 503);
    }

    // ----- targets
    [Function("ListTargets")]
    public async Task<IActionResult> ListTargets(
        [HttpTrigger(AuthorizationLevel.Anonymous, "get", Route = Base + "/targets")] HttpRequest req, CancellationToken ct)
    {
        var owner = ClientContext.VisitorOwner(req);
        if (owner is null) return NoVisitor();

        await using var db = await dbf.CreateDbContextAsync(ct);
        var items = await db.Targets.AsNoTracking().Where(t => t.OwnerId == owner).OrderBy(t => t.Domain).ToListAsync(ct);
        return Reply(items.Select(ToDto).ToList());
    }

    [Function("CreateTarget")]
    public async Task<IActionResult> CreateTarget(
        [HttpTrigger(AuthorizationLevel.Anonymous, "post", Route = Base + "/targets")] HttpRequest req, CancellationToken ct)
    {
        var owner = ClientContext.VisitorOwner(req);
        if (owner is null) return NoVisitor();

        var body = await ReadBody<CreateTargetRequest>(req, ct);
        if (body is null) return Error("Invalid request body.", 400);
        if (!TargetGuard.TryNormalizeDomain(body.Domain, out var domain, out var error)) return Error(error!, 400);

        await using var db = await dbf.CreateDbContextAsync(ct);
        var existing = await db.Targets.FirstOrDefaultAsync(t => t.OwnerId == owner && t.Domain == domain, ct);
        if (existing is not null) return Reply(ToDto(existing));

        if (!await limiter.TryAcquireAsync("write", ClientContext.ClientIp(req), 10, Hour, ct))
            return Error("Too many requests. Please try again later.", 429);
        if (await db.Targets.CountAsync(t => t.OwnerId == owner, ct) >= options.Value.MaxTargetsPerUser)
            return Error($"Limit of {options.Value.MaxTargetsPerUser} domains reached.", 409);

        var target = new Target { OwnerId = owner, Domain = domain, VerificationToken = DomainVerifier.NewToken() };
        db.Targets.Add(target);
        await db.SaveChangesAsync(ct);
        return Reply(ToDto(target), 201);
    }

    [Function("VerifyTarget")]
    public async Task<IActionResult> VerifyTarget(
        [HttpTrigger(AuthorizationLevel.Anonymous, "post", Route = Base + "/targets/{id:guid}/verify")] HttpRequest req,
        Guid id, CancellationToken ct)
    {
        var owner = ClientContext.VisitorOwner(req);
        if (owner is null) return NoVisitor();

        await using var db = await dbf.CreateDbContextAsync(ct);
        var target = await db.Targets.FirstOrDefaultAsync(t => t.Id == id && t.OwnerId == owner, ct);
        if (target is null) return Error("Not found.", 404);

        if (!target.Verified)
        {
            if (!await limiter.TryAcquireAsync("verify", ClientContext.ClientIp(req), 30, Hour, ct))
                return Error("Too many verification attempts. Please try again later.", 429);
            if (!await verifier.VerifyAsync(target, ct))
                return Error("TXT record not found yet. DNS changes can take a few minutes to propagate.", 422);

            target.Verified = true;
            target.VerifiedAt = DateTime.UtcNow;
            await db.SaveChangesAsync(ct);
        }
        return Reply(ToDto(target));
    }

    [Function("DeleteTarget")]
    public async Task<IActionResult> DeleteTarget(
        [HttpTrigger(AuthorizationLevel.Anonymous, "delete", Route = Base + "/targets/{id:guid}")] HttpRequest req,
        Guid id, CancellationToken ct)
    {
        var owner = ClientContext.VisitorOwner(req);
        if (owner is null) return NoVisitor();

        await using var db = await dbf.CreateDbContextAsync(ct);
        var target = await db.Targets.FirstOrDefaultAsync(t => t.Id == id && t.OwnerId == owner, ct);
        if (target is null) return Error("Not found.", 404);

        await db.Snapshots.Where(s => s.TargetId == id).ExecuteDeleteAsync(ct);
        db.Targets.Remove(target);
        await db.SaveChangesAsync(ct);
        return new NoContentResult();
    }

    // ----- snapshots
    [Function("ListSnapshots")]
    public async Task<IActionResult> ListSnapshots(
        [HttpTrigger(AuthorizationLevel.Anonymous, "get", Route = Base + "/targets/{id:guid}/snapshots")] HttpRequest req,
        Guid id, CancellationToken ct)
    {
        var owner = ClientContext.VisitorOwner(req);
        if (owner is null) return NoVisitor();

        await using var db = await dbf.CreateDbContextAsync(ct);
        if (!await db.Targets.AnyAsync(t => t.Id == id && t.OwnerId == owner, ct)) return Error("Not found.", 404);

        var items = await db.Snapshots.AsNoTracking().Where(s => s.TargetId == id && s.OwnerId == owner)
            .OrderByDescending(s => s.CreatedAt).Take(50)
            .Select(s => new SnapshotSummaryDto(s.Id, s.Mode, s.Status, s.Stage, s.CreatedAt, s.CompletedAt, s.RiskScore, s.Error))
            .ToListAsync(ct);
        return Reply(items);
    }

    [Function("GetSnapshot")]
    public async Task<IActionResult> GetSnapshot(
        [HttpTrigger(AuthorizationLevel.Anonymous, "get", Route = Base + "/snapshots/{id:guid}")] HttpRequest req,
        Guid id, CancellationToken ct)
    {
        var owner = ClientContext.VisitorOwner(req);
        if (owner is null) return NoVisitor();

        await using var db = await dbf.CreateDbContextAsync(ct);
        var s = await db.Snapshots.FirstOrDefaultAsync(x => x.Id == id && x.OwnerId == owner, ct);
        if (s is null) return Error("Not found.", 404);

        // Lazy cleanup of scans that can never finish (lost worker or lost queue message).
        var now = DateTime.UtcNow;
        if ((s.Status == ScanStatus.Running && s.HeartbeatAt < now.AddMinutes(-10)) ||
            (s.Status == ScanStatus.Queued && s.CreatedAt < now.AddMinutes(-30)))
        {
            s.Status = ScanStatus.Failed;
            s.Error = "The scan did not complete. Please run it again.";
            s.Stage = null;
            s.CompletedAt = now;
            await db.SaveChangesAsync(ct);
        }

        return Reply(new
        {
            s.Id, s.TargetId, s.Mode, s.Status, s.Stage, s.CreatedAt, s.CompletedAt, s.RiskScore, s.Error,
            Result = s.ResultJson is null ? (JsonElement?)null : JsonSerializer.Deserialize<JsonElement>(s.ResultJson),
            Diff = s.DiffJson is null ? (JsonElement?)null : JsonSerializer.Deserialize<JsonElement>(s.DiffJson),
        });
    }

    [Function("StartSnapshot")]
    public async Task<StartScanOutput> StartSnapshot(
        [HttpTrigger(AuthorizationLevel.Anonymous, "post", Route = Base + "/targets/{id:guid}/snapshots")] HttpRequest req,
        Guid id, CancellationToken ct)
    {
        static StartScanOutput Fail(string message, int status) => new() { Result = Error(message, status) };

        var owner = ClientContext.VisitorOwner(req);
        if (owner is null) return new StartScanOutput { Result = NoVisitor() };

        var body = await ReadBody<StartScanRequest>(req, ct) ?? new StartScanRequest();
        var ip = ClientContext.ClientIp(req);

        await using var db = await dbf.CreateDbContextAsync(ct);
        var target = await db.Targets.FirstOrDefaultAsync(t => t.Id == id && t.OwnerId == owner, ct);
        if (target is null) return Fail("Not found.", 404);

        // Cheap guard before any outbound call (Cloudflare) or heavy query.
        if (!await limiter.TryAcquireAsync("start-attempt", ip, 30, Hour, ct))
            return Fail("Too many requests. Please try again later.", 429);

        if (!await turnstile.VerifyAsync(body.TurnstileToken, ip, ct))
            return Fail("Captcha check failed. Please try again.", 400);

        if (await db.Snapshots.CountAsync(s => s.Status == ScanStatus.Queued, ct) >= 25)
            return Fail("The service is busy. Please try again in a few minutes.", 503);

        if (body.Mode == ScanMode.Active)
        {
            if (!target.Verified)
                return Fail("Active scans require domain ownership verification.", 403);
            if (!body.AuthorizationConfirmed)
                return Fail("You must confirm you are authorized to test this domain.", 400);

            // Ownership can change, so the TXT record must still be in place for every active scan.
            if (!await verifier.VerifyAsync(target, ct))
                return Fail("We could not find the verification TXT record. Make sure it is still published, then try again.", 403);

            if (!await limiter.TryAcquireAsync("active", ip, 2, Hour, ct))
                return Fail("Active scan limit reached (2 per hour). Try again later.", 429);
        }

        if (await db.Snapshots.AnyAsync(s => s.OwnerId == owner && (s.Status == ScanStatus.Queued || s.Status == ScanStatus.Running), ct))
            return Fail("You already have a scan in progress.", 409);

        var since = DateTime.UtcNow.AddHours(-1);
        if (await db.Snapshots.CountAsync(s => s.OwnerId == owner && s.CreatedAt > since, ct) >= options.Value.MaxScansPerHour)
            return Fail("Hourly scan limit reached. Try again later.", 429);

        if (!await limiter.TryAcquireAsync("write", ip, 10, Hour, ct))
            return Fail("Too many requests. Please try again later.", 429);

        var snap = new ScanSnapshot
        {
            TargetId = target.Id, OwnerId = owner, Mode = body.Mode,
            AuthorizationConfirmed = body.Mode == ScanMode.Active && body.AuthorizationConfirmed
        };
        db.Snapshots.Add(snap);
        await db.SaveChangesAsync(ct);

        return new StartScanOutput
        {
            QueueMessage = snap.Id.ToString(),
            Result = Reply(new { id = snap.Id }, StatusCodes.Status202Accepted),
        };
    }
}

public class PreflightFunction
{
    [Function("Preflight")]
    public IActionResult Run(
        [HttpTrigger(AuthorizationLevel.Anonymous, "options", Route = "v1/{*path}")] HttpRequest req)
        => new NoContentResult();
}