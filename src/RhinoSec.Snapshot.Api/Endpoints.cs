using System.Security.Claims;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using RhinoSec.Snapshot.Api.Data;
using RhinoSec.Snapshot.Api.Domain;
using RhinoSec.Snapshot.Api.Services;

namespace RhinoSec.Snapshot.Api;

public record CreateTargetRequest(string Domain);
// public record StartScanRequest(ScanMode Mode = ScanMode.Passive, bool AuthorizationConfirmed = false);
public record StartScanRequest(ScanMode Mode = ScanMode.Passive, bool AuthorizationConfirmed = false, string? TurnstileToken = null);
public record VerificationDto(string RecordType, string Name, string Value);
public record TargetDto(Guid Id, string Domain, bool Verified, DateTime CreatedAt, VerificationDto? Verification);
public record SnapshotSummaryDto(Guid Id, ScanMode Mode, ScanStatus Status, string? Stage, DateTime CreatedAt, DateTime? CompletedAt, int RiskScore, string? Error);

public static class Endpoints
{
    public static void Map(WebApplication app)
    {
        var g = app.MapGroup("/api/v1/attack-surface").RequireAuthorization().RequireRateLimiting("api");

        g.MapGet("/targets", ListTargets);
        g.MapPost("/targets", CreateTarget).RequireRateLimiting("write");
        g.MapPost("/targets/{id:guid}/verify", VerifyTarget).RequireRateLimiting("verify");
        // g.MapPost("/targets/{id:guid}/verify", VerifyTarget).RequireRateLimiting("write");
        g.MapDelete("/targets/{id:guid}", DeleteTarget).RequireRateLimiting("write");
        g.MapGet("/targets/{id:guid}/snapshots", ListSnapshots);
        g.MapPost("/targets/{id:guid}/snapshots", StartSnapshot).RequireRateLimiting("write");
        g.MapGet("/snapshots/{id:guid}", GetSnapshot);

        app.MapGet("/health", () => Results.Ok(new { status = "ok" })).AllowAnonymous();
        app.MapGet("/health/ready", async (SnapshotDb db, CancellationToken ct) =>
            await db.Database.CanConnectAsync(ct) ? Results.Ok(new { status = "ready" }) : Results.StatusCode(503)).AllowAnonymous();
    }
    static string Owner(ClaimsPrincipal u) =>
        u.FindFirstValue("oid") ?? u.FindFirstValue("sub") ?? u.FindFirstValue(ClaimTypes.NameIdentifier)
        ?? throw new UnauthorizedAccessException("No subject claim in token.");

    static bool IsVisitor(ClaimsPrincipal u) => u.HasClaim(c => c.Type == "anon");    static TargetDto ToDto(Target t) => new(t.Id, t.Domain, t.Verified, t.CreatedAt,
        t.Verified ? null : new VerificationDto("TXT", DomainVerifier.RecordName(t.Domain), t.VerificationToken));

    static async Task<IResult> ListTargets(ClaimsPrincipal user, SnapshotDb db, CancellationToken ct)
    {
        var owner = Owner(user);
        var items = await db.Targets.Where(t => t.OwnerId == owner).OrderBy(t => t.Domain).ToListAsync(ct);
        return Results.Ok(items.Select(ToDto));
    }

    static async Task<IResult> CreateTarget(CreateTargetRequest req, ClaimsPrincipal user, SnapshotDb db,
        IOptions<ScanOptions> opt, CancellationToken ct)
    {
        if (!TargetGuard.TryNormalizeDomain(req.Domain, out var domain, out var error))
            return Results.BadRequest(new { error });

        var owner = Owner(user);
        var existing = await db.Targets.FirstOrDefaultAsync(t => t.OwnerId == owner && t.Domain == domain, ct);
        if (existing is not null) return Results.Ok(ToDto(existing));
        if (await db.Targets.CountAsync(t => t.OwnerId == owner, ct) >= opt.Value.MaxTargetsPerUser)
            return Results.Conflict(new { error = $"Limit of {opt.Value.MaxTargetsPerUser} domains reached." });

        var target = new Target { OwnerId = owner, Domain = domain, VerificationToken = DomainVerifier.NewToken() };
        db.Targets.Add(target);
        await db.SaveChangesAsync(ct);
        return Results.Created($"/api/v1/attack-surface/targets/{target.Id}", ToDto(target));
    }

    static async Task<IResult> VerifyTarget(Guid id, ClaimsPrincipal user, SnapshotDb db, DomainVerifier verifier, CancellationToken ct)
    {
        // if (IsVisitor(user)) return Results.Json(new { error = "Sign in to verify domains." }, statusCode: StatusCodes.Status403Forbidden);
        var owner = Owner(user);
        var target = await db.Targets.FirstOrDefaultAsync(t => t.Id == id && t.OwnerId == owner, ct);
        if (target is null) return Results.NotFound();

        if (!target.Verified)
        {
            if (!await verifier.VerifyAsync(target, ct))
                return Results.UnprocessableEntity(new { error = "TXT record not found yet. DNS changes can take a few minutes to propagate." });
            target.Verified = true;
            target.VerifiedAt = DateTime.UtcNow;
            await db.SaveChangesAsync(ct);
        }
        return Results.Ok(ToDto(target));
    }

    static async Task<IResult> DeleteTarget(Guid id, ClaimsPrincipal user, SnapshotDb db, CancellationToken ct)
    {
        var owner = Owner(user);
        var target = await db.Targets.FirstOrDefaultAsync(t => t.Id == id && t.OwnerId == owner, ct);
        if (target is null) return Results.NotFound();

        await db.Snapshots.Where(s => s.TargetId == id).ExecuteDeleteAsync(ct);
        db.Targets.Remove(target);
        await db.SaveChangesAsync(ct);
        return Results.NoContent();
    }

    static async Task<IResult> ListSnapshots(Guid id, ClaimsPrincipal user, SnapshotDb db, CancellationToken ct)
    {
        var owner = Owner(user);
        if (!await db.Targets.AnyAsync(t => t.Id == id && t.OwnerId == owner, ct)) return Results.NotFound();

        var items = await db.Snapshots.Where(s => s.TargetId == id && s.OwnerId == owner)
            .OrderByDescending(s => s.CreatedAt).Take(50)
            .Select(s => new SnapshotSummaryDto(s.Id, s.Mode, s.Status, s.Stage, s.CreatedAt, s.CompletedAt, s.RiskScore, s.Error))
            .ToListAsync(ct);
        return Results.Ok(items);
    }

    static async Task<IResult> StartSnapshot(Guid id, StartScanRequest req, ClaimsPrincipal user, HttpContext http,
    SnapshotDb db, DomainVerifier verifier, TurnstileVerifier turnstile, IOptions<ScanOptions> opt, CancellationToken ct)
{
    var owner = Owner(user);
    var target = await db.Targets.FirstOrDefaultAsync(t => t.Id == id && t.OwnerId == owner, ct);
    if (target is null) return Results.NotFound();

    // Require Turnstile only for passive scans by visitors.
if (IsVisitor(user) && req.Mode == ScanMode.Passive)
{
    if (!await turnstile.VerifyAsync(
        req.TurnstileToken,
        http.Connection.RemoteIpAddress?.ToString(),
        ct))
    {
        return Results.BadRequest(new
        {
            error = "Captcha check failed. Please try again."
        });
    }
}

        // Keep the global queue protection for all visitor scans.
        if (IsVisitor(user))
        {
            if (await db.Snapshots.CountAsync(
                s => s.Status == ScanStatus.Queued, ct) >= 25)
            {
                return Results.Json(
                    new
                    {
                        error = "The service is busy. Please try again in a few minutes."
                    },
                    statusCode: StatusCodes.Status503ServiceUnavailable);
            }
        }

    var since = DateTime.UtcNow.AddHours(-1);

    if (req.Mode == ScanMode.Active)
    {
        if (!target.Verified)
            return Results.Json(new { error = "Active scans require domain ownership verification." }, statusCode: StatusCodes.Status403Forbidden);
        if (!req.AuthorizationConfirmed)
            return Results.BadRequest(new { error = "You must confirm you are authorized to test this domain." });

        // Ownership can change, so the TXT record must still be in place for every active scan.
        if (!await verifier.VerifyAsync(target, ct))
            return Results.Json(new { error = "We could not find the verification TXT record. Make sure it is still published, then try again." },
                statusCode: StatusCodes.Status403Forbidden);

        if (IsVisitor(user) &&
            await db.Snapshots.CountAsync(s => s.OwnerId == owner && s.Mode == ScanMode.Active && s.CreatedAt > since, ct) >= 2)
            return Results.Json(new { error = "Active scan limit reached (2 per hour). Try again later." },
                statusCode: StatusCodes.Status429TooManyRequests);
    }

    if (await db.Snapshots.AnyAsync(s => s.OwnerId == owner && (s.Status == ScanStatus.Queued || s.Status == ScanStatus.Running), ct))
        return Results.Conflict(new { error = "You already have a scan in progress." });

    if (await db.Snapshots.CountAsync(s => s.OwnerId == owner && s.CreatedAt > since, ct) >= opt.Value.MaxScansPerHour)
        return Results.Json(new { error = "Hourly scan limit reached. Try again later." }, statusCode: StatusCodes.Status429TooManyRequests);

    var snap = new ScanSnapshot
    {
        TargetId = target.Id, OwnerId = owner, Mode = req.Mode,
        AuthorizationConfirmed = req.Mode == ScanMode.Active && req.AuthorizationConfirmed
    };
    db.Snapshots.Add(snap);
    await db.SaveChangesAsync(ct);
    return Results.Accepted($"/api/v1/attack-surface/snapshots/{snap.Id}", new { id = snap.Id });
}

    static async Task<IResult> GetSnapshot(Guid id, ClaimsPrincipal user, SnapshotDb db, CancellationToken ct)
    {
        var owner = Owner(user);
        var s = await db.Snapshots.AsNoTracking().FirstOrDefaultAsync(x => x.Id == id && x.OwnerId == owner, ct);
        if (s is null) return Results.NotFound();

        return Results.Ok(new
        {
            s.Id, s.TargetId, s.Mode, s.Status, s.Stage, s.CreatedAt, s.CompletedAt, s.RiskScore, s.Error,
            Result = s.ResultJson is null ? (JsonElement?)null : JsonSerializer.Deserialize<JsonElement>(s.ResultJson),
            Diff = s.DiffJson is null ? (JsonElement?)null : JsonSerializer.Deserialize<JsonElement>(s.DiffJson),
        });
    }
}
