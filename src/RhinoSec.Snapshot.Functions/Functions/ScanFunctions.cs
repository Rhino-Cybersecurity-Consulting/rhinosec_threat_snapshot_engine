using System.Text.Json;
using Microsoft.Azure.Functions.Worker;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using RhinoSec.Snapshot.Api.Data;
using RhinoSec.Snapshot.Api.Domain;
using RhinoSec.Snapshot.Api.Services;

namespace RhinoSec.Snapshot.Api.Functions;

/// Runs one scan per queue message. Replaces the background worker of the container version.
public class ScanFunctions(
    IDbContextFactory<SnapshotDb> dbf, ScanPipeline pipeline, IOptions<ScanOptions> options, ILogger<ScanFunctions> log)
{
    [Function("RunScan")]
    public async Task RunScan([QueueTrigger("scan-requests")] string message, CancellationToken stopping)
    {
        if (!Guid.TryParse(message?.Trim(), out var id))
        {
            log.LogWarning("RunScan: ignoring malformed queue message");
            return;
        }

        // Claim atomically. Duplicate deliveries do nothing, and a run whose heartbeat went stale can be taken over.
        int claimed;
        await using (var db = await dbf.CreateDbContextAsync(stopping))
        {
            var staleBefore = DateTime.UtcNow.AddMinutes(-3);
            claimed = await db.Snapshots
                .Where(s => s.Id == id && (s.Status == ScanStatus.Queued ||
                                           (s.Status == ScanStatus.Running && s.HeartbeatAt < staleBefore)))
                .ExecuteUpdateAsync(u => u.SetProperty(s => s.Status, ScanStatus.Running)
                                          .SetProperty(s => s.StartedAt, DateTime.UtcNow)
                                          .SetProperty(s => s.HeartbeatAt, DateTime.UtcNow), stopping);
        }
        if (claimed == 0) return;

        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(stopping);
        timeout.CancelAfter(TimeSpan.FromMinutes(options.Value.ScanTimeoutMinutes));
        using var heartbeatCts = CancellationTokenSource.CreateLinkedTokenSource(stopping);
        var heartbeat = HeartbeatLoopAsync(id, heartbeatCts.Token);

        try
        {
            await using var db = await dbf.CreateDbContextAsync(stopping);
            var snap = await db.Snapshots.AsNoTracking().FirstAsync(s => s.Id == id, stopping);
            var target = await db.Targets.AsNoTracking().FirstAsync(t => t.Id == snap.TargetId, stopping);

            if (snap.Mode == ScanMode.Active && !(target.Verified && snap.AuthorizationConfirmed))
                throw new InvalidOperationException("Active scan requested without verified ownership and confirmation.");

            var result = await pipeline.RunAsync(target.Domain, snap.Mode,
                stage => TouchAsync(id, stage, CancellationToken.None), timeout.Token);

            string? diffJson = null;
            var prev = await db.Snapshots.AsNoTracking()
                .Where(s => s.TargetId == target.Id && s.Status == ScanStatus.Completed && s.Id != id)
                .OrderByDescending(s => s.CreatedAt).FirstOrDefaultAsync(CancellationToken.None);
            if (prev?.ResultJson is not null &&
                JsonSerializer.Deserialize<SnapshotResult>(prev.ResultJson, Json.Options) is { } prevResult)
                diffJson = JsonSerializer.Serialize(DiffEngine.Compute(result, prevResult, prev.Id), Json.Options);

            var final = await db.Snapshots.FirstAsync(s => s.Id == id, CancellationToken.None);
            final.ResultJson = JsonSerializer.Serialize(result, Json.Options);
            final.DiffJson = diffJson;
            final.RiskScore = result.RiskScore;
            final.Status = ScanStatus.Completed;
            final.Stage = null;
            final.CompletedAt = DateTime.UtcNow;
            await db.SaveChangesAsync(CancellationToken.None);
        }
        catch (OperationCanceledException) when (stopping.IsCancellationRequested)
        {
            // If the host is shutting down, return the scan to the queue so the retry picks it up.
            await MarkAsync(id, ScanStatus.Queued, null);
            throw;
        }
        catch (OperationCanceledException)
        {
            await MarkAsync(id, ScanStatus.Failed, "Scan timed out.");
        }
        catch (Exception ex)
        {
            log.LogError(ex, "Scan {SnapshotId} failed", id);
            await MarkAsync(id, ScanStatus.Failed, "Scan failed unexpectedly.");
        }
        finally
        {
            heartbeatCts.Cancel();
            await heartbeat;
        }
    }

    async Task HeartbeatLoopAsync(Guid id, CancellationToken ct)
    {
        try
        {
            using var timer = new PeriodicTimer(TimeSpan.FromSeconds(30));
            while (await timer.WaitForNextTickAsync(ct)) await TouchAsync(id, null, ct);
        }
        catch (OperationCanceledException) { }
        catch (Exception ex) { log.LogWarning("Heartbeat stopped: {Type}", ex.GetType().Name); }
    }

    async Task TouchAsync(Guid id, string? stage, CancellationToken ct)
    {
        await using var db = await dbf.CreateDbContextAsync(ct);
        var q = db.Snapshots.Where(s => s.Id == id && s.Status == ScanStatus.Running);
        if (stage is null)
            await q.ExecuteUpdateAsync(u => u.SetProperty(s => s.HeartbeatAt, DateTime.UtcNow), ct);
        else
            await q.ExecuteUpdateAsync(u => u.SetProperty(s => s.HeartbeatAt, DateTime.UtcNow).SetProperty(s => s.Stage, stage), ct);
    }

    async Task MarkAsync(Guid id, ScanStatus status, string? error)
    {
        DateTime? completedAt = status == ScanStatus.Queued ? null : DateTime.UtcNow;
        await using var db = await dbf.CreateDbContextAsync(CancellationToken.None);
        await db.Snapshots.Where(s => s.Id == id)
            .ExecuteUpdateAsync(u => u.SetProperty(s => s.Status, status)
                                      .SetProperty(s => s.Error, error)
                                      .SetProperty(s => s.Stage, (string?)null)
                                      .SetProperty(s => s.CompletedAt, completedAt), CancellationToken.None);
    }
}