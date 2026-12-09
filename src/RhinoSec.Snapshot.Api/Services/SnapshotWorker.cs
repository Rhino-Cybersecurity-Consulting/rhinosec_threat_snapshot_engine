using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using RhinoSec.Snapshot.Api.Data;
using RhinoSec.Snapshot.Api.Domain;

namespace RhinoSec.Snapshot.Api.Services;

/// <summary>
/// Database-backed queue: workers atomically claim Queued rows, so multiple replicas are safe.
/// A scan interrupted by shutdown is returned to the queue; a worker that dies silently is reaped as Failed.
/// </summary>
public class SnapshotWorker(IServiceProvider sp, IOptions<ScanOptions> options, ILogger<SnapshotWorker> log) : BackgroundService
{
    static readonly TimeSpan StaleAfter = TimeSpan.FromMinutes(10);

    protected override Task ExecuteAsync(CancellationToken stopping) =>
        Task.WhenAll(Enumerable.Range(0, Math.Max(1, options.Value.WorkerCount)).Select(_ => LoopAsync(stopping)));

    async Task LoopAsync(CancellationToken stopping)
    {
        while (!stopping.IsCancellationRequested)
        {
            try
            {
                var id = await ClaimAsync(stopping);
                if (id is null) { await Task.Delay(TimeSpan.FromSeconds(3), stopping); continue; }
                await ProcessAsync(id.Value, stopping);
            }
            catch (OperationCanceledException) when (stopping.IsCancellationRequested) { break; }
            catch (Exception ex)
            {
                log.LogError(ex, "Worker loop error");
                try { await Task.Delay(TimeSpan.FromSeconds(5), stopping); } catch (OperationCanceledException) { break; }
            }
        }
    }

    async Task<Guid?> ClaimAsync(CancellationToken ct)
    {
        using var scope = sp.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<SnapshotDb>();

        var cutoff = DateTime.UtcNow - StaleAfter;
        await db.Snapshots.Where(s => s.Status == ScanStatus.Running && s.HeartbeatAt < cutoff)
            .ExecuteUpdateAsync(u => u.SetProperty(s => s.Status, ScanStatus.Failed)
                                      .SetProperty(s => s.Error, "Scan worker stopped responding.")
                                      .SetProperty(s => s.CompletedAt, DateTime.UtcNow), ct);

        var id = await db.Snapshots.Where(s => s.Status == ScanStatus.Queued)
            .OrderBy(s => s.CreatedAt).Select(s => (Guid?)s.Id).FirstOrDefaultAsync(ct);
        if (id is null) return null;

        var claimed = await db.Snapshots.Where(s => s.Id == id && s.Status == ScanStatus.Queued)
            .ExecuteUpdateAsync(u => u.SetProperty(s => s.Status, ScanStatus.Running)
                                      .SetProperty(s => s.StartedAt, DateTime.UtcNow)
                                      .SetProperty(s => s.HeartbeatAt, DateTime.UtcNow), ct);
        return claimed == 1 ? id : null;
    }

    async Task ProcessAsync(Guid id, CancellationToken stopping)
    {
        using var scope = sp.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<SnapshotDb>();
        var pipeline = scope.ServiceProvider.GetRequiredService<ScanPipeline>();

        var snap = await db.Snapshots.FirstAsync(s => s.Id == id, stopping);
        var target = await db.Targets.FirstAsync(t => t.Id == snap.TargetId, stopping);

        using var cts = CancellationTokenSource.CreateLinkedTokenSource(stopping);
        cts.CancelAfter(TimeSpan.FromMinutes(options.Value.ScanTimeoutMinutes));

        try
        {
            if (snap.Mode == ScanMode.Active && !(target.Verified && snap.AuthorizationConfirmed))
                throw new InvalidOperationException("Active scan requested without verified ownership and confirmation.");

            var result = await pipeline.RunAsync(target.Domain, snap.Mode, async stage =>
            {
                snap.Stage = stage;
                snap.HeartbeatAt = DateTime.UtcNow;
                await db.SaveChangesAsync(CancellationToken.None);
            }, cts.Token);

            var prev = await db.Snapshots
                .Where(s => s.TargetId == target.Id && s.Status == ScanStatus.Completed && s.Id != snap.Id)
                .OrderByDescending(s => s.CreatedAt).FirstOrDefaultAsync(CancellationToken.None);

            if (prev?.ResultJson is not null &&
                JsonSerializer.Deserialize<SnapshotResult>(prev.ResultJson, Json.Options) is { } prevResult)
                snap.DiffJson = JsonSerializer.Serialize(DiffEngine.Compute(result, prevResult, prev.Id), Json.Options);

            snap.ResultJson = JsonSerializer.Serialize(result, Json.Options);
            snap.RiskScore = result.RiskScore;
            snap.Status = ScanStatus.Completed;
            snap.Stage = null;
            snap.CompletedAt = DateTime.UtcNow;
            await db.SaveChangesAsync(CancellationToken.None);
        }
        catch (OperationCanceledException) when (stopping.IsCancellationRequested)
        {
            snap.Status = ScanStatus.Queued; // host is shutting down: let another instance pick it up
            snap.Stage = null;
            await db.SaveChangesAsync(CancellationToken.None);
        }
        catch (OperationCanceledException)
        {
            await FailAsync(db, snap, "Scan timed out.");
        }
        catch (Exception ex)
        {
            log.LogError(ex, "Scan {SnapshotId} failed", id);
            await FailAsync(db, snap, "Scan failed unexpectedly.");
        }
    }

    static async Task FailAsync(SnapshotDb db, ScanSnapshot snap, string message)
    {
        snap.Status = ScanStatus.Failed;
        snap.Error = message;
        snap.Stage = null;
        snap.CompletedAt = DateTime.UtcNow;
        await db.SaveChangesAsync(CancellationToken.None);
    }
}
