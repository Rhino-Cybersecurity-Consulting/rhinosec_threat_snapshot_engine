using Microsoft.Azure.Functions.Worker;
using Microsoft.EntityFrameworkCore;
using RhinoSec.Snapshot.Api.Data;

namespace RhinoSec.Snapshot.Api.Functions;

public class MaintenanceFunctions(IDbContextFactory<SnapshotDb> dbf, ILogger<MaintenanceFunctions> log)
{
    const int RetentionDays = 30;

    /// Daily at 03:30 UTC: drop old rate-limit rows, old snapshots, and domains with no recent scans.
    [Function("Cleanup")]
    public async Task Cleanup([TimerTrigger("0 30 3 * * *")] TimerInfo timer, CancellationToken ct)
    {
        await using var db = await dbf.CreateDbContextAsync(ct);

        var rate = await db.RateEvents.Where(e => e.At < DateTime.UtcNow.AddDays(-2)).ExecuteDeleteAsync(ct);

        var cutoff = DateTime.UtcNow.AddDays(-RetentionDays);
        var snaps = await db.Snapshots.Where(s => s.CreatedAt < cutoff).ExecuteDeleteAsync(ct);
        var targets = await db.Targets
            .Where(t => t.CreatedAt < cutoff && !db.Snapshots.Any(s => s.TargetId == t.Id))
            .ExecuteDeleteAsync(ct);

        log.LogInformation("Cleanup removed {Rate} rate rows, {Snaps} snapshots, {Targets} domains", rate, snaps, targets);
    }
}