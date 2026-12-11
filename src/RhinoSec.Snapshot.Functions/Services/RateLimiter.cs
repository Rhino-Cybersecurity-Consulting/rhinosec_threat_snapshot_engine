using Microsoft.EntityFrameworkCore;
using RhinoSec.Snapshot.Api.Data;

namespace RhinoSec.Snapshot.Api.Services;

/// Database-backed rate limiter (Functions has no built-in one). Fixed window per bucket and key.
public class RateLimiter(IDbContextFactory<SnapshotDb> factory)
{
    public async Task<bool> TryAcquireAsync(string bucket, string key, int limit, TimeSpan window, CancellationToken ct)
    {
        await using var db = await factory.CreateDbContextAsync(ct);
        var since = DateTime.UtcNow - window;
        var used = await db.RateEvents.CountAsync(e => e.Bucket == bucket && e.Key == key && e.At > since, ct);
        if (used >= limit) return false;

        db.RateEvents.Add(new RateEvent { Bucket = bucket, Key = key });
        await db.SaveChangesAsync(ct);
        return true;
    }
}