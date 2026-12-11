using Microsoft.EntityFrameworkCore;
using RhinoSec.Snapshot.Api.Data;
using RhinoSec.Snapshot.Api.Domain;
using Xunit;

public class SnapshotDbTests
{
    [Fact]
    public async Task Can_Save_Target()
    {
        var options =
            new DbContextOptionsBuilder<SnapshotDb>()
                .UseInMemoryDatabase(Guid.NewGuid().ToString())
                .Options;

        await using var db = new SnapshotDb(options);

        db.Targets.Add(new Target
        {
            Domain = "example.com",
            OwnerId = "owner"
        });

        await db.SaveChangesAsync();

        Assert.Equal(
            1,
            await db.Targets.CountAsync());
    }

    [Fact]
    public async Task Can_Save_Snapshot()
    {
        var options =
            new DbContextOptionsBuilder<SnapshotDb>()
                .UseInMemoryDatabase(Guid.NewGuid().ToString())
                .Options;

        await using var db = new SnapshotDb(options);

        db.Snapshots.Add(new ScanSnapshot
        {
            OwnerId = "owner"
        });

        await db.SaveChangesAsync();

        Assert.Single(db.Snapshots);
    }
}