using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using RhinoSec.Snapshot.Api.Data;
using Microsoft.EntityFrameworkCore;
using RhinoSec.Snapshot.Api.Data;
using RhinoSec.Snapshot.Api.Services;
using Xunit;

public class TestDbFactory : IDbContextFactory<SnapshotDb>
{
    private readonly DbContextOptions<SnapshotDb> _options;

    public TestDbFactory(DbContextOptions<SnapshotDb> options)
    {
        _options = options;
    }

    public SnapshotDb CreateDbContext()
    {
        return new SnapshotDb(_options);
    }

    public Task<SnapshotDb> CreateDbContextAsync(
        CancellationToken cancellationToken = default)
    {
        return Task.FromResult(new SnapshotDb(_options));
    }
}

public class RateLimiterTests
{
    [Fact]
    public async Task Allows_Request_Under_Limit()
    {
        var options =
            new DbContextOptionsBuilder<SnapshotDb>()
                .UseInMemoryDatabase(Guid.NewGuid().ToString())
                .Options;

        var limiter =
            new RateLimiter(new TestDbFactory(options));

        var result =
            await limiter.TryAcquireAsync(
                "test",
                "user1",
                5,
                TimeSpan.FromHours(1),
                CancellationToken.None);

        Assert.True(result);
    }

    [Fact]
    public async Task Blocks_Request_Over_Limit()
    {
        var options =
            new DbContextOptionsBuilder<SnapshotDb>()
                .UseInMemoryDatabase(Guid.NewGuid().ToString())
                .Options;

        var limiter =
            new RateLimiter(new TestDbFactory(options));

        await limiter.TryAcquireAsync(
            "test",
            "user1",
            1,
            TimeSpan.FromHours(1),
            CancellationToken.None);

        var result =
            await limiter.TryAcquireAsync(
                "test",
                "user1",
                1,
                TimeSpan.FromHours(1),
                CancellationToken.None);

        Assert.False(result);
    }
}