using Microsoft.EntityFrameworkCore;
using RhinoSec.Snapshot.Api.Domain;

namespace RhinoSec.Snapshot.Api.Data;

public class RateEvent
{
    public long Id { get; set; }
    public string Bucket { get; set; } = "";
    public string Key { get; set; } = "";
    public DateTime At { get; set; } = DateTime.UtcNow;
}

public class SnapshotDb(DbContextOptions<SnapshotDb> options) : DbContext(options)
{
    public DbSet<Target> Targets => Set<Target>();
    public DbSet<ScanSnapshot> Snapshots => Set<ScanSnapshot>();
    public DbSet<RateEvent> RateEvents => Set<RateEvent>();

    protected override void OnModelCreating(ModelBuilder b)
    {
        b.Entity<Target>(e =>
        {
            e.Property(x => x.Domain).HasMaxLength(253);
            e.Property(x => x.OwnerId).HasMaxLength(128);
            e.HasIndex(x => new { x.OwnerId, x.Domain }).IsUnique();
        });

        b.Entity<ScanSnapshot>(e =>
        {
            e.Property(x => x.OwnerId).HasMaxLength(128);
            e.Property(x => x.Status).HasConversion<string>().HasMaxLength(16);
            e.Property(x => x.Mode).HasConversion<string>().HasMaxLength(16);
            e.Property(x => x.ResultJson).HasColumnType("jsonb");
            e.Property(x => x.DiffJson).HasColumnType("jsonb");
            e.HasIndex(x => new { x.TargetId, x.CreatedAt });
            e.HasIndex(x => new { x.OwnerId, x.CreatedAt });
            e.HasIndex(x => x.Status);
        });

        b.Entity<RateEvent>(e =>
        {
            e.Property(x => x.Bucket).HasMaxLength(32);
            e.Property(x => x.Key).HasMaxLength(64);
            e.HasIndex(x => new { x.Bucket, x.Key, x.At });
        });
    }
}