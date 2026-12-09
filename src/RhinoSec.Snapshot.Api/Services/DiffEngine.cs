using RhinoSec.Snapshot.Api.Domain;

namespace RhinoSec.Snapshot.Api.Services;

public static class DiffEngine
{
    public static SnapshotDiff Compute(SnapshotResult cur, SnapshotResult prev, Guid prevId)
    {
        static HashSet<string> Hosts(SnapshotResult r) => r.Assets.Select(a => a.Host).ToHashSet();
        static HashSet<string> Ports(SnapshotResult r) => r.Assets.SelectMany(a => a.Ports.Select(p => $"{a.Host}:{p.Port}")).ToHashSet();
        static HashSet<string> Finds(SnapshotResult r) => r.Findings.Where(f => f.Severity >= Severity.Low).Select(f => $"[{f.Severity}] {f.Host}: {f.Title}").ToHashSet();

        // Port diffs are only meaningful when both runs actually scanned ports.
        var comparePorts = cur.Mode == ScanMode.Active && prev.Mode == ScanMode.Active;

        return new SnapshotDiff(
            prevId, prev.RiskScore, cur.RiskScore - prev.RiskScore,
            Hosts(cur).Except(Hosts(prev)).Order().ToList(),
            Hosts(prev).Except(Hosts(cur)).Order().ToList(),
            comparePorts ? Ports(cur).Except(Ports(prev)).Order().ToList() : [],
            comparePorts ? Ports(prev).Except(Ports(cur)).Order().ToList() : [],
            Finds(cur).Except(Finds(prev)).Order().ToList(),
            Finds(prev).Except(Finds(cur)).Order().ToList());
    }
}
