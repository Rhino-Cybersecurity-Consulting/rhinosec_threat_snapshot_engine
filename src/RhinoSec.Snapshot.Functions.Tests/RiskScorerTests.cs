using RhinoSec.Snapshot.Api.Domain;
using RhinoSec.Snapshot.Api.Scoring;
using Xunit;

namespace RhinoSec.Snapshot.Api.Tests;

public class RiskScorerTests
{
    [Fact]
    public void NoFindings_ScoreZero()
    {
        Assert.Equal(0, RiskScorer.Score([]));
    }

    [Fact]
    public void MoreSeriousFindings_ScoreHigher()
    {
        var one = new[] { new Finding(Severity.High, "a", "h", "d", "s") };
        var two = new[]
        {
            new Finding(Severity.High, "a", "h", "d", "s"),
            new Finding(Severity.Critical, "b", "h", "d", "s"),
        };

        Assert.True(RiskScorer.Score(two) > RiskScorer.Score(one));
    }

    [Fact]
    public void Score_NeverExceeds100()
    {
        var many = Enumerable.Range(0, 50)
            .Select<int, Finding>(i => new Finding(Severity.Critical, $"t{i}", $"h{i}", "d", "s"))
            .ToList();

        Assert.InRange(RiskScorer.Score(many), 0, 100);
    }

    [Fact]
    public void ExpiredDomain_IsReportedAsCritical()
    {
        var whois = new WhoisInfo("example.com", null, null, null, null, -5, [], []);

        var findings = RiskScorer.Evaluate(ScanMode.Passive, [], whois);

        Assert.Contains(findings, f => f.Severity == Severity.Critical
                                       && f.Title == "Domain registration has expired");
    }

    [Fact]
    public void DanglingCname_IsReportedAsPossibleTakeover()
    {
        var asset = new Asset
        {
            Host = "old.example.com",
            Cname = "bucket.example-cloud.net",
            DanglingCname = true,
            Source = "crt.sh",
        };

        var findings = RiskScorer.Evaluate(ScanMode.Passive, [asset], null);

        Assert.Contains(findings, f => f.Host == "old.example.com"
                                       && f.Severity == Severity.High
                                       && f.Title.Contains("subdomain takeover"));
    }

    [Fact]
    public void ExposedRdp_IsCriticalInActiveScan()
    {
        var asset = new Asset
        {
            Host = "vpn.example.com",
            Source = "crt.sh",
            Ports = [new PortResult(3389, "rdp", null)],
        };

        var findings = RiskScorer.Evaluate(ScanMode.Active, [asset], null);

        Assert.Contains(findings, f => f.Severity == Severity.Critical && f.Title.Contains("(3389/tcp)"));
    }
}