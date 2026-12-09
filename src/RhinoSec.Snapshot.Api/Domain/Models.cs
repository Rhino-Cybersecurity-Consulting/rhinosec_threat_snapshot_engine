using System.Text.Json;
using System.Text.Json.Serialization;

namespace RhinoSec.Snapshot.Api.Domain;

public enum ScanStatus { Queued, Running, Completed, Failed }
public enum ScanMode { Passive, Active }
public enum Severity { Info, Low, Medium, High, Critical }

public static class Json
{
    public static readonly JsonSerializerOptions Options = Create();

    static JsonSerializerOptions Create()
    {
        var o = new JsonSerializerOptions(JsonSerializerDefaults.Web);
        o.Converters.Add(new JsonStringEnumConverter());
        return o;
    }
}

// ---------- persisted entities ----------

public class Target
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string OwnerId { get; set; } = "";
    public string Domain { get; set; } = "";
    public string VerificationToken { get; set; } = "";
    public bool Verified { get; set; }
    public DateTime? VerifiedAt { get; set; }
    public DateTime CreatedAt { get; set; } = DateTime.UtcNow;
}

public class ScanSnapshot
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public Guid TargetId { get; set; }
    public string OwnerId { get; set; } = "";
    public ScanStatus Status { get; set; } = ScanStatus.Queued;
    public ScanMode Mode { get; set; }
    public bool AuthorizationConfirmed { get; set; }
    public string? Stage { get; set; }
    public DateTime CreatedAt { get; set; } = DateTime.UtcNow;
    public DateTime? StartedAt { get; set; }
    public DateTime? CompletedAt { get; set; }
    public DateTime? HeartbeatAt { get; set; }
    public int RiskScore { get; set; }
    public string? Error { get; set; }
    public string? ResultJson { get; set; }
    public string? DiffJson { get; set; }
}

// ---------- scan result (stored as JSON) ----------

public record PortResult(int Port, string? Service, string? Banner);

public record CertInfo(
    string Subject, string Issuer, DateTime NotBefore, DateTime NotAfter, int DaysToExpiry,
    string SignatureAlgorithm, string KeyAlgorithm, int KeySize, List<string> Sans,
    bool SelfSigned, bool ChainTrusted, bool HostnameMatches, string TlsProtocol, string Ip, int Port);

public record WebInfo(string Url, int Status, string? Title, string? Server, string? Location, List<string> MissingSecurityHeaders);

public record CveDetail(
    string Id, double? CvssScore, string? CvssVersion, string? CvssSeverity, string? CvssVector,
    List<string> Cwes, double? Epss, double? EpssPercentile, bool Kev, string? Summary);

public class IntelInfo
{
    public List<int> ObservedPorts { get; set; } = [];
    public List<string> Vulns { get; set; } = [];
    public List<string> KevVulns { get; set; } = [];
    public List<CveDetail> CveDetails { get; set; } = [];
    public List<string> Tags { get; set; } = [];
    public List<string> Cpes { get; set; } = [];
    public string? ShodanOrg { get; set; }
    public string? ShodanOs { get; set; }
    public List<string> CensysServices { get; set; } = [];
    public List<string> Sources { get; set; } = [];
}

public class Asset
{
    public string Host { get; set; } = "";
    public List<string> Ips { get; set; } = [];
    public string? Cname { get; set; }
    public string Source { get; set; } = "";
    public bool DanglingCname { get; set; }
    public List<PortResult> Ports { get; set; } = [];
    public CertInfo? Certificate { get; set; }
    public WebInfo? Web { get; set; }
    public List<string> Fingerprints { get; set; } = [];
    public IntelInfo? Intel { get; set; }
    public int Risk { get; set; }
}

public record Finding(Severity Severity, string Title, string? Host, string Detail, string Source, List<string>? Cwe = null);

public record WhoisInfo(
    string QueriedDomain, string? Registrar, DateTime? Created, DateTime? Expires, DateTime? Updated,
    int? DaysToExpiry, List<string> Nameservers, List<string> Status);

public class SnapshotResult
{
    public string Domain { get; set; } = "";
    public ScanMode Mode { get; set; }
    public DateTime GeneratedAt { get; set; } = DateTime.UtcNow;
    public WhoisInfo? Whois { get; set; }
    public List<Asset> Assets { get; set; } = [];
    public List<Finding> Findings { get; set; } = [];
    public int RiskScore { get; set; }
    public Dictionary<string, int> Stats { get; set; } = [];
}

public record SnapshotDiff(
    Guid PreviousSnapshotId, int PreviousScore, int ScoreDelta,
    List<string> NewAssets, List<string> RemovedAssets,
    List<string> NewOpenPorts, List<string> ClosedPorts,
    List<string> NewFindings, List<string> ResolvedFindings);