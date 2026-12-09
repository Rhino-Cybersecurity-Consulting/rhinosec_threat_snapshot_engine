namespace RhinoSec.Snapshot.Api.Domain;

public class ScanOptions
{
    public int MaxAssets { get; set; } = 300;
    public int PortConcurrency { get; set; } = 200;
    public int ConnectTimeoutMs { get; set; } = 3000;
    public int DnsConcurrency { get; set; } = 50;
    public int ProbeConcurrency { get; set; } = 20;
    public int MaxScansPerHour { get; set; } = 5;
    public int MaxTargetsPerUser { get; set; } = 10;
    public int WorkerCount { get; set; } = 2;
    public int ScanTimeoutMinutes { get; set; } = 15;
    public int MaxIntelIps { get; set; } = 100;
    public bool BruteForce { get; set; } = true;
    public int MaxCveEnrichment { get; set; } = 20;

    // Kept in code (not appsettings) because .NET config binding appends to default arrays instead of replacing them.
    public int[] Ports { get; set; } =
    [
        21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 465, 587, 993, 995,
        1433, 1521, 2375, 3306, 3389, 5432, 5900, 6379, 8000, 8080, 8443, 8888, 9200, 11211, 27017
    ];
}

public class ThirdPartyOptions
{
    public string? ShodanApiKey { get; set; }
    public string? CensysApiId { get; set; }
    public string? CensysApiSecret { get; set; }
    public string? NvdApiKey { get; set; }
}
