using System.Security.Cryptography;
using DnsClient;
using RhinoSec.Snapshot.Api.Domain;

namespace RhinoSec.Snapshot.Api.Services;

/// <summary>Proof of control: the user publishes a TXT record containing a per-target token.</summary>
public class DomainVerifier(ILookupClient dns)
{
    public static string RecordName(string domain) => $"_rhinosec-challenge.{domain}";

    public static string NewToken() => "rhinosec-verify-" + Convert.ToHexString(RandomNumberGenerator.GetBytes(16)).ToLowerInvariant();

    public async Task<bool> VerifyAsync(Target target, CancellationToken ct)
    {
        try
        {
            var result = await dns.QueryAsync(RecordName(target.Domain), QueryType.TXT, cancellationToken: ct);
            return result.Answers.TxtRecords()
                .Any(r => r.Text.Any(s => string.Equals(s.Trim(), target.VerificationToken, StringComparison.Ordinal)));
        }
        catch (Exception) when (!ct.IsCancellationRequested)
        {
            return false;
        }
    }
}
    // {
    //     var result = await dns.QueryAsync(RecordName(target.Domain), QueryType.TXT, cancellationToken: ct);
    //     return result.Answers.TxtRecords()
    //         .Any(r => r.Text.Any(s => string.Equals(s.Trim(), target.VerificationToken, StringComparison.Ordinal)));
    // }
