using RhinoSec.Snapshot.Api.Services;
using Xunit;

public class DomainVerifierTests
{
    [Fact]
    public void RecordName_Builds_Correct_Name()
    {
        var result =
            DomainVerifier.RecordName("example.com");

        Assert.Equal(
            "_rhinosec-challenge.example.com",
            result);
    }

    [Fact]
    public void NewToken_Has_Expected_Prefix()
    {
        var token = DomainVerifier.NewToken();

        Assert.StartsWith(
            "rhinosec-verify-",
            token);
    }

    [Fact]
    public void NewToken_Is_Unique()
    {
        var a = DomainVerifier.NewToken();
        var b = DomainVerifier.NewToken();

        Assert.NotEqual(a, b);
    }
}