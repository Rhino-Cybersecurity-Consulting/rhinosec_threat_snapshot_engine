using System.Net;
using RhinoSec.Snapshot.Api.Services;
using Xunit;

namespace RhinoSec.Snapshot.Api.Tests;

public class ScanGuardTests
{
    [Theory]
    [InlineData("example.com", "example.com")]
    [InlineData("  EXAMPLE.com  ", "example.com")]
    [InlineData("sub.example.co.uk", "sub.example.co.uk")]
    [InlineData("example.com.", "example.com")]
    public void ValidDomains_AreNormalised(string input, string expected)
    {
        Assert.True(TargetGuard.TryNormalizeDomain(input, out var domain, out var error));
        Assert.Equal(expected, domain);
        Assert.Null(error);
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("http://example.com")]
    [InlineData("example.com/path")]
    [InlineData("example.com:8080")]
    [InlineData("exa mple.com")]
    [InlineData("localhost")]
    [InlineData("10.0.0.1")]
    [InlineData("service.internal")]
    [InlineData("box.local")]
    [InlineData("nodot")]
    public void InvalidOrInternalInputs_AreRejected(string input)
    {
        Assert.False(TargetGuard.TryNormalizeDomain(input, out _, out var error));
        Assert.False(string.IsNullOrEmpty(error));
    }

    [Theory]
    [InlineData("8.8.8.8")]
    [InlineData("1.1.1.1")]
    [InlineData("2001:4860:4860::8888")]
    public void PublicAddresses_AreAllowed(string ip)
    {
        Assert.True(TargetGuard.IsPublic(IPAddress.Parse(ip)));
    }

    [Theory]
    [InlineData("127.0.0.1")]      // loopback
    [InlineData("10.0.0.1")]       // private
    [InlineData("172.16.5.4")]     // private
    [InlineData("192.168.1.1")]    // private
    [InlineData("169.254.169.254")] // cloud metadata endpoint
    [InlineData("100.64.0.1")]     // carrier-grade NAT
    [InlineData("0.0.0.0")]
    [InlineData("::1")]            // IPv6 loopback
    [InlineData("fd00::1")]        // IPv6 unique local
    public void InternalAddresses_AreBlocked(string ip)
    {
        Assert.False(TargetGuard.IsPublic(IPAddress.Parse(ip)));
    }
}