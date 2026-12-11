// Health Test

using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Options;
using RhinoSec.Snapshot.Api.Domain;
using RhinoSec.Snapshot.Api.Functions;
using RhinoSec.Snapshot.Api.Services;
using RhinoSec.Snapshot.Api.Data;
using Xunit;

public class ApiFunctionsTests
{
    [Fact]
    public void Health_Returns_Ok()
    {
        var api = new ApiFunctions(
            null!,
            null!,
            null!,
            null!,
            Options.Create(new ScanOptions()));

        var req = new DefaultHttpContext().Request;

        var result = api.Health(req);

        var content = Assert.IsType<ContentResult>(result);

        Assert.Equal(200, content.StatusCode);
        Assert.Contains("\"status\":\"ok\"", content.Content);
    }
    
    // ListTargets without visitor id

    [Fact]
    public async Task ListTargets_Returns_401_When_Visitor_Header_Missing()
    {
        var api = new ApiFunctions(
            null!,
            null!,
            null!,
            null!,
            Options.Create(new ScanOptions()));

        var req = new DefaultHttpContext().Request;

        var result = await api.ListTargets(
            req,
            CancellationToken.None);

        var content = Assert.IsType<ContentResult>(result);

        Assert.Equal(401, content.StatusCode);

        Assert.Contains(
            "Missing visitor id",
            content.Content);
    }
    
    // CreateTarget without visitor
    
    [Fact]
    public async Task CreateTarget_Returns_401_When_Visitor_Header_Missing()
    {
        var api = new ApiFunctions(
            null!,
            null!,
            null!,
            null!,
            Options.Create(new ScanOptions()));

        var ctx = new DefaultHttpContext();

        var json =
            """
            { "domain": "example.com" }
            """;

        ctx.Request.Body = new MemoryStream(
            System.Text.Encoding.UTF8.GetBytes(json));

        var result =
            await api.CreateTarget(
                ctx.Request,
                CancellationToken.None);

        var content =
            Assert.IsType<ContentResult>(result);

        Assert.Equal(401, content.StatusCode);
    }
    
    // GetSnapshot without visitor
    [Fact]
    public async Task GetSnapshot_Returns_401_When_Visitor_Header_Missing()
    {
        var api = new ApiFunctions(
            null!,
            null!,
            null!,
            null!,
            Options.Create(new ScanOptions()));

        var req = new DefaultHttpContext().Request;

        var result = await api.GetSnapshot(
            req,
            Guid.NewGuid(),
            CancellationToken.None);

        var content = Assert.IsType<ContentResult>(result);

        Assert.Equal(401, content.StatusCode);
    }
    
    // StartSnapshot without visitor
    
    [Fact]
    public async Task StartSnapshot_Returns_401_When_Visitor_Header_Missing()
    {
        var api = new ApiFunctions(
            null!,
            null!,
            null!,
            null!,
            Options.Create(new ScanOptions()));

        var req = new DefaultHttpContext().Request;

        var result = await api.StartSnapshot(
            req,
            Guid.NewGuid(),
            CancellationToken.None);

        var content =
            Assert.IsType<ContentResult>(
                result.Result);

        Assert.Equal(401, content.StatusCode);
    }
    
}
