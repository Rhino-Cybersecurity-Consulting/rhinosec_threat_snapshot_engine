using Microsoft.AspNetCore.Http;
using RhinoSec.Snapshot.Api.Functions;
using Xunit;

public class ClientContextTests
{
    [Fact]
    public void VisitorOwner_Returns_Null_When_Header_Missing()
    {
        var ctx = new DefaultHttpContext();

        var result = ClientContext.VisitorOwner(ctx.Request);

        Assert.Null(result);
    }

    [Fact]
    public void VisitorOwner_Returns_Owner_When_Guid_Header_Present()
    {
        var id = Guid.NewGuid();

        var ctx = new DefaultHttpContext();
        ctx.Request.Headers["X-Visitor-Id"] = id.ToString();

        var result = ClientContext.VisitorOwner(ctx.Request);

        Assert.Equal($"anon-{id:N}", result);
    }

    [Fact]
    public void ClientIp_Returns_Last_XForwardedFor_Value()
    {
        var ctx = new DefaultHttpContext();

        ctx.Request.Headers["X-Forwarded-For"] =
            "1.1.1.1, 8.8.8.8";

        var result = ClientContext.ClientIp(ctx.Request);

        Assert.Equal("8.8.8.8", result);
    }

    [Fact]
    public void ClientIp_Falls_Back_To_RemoteIp()
    {
        var ctx = new DefaultHttpContext();

        ctx.Connection.RemoteIpAddress =
            System.Net.IPAddress.Parse("8.8.4.4");

        var result = ClientContext.ClientIp(ctx.Request);

        Assert.Equal("8.8.4.4", result);
    }
}