using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading.Channels;
using CSweet.ConnectionService.Core;
using CSweet.ConnectionService.MobileRelay;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http.Connections;
using Microsoft.AspNetCore.SignalR;
using Microsoft.AspNetCore.SignalR.Client;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

namespace CSweet.ConnectionService.Tests;

/// <summary>The mobile relay hub over real SignalR (WebSockets + MessagePack) on a test server.</summary>
public sealed class MobileRelayTests : IAsyncLifetime
{
    private const string Route = "route-1";
    private readonly ECDsa _headquartersKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    private readonly ECDsa _phoneKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    private readonly ECDsa _directoryKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    private const string Installation = "0e55d233-b3ae-4912-9383-cee90eadd254";
    private WebApplication _app = default!;
    private readonly List<HubConnection> _connections = [];

    public async Task InitializeAsync()
    {
        var builder = WebApplication.CreateBuilder(new WebApplicationOptions { EnvironmentName = "Testing" });
        builder.WebHost.UseTestServer();
        builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["MobileRelay:Enabled"] = "true",
            ["MobileRelay:AllowDirectoryRoutes"] = "true",
            ["MobileRelay:MaxFrameBytes"] = "1024",
            ["MobileRelay:Routes:0:RouteId"] = Route,
            ["MobileRelay:Routes:0:HeadquartersKey"] = Key(_headquartersKey),
            ["MobileRelay:Routes:0:InstallationId"] = Installation,
            ["MobileRelay:Routes:1:RouteId"] = "route-unbound",
            ["MobileRelay:Routes:1:HeadquartersKey"] = Key(_headquartersKey),
            ["MobileRelay:DirectoryTicketKey"] = Key(_directoryKey)
        });
        builder.AddMobileRelay();
        _app = builder.Build();
        _app.MapConnectionModules();
        await _app.StartAsync();
    }

    public async Task DisposeAsync()
    {
        foreach (var connection in _connections) await connection.DisposeAsync();
        await _app.DisposeAsync();
    }

    [Fact]
    public async Task Unconfigured_route_requires_directory_authorization_and_active_key_proof()
    {
        var route = $"hq-{Guid.Parse(Installation):N}";
        var hq = await Connect();
        var phone = await Connect();
        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        string Grant(ECDsa issuer, long until)
        {
            var body = $"csweet-hosted-route-v1\n{Installation}\n{Key(_headquartersKey)}\n{until}";
            return B64(Encoding.UTF8.GetBytes(body)) + "." + Sign(issuer, body);
        }
        async Task AttachRoute(HubConnection connection, string id, ECDsa key, string proof)
        {
            var challenge = await connection.InvokeAsync<string>("Challenge");
            await connection.InvokeAsync("AttachHostedHeadquarters", id, Sign(key, MobileRelayProofs.AttachMessage(id, challenge)), proof);
        }
        async Task<string> OpenRoute(string ticket)
        {
            var nonce = await phone.InvokeAsync<string>("Challenge");
            return await phone.InvokeAsync<string>("OpenChannel", route, ticket, Key(_phoneKey), Sign(_phoneKey, MobileRelayProofs.OpenMessage(route, nonce)));
        }
        var grant = Grant(_directoryKey, now + 120);
        await Assert.ThrowsAsync<HubException>(() => AttachRoute(hq, route, _phoneKey, grant));
        await Assert.ThrowsAsync<HubException>(() => AttachRoute(hq, route, _headquartersKey, Grant(_phoneKey, now + 120)));
        await Assert.ThrowsAsync<HubException>(() => AttachRoute(hq, route, _headquartersKey, Grant(_directoryKey, now - 1)));
        await Assert.ThrowsAsync<HubException>(() => AttachRoute(hq, $"hq-{Guid.NewGuid():N}", _headquartersKey, grant));
        await Assert.ThrowsAsync<HubException>(() => AttachRoute(hq, Route, _headquartersKey, grant));
        await AttachRoute(hq, route, _headquartersKey, grant);
        await Assert.ThrowsAsync<HubException>(() => OpenRoute(Ticket(_headquartersKey, Thumbprint(_phoneKey), route: route)));
        await Assert.ThrowsAsync<HubException>(() => OpenRoute(DirectoryTicket(_directoryKey, Guid.NewGuid().ToString("D"), Thumbprint(_phoneKey), route: route)));
        var valid = DirectoryTicket(_directoryKey, Installation, Thumbprint(_phoneKey), route: route);
        Assert.NotEmpty(await OpenRoute(valid));
        await hq.StopAsync();
        await AttachRoute(await Connect(), route, _headquartersKey, Grant(_directoryKey, now + 121));
        Assert.NotEmpty(await OpenRoute(valid));
    }

    [Fact]
    public async Task Relay_is_listed_as_a_module()
    {
        var features = await _app.GetTestClient().GetFromJsonAsync<JsonElement>("/features");
        Assert.Contains(features.EnumerateArray(), x => x.GetProperty("kind").GetString() == "mobile-relay");
    }

    [Fact]
    public async Task Headquarters_attach_needs_the_route_key_and_a_single_use_challenge()
    {
        var hq = await Connect();
        await Assert.ThrowsAsync<HubException>(() => hq.InvokeAsync("AttachHeadquarters", Route, "AAAA"));
        using var other = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var nonce = await hq.InvokeAsync<string>("Challenge");
        await Assert.ThrowsAsync<HubException>(() => hq.InvokeAsync("AttachHeadquarters", Route, Sign(other, MobileRelayProofs.AttachMessage(Route, nonce))));
        // The challenge was consumed by the failed attempt.
        await Assert.ThrowsAsync<HubException>(() => hq.InvokeAsync("AttachHeadquarters", Route, Sign(_headquartersKey, MobileRelayProofs.AttachMessage(Route, nonce))));
        await Attach(hq);
        await Assert.ThrowsAsync<HubException>(async () =>
        {
            var n = await hq.InvokeAsync<string>("Challenge");
            await hq.InvokeAsync("AttachHeadquarters", "route-2", Sign(_headquartersKey, MobileRelayProofs.AttachMessage("route-2", n)));
        });
    }

    [Fact]
    public async Task A_phone_with_a_ticket_for_its_key_opens_a_channel_and_bytes_flow_both_ways_unchanged()
    {
        var hq = await Connect();
        var hqEvents = Listen(hq);
        await Attach(hq);
        var phone = await Connect();
        var phoneEvents = Listen(phone);

        var channelId = await Open(phone, Ticket(_headquartersKey, Thumbprint(_phoneKey)));
        var opened = await hqEvents.Opened.Reader.ReadAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Equal(channelId, opened.ChannelId);
        Assert.Equal(Thumbprint(_phoneKey), opened.Thumbprint);

        var up = RandomNumberGenerator.GetBytes(1000);
        await phone.InvokeAsync("SendFrame", channelId, up);
        Assert.Equal(up, (await hqEvents.Frames.Reader.ReadAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(5))).Data);
        var down = RandomNumberGenerator.GetBytes(1024);
        await hq.InvokeAsync("SendFrame", channelId, down);
        Assert.Equal(down, (await phoneEvents.Frames.Reader.ReadAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(5))).Data);
    }

    [Fact]
    public async Task Tickets_are_bound_to_the_route_key_the_phone_key_and_a_short_expiry()
    {
        var hq = await Connect();
        await Attach(hq);
        var phone = await Connect();
        using var stranger = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();

        await Assert.ThrowsAsync<HubException>(() => Open(phone, Ticket(stranger, Thumbprint(_phoneKey))));             // not signed by the route
        await Assert.ThrowsAsync<HubException>(() => Open(phone, Ticket(_headquartersKey, Thumbprint(stranger))));        // for another phone
        await Assert.ThrowsAsync<HubException>(() => Open(phone, Ticket(_headquartersKey, Thumbprint(_phoneKey), now - 1)));     // expired
        await Assert.ThrowsAsync<HubException>(() => Open(phone, Ticket(_headquartersKey, Thumbprint(_phoneKey), now + 3600)));  // too long
        await Assert.ThrowsAsync<HubException>(() => Open(phone, Ticket(_headquartersKey, Thumbprint(_phoneKey), route: "route-2")));
        await Assert.ThrowsAsync<HubException>(() => Open(phone, "not-a-ticket"));
        // A stolen ticket is useless without the phone key.
        await Assert.ThrowsAsync<HubException>(() => Open(phone, Ticket(_headquartersKey, Thumbprint(_phoneKey)), signWith: stranger));
        Assert.NotEmpty(await Open(phone, Ticket(_headquartersKey, Thumbprint(_phoneKey))));
    }

    [Fact]
    public async Task Directory_tickets_admit_a_phone_only_for_the_installation_bound_to_the_route()
    {
        var hq = await Connect();
        await Attach(hq);
        var phone = await Connect();
        Assert.NotEmpty(await Open(phone, DirectoryTicket(_directoryKey, Installation, Thumbprint(_phoneKey))));
        using var stranger = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        await Assert.ThrowsAsync<HubException>(() => Open(phone, DirectoryTicket(stranger, Installation, Thumbprint(_phoneKey))));            // not the directory
        await Assert.ThrowsAsync<HubException>(() => Open(phone, DirectoryTicket(_directoryKey, Guid.NewGuid().ToString(), Thumbprint(_phoneKey)))); // other installation
        await Assert.ThrowsAsync<HubException>(() => Open(phone, DirectoryTicket(_directoryKey, Installation, Thumbprint(stranger))));      // other phone
        await Assert.ThrowsAsync<HubException>(() => Open(phone, DirectoryTicket(_directoryKey, Installation, Thumbprint(_phoneKey),
            DateTimeOffset.UtcNow.AddMinutes(-1).ToUnixTimeSeconds())));                                                                    // expired
        // A route the operator did not bind to an installation never accepts directory tickets.
        var nonce = await phone.InvokeAsync<string>("Challenge");
        await Assert.ThrowsAsync<HubException>(() => phone.InvokeAsync<string>("OpenChannel", "route-unbound",
            DirectoryTicket(_directoryKey, Installation, Thumbprint(_phoneKey), route: "route-unbound"), Key(_phoneKey),
            Sign(_phoneKey, MobileRelayProofs.OpenMessage("route-unbound", nonce))));
    }

    [Fact]
    public async Task A_relay_only_deployment_refuses_plain_http_outside_development()
    {
        var builder = WebApplication.CreateBuilder(new WebApplicationOptions { EnvironmentName = "Production" });
        builder.WebHost.UseTestServer();
        builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?> { ["MobileRelay:Enabled"] = "true", ["MobileRelay:RelayOnly"] = "true" });
        builder.AddMobileRelay();
        await using var app = builder.Build();
        app.UseRelayOnlyHosting();
        app.MapConnectionModules();
        await app.StartAsync();
        var response = await app.GetTestClient().GetAsync("/features");
        Assert.Equal(System.Net.HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal("no-store", response.Headers.CacheControl?.ToString());
    }

    [Fact]
    public async Task Opening_needs_a_connected_headquarters_and_respects_the_channel_limit()
    {
        var phone = await Connect();
        await Assert.ThrowsAsync<HubException>(() => Open(phone, Ticket(_headquartersKey, Thumbprint(_phoneKey))));
        await Attach(await Connect());
        await Open(phone, Ticket(_headquartersKey, Thumbprint(_phoneKey)));
        await Open(phone, Ticket(_headquartersKey, Thumbprint(_phoneKey)));
        await Assert.ThrowsAsync<HubException>(() => Open(phone, Ticket(_headquartersKey, Thumbprint(_phoneKey))));
    }

    [Fact]
    public async Task Only_parties_can_use_a_channel_and_an_oversized_frame_closes_it()
    {
        var hq = await Connect();
        var hqEvents = Listen(hq);
        await Attach(hq);
        var phone = await Connect();
        var channelId = await Open(phone, Ticket(_headquartersKey, Thumbprint(_phoneKey)));
        var outsider = await Connect();
        await Assert.ThrowsAsync<HubException>(() => outsider.InvokeAsync("SendFrame", channelId, new byte[] { 1 }));
        await outsider.InvokeAsync("CloseChannel", channelId); // ignored: not a party
        await phone.InvokeAsync("SendFrame", channelId, new byte[] { 1 });

        await Assert.ThrowsAsync<HubException>(() => phone.InvokeAsync("SendFrame", channelId, new byte[1025]));
        var closed = await hqEvents.Closed.Reader.ReadAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Equal((channelId, "frame_rejected"), (closed.ChannelId, closed.Reason));
        await Assert.ThrowsAsync<HubException>(() => phone.InvokeAsync("SendFrame", channelId, new byte[] { 1 }));
    }

    [Fact]
    public async Task Disconnects_close_channels_and_a_new_connector_replaces_the_old_one()
    {
        var hq = await Connect();
        var hqEvents = Listen(hq);
        await Attach(hq);
        var phone = await Connect();
        var phoneEvents = Listen(phone);
        var first = await Open(phone, Ticket(_headquartersKey, Thumbprint(_phoneKey)));

        var replacement = await Connect();
        await Attach(replacement);
        var closed = await phoneEvents.Closed.Reader.ReadAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Equal((first, "headquarters_replaced"), (closed.ChannelId, closed.Reason));
        Assert.Equal("replaced", await hqEvents.Detached.Reader.ReadAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(5)));

        var replacementEvents = Listen(replacement);
        var second = await Open(phone, Ticket(_headquartersKey, Thumbprint(_phoneKey)));
        await phone.StopAsync();
        var gone = await replacementEvents.Closed.Reader.ReadAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Equal((second, "peer_disconnected"), (gone.ChannelId, gone.Reason));
        Assert.Equal(0, _app.Services.GetRequiredService<MobileRelayRouter>().ChannelCount);
    }

    [Fact]
    public async Task The_relay_is_off_unless_enabled()
    {
        var builder = WebApplication.CreateBuilder(new WebApplicationOptions { EnvironmentName = "Testing" });
        builder.WebHost.UseTestServer();
        builder.AddMobileRelay();
        builder.Services.AddSingleton<IConnectionModule, PlaceholderModule>();
        await using var app = builder.Build();
        app.MapConnectionModules();
        await app.StartAsync();
        var features = await app.GetTestClient().GetFromJsonAsync<JsonElement>("/features");
        Assert.DoesNotContain(features.EnumerateArray(), x => x.GetProperty("kind").GetString() == "mobile-relay");
        Assert.Equal(System.Net.HttpStatusCode.NotFound, (await app.GetTestClient().PostAsync(MobileRelayProofs.HubPath + "/negotiate", null)).StatusCode);
    }

    private async Task<HubConnection> Connect()
    {
        var server = _app.GetTestServer();
        var connection = new HubConnectionBuilder()
            .WithUrl("http://localhost" + MobileRelayProofs.HubPath, o =>
            {
                o.Transports = HttpTransportType.WebSockets;
                o.SkipNegotiation = true;
                o.WebSocketFactory = async (context, ct) => await server.CreateWebSocketClient().ConnectAsync(context.Uri, ct);
            })
            .AddMessagePackProtocol()
            .Build();
        await connection.StartAsync();
        _connections.Add(connection);
        return connection;
    }

    private async Task Attach(HubConnection hq)
    {
        var nonce = await hq.InvokeAsync<string>("Challenge");
        await hq.InvokeAsync("AttachHeadquarters", Route, Sign(_headquartersKey, MobileRelayProofs.AttachMessage(Route, nonce)));
    }

    private async Task<string> Open(HubConnection phone, string ticket, ECDsa? signWith = null)
    {
        var nonce = await phone.InvokeAsync<string>("Challenge");
        return await phone.InvokeAsync<string>("OpenChannel", Route, ticket, Key(_phoneKey), Sign(signWith ?? _phoneKey, MobileRelayProofs.OpenMessage(Route, nonce)));
    }

    private static string Ticket(ECDsa routeKey, string phoneThumbprint, long? expiresAt = null, string route = Route)
    {
        var body = Encoding.UTF8.GetBytes(MobileRelayProofs.TicketMessage(route, phoneThumbprint, expiresAt ?? DateTimeOffset.UtcNow.AddMinutes(4).ToUnixTimeSeconds()));
        return B64(body) + "." + B64(routeKey.SignData(body, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation));
    }

    private static string DirectoryTicket(ECDsa directoryKey, string installation, string phoneThumbprint, long? expiresAt = null, string route = Route)
    {
        var body = Encoding.UTF8.GetBytes(MobileRelayProofs.DirectoryTicketMessage(route, installation, phoneThumbprint, expiresAt ?? DateTimeOffset.UtcNow.AddMinutes(4).ToUnixTimeSeconds()));
        return B64(body) + "." + B64(directoryKey.SignData(body, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation));
    }

    private static string Sign(ECDsa key, string message) =>
        B64(key.SignData(Encoding.UTF8.GetBytes(message), HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation));

    private static string Key(ECDsa key) => B64(key.ExportSubjectPublicKeyInfo());
    private static string Thumbprint(ECDsa key) => B64(SHA256.HashData(key.ExportSubjectPublicKeyInfo()));
    private static string B64(byte[] bytes) => Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    private static Events Listen(HubConnection connection)
    {
        var events = new Events();
        connection.On<string, string>("ChannelOpened", (id, thumbprint) => events.Opened.Writer.WriteAsync((id, thumbprint)).AsTask());
        connection.On<string, byte[]>("Frame", (id, data) => events.Frames.Writer.WriteAsync((id, data)).AsTask());
        connection.On<string, string>("ChannelClosed", (id, reason) => events.Closed.Writer.WriteAsync((id, reason)).AsTask());
        connection.On<string>("Detached", reason => events.Detached.Writer.WriteAsync(reason).AsTask());
        return events;
    }

    private sealed class Events
    {
        public Channel<(string ChannelId, string Thumbprint)> Opened { get; } = Channel.CreateUnbounded<(string, string)>();
        public Channel<(string ChannelId, byte[] Data)> Frames { get; } = Channel.CreateUnbounded<(string, byte[])>();
        public Channel<(string ChannelId, string Reason)> Closed { get; } = Channel.CreateUnbounded<(string, string)>();
        public Channel<string> Detached { get; } = Channel.CreateUnbounded<string>();
    }

    private sealed class PlaceholderModule : IConnectionModule
    {
        public string Kind => "placeholder";
        public string Protocol => "test";
        public void MapEndpoints(Microsoft.AspNetCore.Routing.IEndpointRouteBuilder endpoints) { }
    }
}
