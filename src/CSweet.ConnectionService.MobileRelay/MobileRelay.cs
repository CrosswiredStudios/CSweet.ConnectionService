using System.Security.Cryptography;
using System.Text;
using CSweet.ConnectionService.Core;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http.Connections;
using Microsoft.AspNetCore.Routing;
using Microsoft.AspNetCore.SignalR;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;

namespace CSweet.ConnectionService.MobileRelay;

/// <summary>
/// Mobile relay (H4). Forwards opaque frames between a phone and its Headquarters. Both sides connect outbound;
/// the bytes are an inner TLS session the relay cannot read. The relay grants routing only, never business access.
/// </summary>
public sealed class MobileRelayOptions
{
    public const string Section = "MobileRelay";
    public bool Enabled { get; set; }
    /// <summary>Dedicated hosted relay only. Trust directory-signed installation bindings for automatic routes.</summary>
    public bool AllowDirectoryRoutes { get; set; }
    /// <summary>Operator-provisioned routes. Each names the Headquarters connector key allowed to attach to it.</summary>
    public List<MobileRelayRoute> Routes { get; set; } = [];
    public int MaxFrameBytes { get; set; } = 32 * 1024;
    public int MaxChannelsPerPhone { get; set; } = 2;
    public int MaxChannelsPerRoute { get; set; } = 64;
    public int MaxTicketLifetimeSeconds { get; set; } = 300;
    /// <summary>
    /// The C-Sweet directory's ticket key (ECDSA P-256, base64url SPKI). When set, the relay also admits phones with
    /// directory-issued tickets for routes bound to an installation.
    /// </summary>
    public string? DirectoryTicketKey { get; set; }
    /// <summary>Run only the relay in this process (no managed OAuth service). For a dedicated relay deployment.</summary>
    public bool RelayOnly { get; set; }
    /// <summary>Reverse proxies (for example the Cloudflare tunnel connector) whose forwarded headers are trusted. Relay-only mode.</summary>
    public string[] KnownProxyAddresses { get; set; } = [];
}

public sealed class MobileRelayRoute
{
    public string RouteId { get; set; } = string.Empty;
    /// <summary>The Headquarters connector's ECDSA P-256 public key, base64url SubjectPublicKeyInfo.</summary>
    public string HeadquartersKey { get; set; } = string.Empty;
    /// <summary>The C-Sweet installation this route belongs to. Required for directory-issued tickets.</summary>
    public string? InstallationId { get; set; }
}

/// <summary>
/// Message formats for relay proofs. ECDSA P-256 / SHA-256, IEEE P1363 signatures, base64url. Headquarters and the
/// phone must build exactly the same strings (see CSweet.Mobile.Transport).
/// </summary>
public static class MobileRelayProofs
{
    public const string HubPath = "/hubs/mobile/v1";
    public const string Protocol = "csweet-mobile-relay/1";

    /// <summary>Signed by the route's Headquarters key over a single-use relay challenge.</summary>
    public static string AttachMessage(string routeId, string nonce) => $"csweet-relay-attach\n{routeId}\n{nonce}";

    /// <summary>Signed by the phone key over a single-use relay challenge.</summary>
    public static string OpenMessage(string routeId, string nonce) => $"csweet-relay-open\n{routeId}\n{nonce}";

    /// <summary>Admission ticket body, signed by the route's Headquarters key. Binds route, phone key and expiry.</summary>
    public static string TicketMessage(string routeId, string phoneKeyThumbprint, long expiresAt) =>
        $"csweet-relay-ticket\n{routeId}\n{phoneKeyThumbprint}\n{expiresAt}";

    /// <summary>Directory-issued ticket body, signed by the directory ticket key. Also binds the installation.</summary>
    public static string DirectoryTicketMessage(string routeId, string installationId, string phoneKeyThumbprint, long expiresAt) =>
        $"csweet-relay-ticket-directory\n{routeId}\n{installationId}\n{phoneKeyThumbprint}\n{expiresAt}";

    /// <summary>Reads either ticket form. <paramref name="installationId"/> is null for a Headquarters-signed ticket.</summary>
    public static bool TryReadTicket(string? ticket, out string routeId, out string? installationId, out string thumbprint, out long expiresAt, out byte[] body, out string signature)
    {
        routeId = thumbprint = signature = string.Empty; installationId = null; expiresAt = 0; body = [];
        if (string.IsNullOrEmpty(ticket) || ticket.Length > 1024) return false;
        var dot = ticket.IndexOf('.');
        if (dot <= 0 || dot == ticket.Length - 1) return false;
        try { body = Base64Url.Decode(ticket[..dot]); }
        catch (FormatException) { return false; }
        signature = ticket[(dot + 1)..];
        var parts = Encoding.UTF8.GetString(body).Split('\n');
        if (parts.Length == 4 && parts[0] == "csweet-relay-ticket" && long.TryParse(parts[3], out expiresAt))
        {
            routeId = parts[1]; thumbprint = parts[2];
            return true;
        }
        if (parts.Length == 5 && parts[0] == "csweet-relay-ticket-directory" && long.TryParse(parts[4], out expiresAt))
        {
            routeId = parts[1]; installationId = parts[2]; thumbprint = parts[3];
            return true;
        }
        return false;
    }

    public static bool TryParseKey(string? encoded, out byte[] spki, out string thumbprint)
    {
        spki = []; thumbprint = string.Empty;
        if (string.IsNullOrEmpty(encoded) || encoded.Length > 512) return false;
        try
        {
            spki = Base64Url.Decode(encoded);
            using var key = ECDsa.Create();
            key.ImportSubjectPublicKeyInfo(spki, out var read);
            if (read != spki.Length || key.KeySize != 256) return false;
            thumbprint = Base64Url.Encode(SHA256.HashData(spki));
            return true;
        }
        catch (Exception error) when (error is FormatException or CryptographicException)
        {
            return false;
        }
    }

    public static bool Verify(byte[] spki, byte[] message, string? signature)
    {
        if (string.IsNullOrEmpty(signature) || signature.Length > 256) return false;
        try
        {
            using var key = ECDsa.Create();
            key.ImportSubjectPublicKeyInfo(spki, out _);
            return key.VerifyData(message, Base64Url.Decode(signature), HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        }
        catch (Exception error) when (error is FormatException or CryptographicException)
        {
            return false;
        }
    }

    public static bool Verify(byte[] spki, string message, string? signature) => Verify(spki, Encoding.UTF8.GetBytes(message), signature);
}

internal static class Base64Url
{
    public static string Encode(byte[] bytes) => Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    public static byte[] Decode(string value)
    {
        var s = value.Replace('-', '+').Replace('_', '/');
        return Convert.FromBase64String(s.PadRight(s.Length + (4 - s.Length % 4) % 4, '='));
    }
}

/// <summary>In-memory routing state: which connection is each route's Headquarters, and which channels join which pair.</summary>
public sealed class MobileRelayRouter
{
    private readonly object _gate = new();
    private readonly Dictionary<string, string> _headquarters = new(StringComparer.Ordinal);
    private readonly Dictionary<string, RelayChannel> _channels = new(StringComparer.Ordinal);

    public sealed record RelayChannel(string Id, string RouteId, string Phone, string Headquarters);

    public sealed record Closed(string ChannelId, string Peer);

    /// <summary>Makes <paramref name="connectionId"/> the route's Headquarters. Channels of a previous connector are closed.</summary>
    public (string? Previous, IReadOnlyList<Closed> Closed) AttachHeadquarters(string routeId, string connectionId)
    {
        lock (_gate)
        {
            _headquarters.TryGetValue(routeId, out var previous);
            _headquarters[routeId] = connectionId;
            if (previous is null || previous == connectionId) return (null, []);
            var closed = _channels.Values.Where(x => x.Headquarters == previous).ToList();
            foreach (var channel in closed) _channels.Remove(channel.Id);
            return (previous, closed.Select(x => new Closed(x.Id, x.Phone)).ToList());
        }
    }

    public RelayChannel? Open(string routeId, string phone, int maxPerPhone, int maxPerRoute, out string? error)
    {
        lock (_gate)
        {
            error = null;
            if (!_headquarters.TryGetValue(routeId, out var headquarters)) { error = "headquarters_offline"; return null; }
            if (_channels.Values.Count(x => x.Phone == phone) >= maxPerPhone) { error = "too_many_channels"; return null; }
            if (_channels.Values.Count(x => x.RouteId == routeId) >= maxPerRoute) { error = "route_busy"; return null; }
            var channel = new RelayChannel(Base64Url.Encode(RandomNumberGenerator.GetBytes(16)), routeId, phone, headquarters);
            _channels.Add(channel.Id, channel);
            return channel;
        }
    }

    /// <summary>The other party of a channel, or null when <paramref name="connectionId"/> is not a party.</summary>
    public string? PeerOf(string channelId, string connectionId)
    {
        lock (_gate)
        {
            if (!_channels.TryGetValue(channelId, out var channel)) return null;
            return channel.Phone == connectionId ? channel.Headquarters : channel.Headquarters == connectionId ? channel.Phone : null;
        }
    }

    public string? Close(string channelId, string connectionId)
    {
        lock (_gate)
        {
            var peer = PeerOf(channelId, connectionId);
            if (peer is not null) _channels.Remove(channelId);
            return peer;
        }
    }

    public IReadOnlyList<Closed> Drop(string connectionId)
    {
        lock (_gate)
        {
            foreach (var route in _headquarters.Where(x => x.Value == connectionId).Select(x => x.Key).ToList()) _headquarters.Remove(route);
            var closed = _channels.Values.Where(x => x.Phone == connectionId || x.Headquarters == connectionId).ToList();
            foreach (var channel in closed) _channels.Remove(channel.Id);
            return closed.Select(x => new Closed(x.Id, x.Phone == connectionId ? x.Headquarters : x.Phone)).ToList();
        }
    }

    internal int ChannelCount { get { lock (_gate) return _channels.Count; } }
}

/// <summary>
/// The relay hub. Client methods: <c>Frame(channelId, bytes)</c>, <c>ChannelOpened(channelId, phoneKeyThumbprint)</c>
/// (Headquarters only), <c>ChannelClosed(channelId, reason)</c>. Payload bytes are never logged or inspected.
/// </summary>
public sealed class MobileRelayHub(MobileRelayRouter router, IOptions<MobileRelayOptions> options, TimeProvider time) : Hub
{
    private const string NonceKey = "csweet.relay.nonce";

    /// <summary>A single-use challenge for the next attach or open call on this connection.</summary>
    public string Challenge()
    {
        var nonce = Base64Url.Encode(RandomNumberGenerator.GetBytes(32));
        Context.Items[NonceKey] = nonce;
        return nonce;
    }

    public async Task AttachHeadquarters(string routeId, string signature)
    {
        var route = Route(routeId);
        if (!MobileRelayProofs.TryParseKey(route.HeadquartersKey, out var key, out _) ||
            !MobileRelayProofs.Verify(key, MobileRelayProofs.AttachMessage(routeId, TakeNonce()), signature))
            throw new HubException("The Headquarters proof was rejected.");
        await AttachAsync(routeId);
    }

    public async Task AttachHostedHeadquarters(string routeId, string signature, string authorization)
    {
        var nonce = TakeNonce();
        var installation = DirectoryInstallation(routeId);
        if (installation is null || !VerifyAuthorization(installation, authorization, out var key) ||
            !MobileRelayProofs.Verify(key, MobileRelayProofs.AttachMessage(routeId, nonce), signature))
            throw new HubException("The hosted route proof was rejected.");
        await AttachAsync(routeId);
    }

    // A route belongs to exactly one directory installation. Reconstruct it on every attach and
    // phone admission, so no mutable registry or operator file needs to survive a restart.
    private string? DirectoryInstallation(string? routeId)
    {
        if (!options.Value.AllowDirectoryRoutes || routeId is not { Length: 35 } ||
            !routeId.StartsWith("hq-", StringComparison.Ordinal) ||
            !Guid.TryParseExact(routeId.AsSpan(3), "N", out var id) || id == Guid.Empty ||
            routeId != $"hq-{id:N}" || options.Value.Routes.Any(x => x.RouteId == routeId))
            return null;
        return id.ToString("D");
    }

    private bool VerifyAuthorization(string installation, string? authorization, out byte[] key)
    {
        key = [];
        if (authorization is not { Length: > 0 and <= 1024 } ||
            !MobileRelayProofs.TryParseKey(options.Value.DirectoryTicketKey, out var directoryKey, out _)) return false;
        var dot = authorization.IndexOf('.');
        if (dot <= 0) return false;
        byte[] body;
        try { body = Base64Url.Decode(authorization[..dot]); }
        catch (FormatException) { return false; }
        if (!MobileRelayProofs.Verify(directoryKey, body, authorization[(dot + 1)..])) return false;
        var fields = Encoding.UTF8.GetString(body).Split('\n');
        var now = time.GetUtcNow().ToUnixTimeSeconds();
        return fields.Length == 4 && fields[0] == "csweet-hosted-route-v1" && fields[1] == installation &&
            long.TryParse(fields[3], out var expires) && expires > now && expires <= now + 180 &&
            MobileRelayProofs.TryParseKey(fields[2], out key, out _);
    }

    private async Task AttachAsync(string routeId)
    {
        var (previous, closed) = router.AttachHeadquarters(routeId, Context.ConnectionId);
        foreach (var channel in closed) await Clients.Client(channel.Peer).SendAsync("ChannelClosed", channel.ChannelId, "headquarters_replaced");
        if (previous is not null) await Clients.Client(previous).SendAsync("Detached", "replaced");
    }

    public async Task<string> OpenChannel(string routeId, string ticket, string phoneKey, string signature)
    {
        var settings = options.Value;
        // Automatic routes accept only directory tickets. No static HQ ticket key is supplied.
        var route = DirectoryInstallation(routeId) is { } id
            ? new MobileRelayRoute { RouteId = routeId, InstallationId = id }
            : Route(routeId);
        var nonce = TakeNonce();
        if (!MobileRelayProofs.TryReadTicket(ticket, out var ticketRoute, out var ticketInstallation, out var ticketThumbprint, out var expiresAt, out var body, out var ticketSignature) ||
            ticketRoute != routeId || !TicketSignedByTrustedIssuer(route, ticketInstallation, body, ticketSignature))
            throw new HubException("The admission ticket was rejected.");
        var now = time.GetUtcNow().ToUnixTimeSeconds();
        if (expiresAt <= now || expiresAt > now + settings.MaxTicketLifetimeSeconds + 60)
            throw new HubException("The admission ticket has expired.");
        if (!MobileRelayProofs.TryParseKey(phoneKey, out var phoneSpki, out var phoneThumbprint) || phoneThumbprint != ticketThumbprint ||
            !MobileRelayProofs.Verify(phoneSpki, MobileRelayProofs.OpenMessage(routeId, nonce), signature))
            throw new HubException("The phone proof was rejected.");

        var channel = router.Open(routeId, Context.ConnectionId, settings.MaxChannelsPerPhone, settings.MaxChannelsPerRoute, out var error)
            ?? throw new HubException(error == "headquarters_offline" ? "Headquarters is not connected to the relay." : "Too many open channels.");
        await Clients.Client(channel.Headquarters).SendAsync("ChannelOpened", channel.Id, phoneThumbprint);
        return channel.Id;
    }

    public async Task SendFrame(string channelId, byte[] data)
    {
        if (data is null || data.Length == 0 || data.Length > options.Value.MaxFrameBytes)
        {
            await CloseCore(channelId, "frame_rejected");
            throw new HubException("The frame was rejected.");
        }
        var peer = router.PeerOf(channelId, Context.ConnectionId) ?? throw new HubException("Unknown channel.");
        await Clients.Client(peer).SendAsync("Frame", channelId, data);
    }

    public Task CloseChannel(string channelId) => CloseCore(channelId, "closed");

    public override async Task OnDisconnectedAsync(Exception? exception)
    {
        foreach (var channel in router.Drop(Context.ConnectionId))
            await Clients.Client(channel.Peer).SendAsync("ChannelClosed", channel.ChannelId, "peer_disconnected");
        await base.OnDisconnectedAsync(exception);
    }

    private async Task CloseCore(string channelId, string reason)
    {
        var peer = router.Close(channelId, Context.ConnectionId);
        if (peer is not null) await Clients.Client(peer).SendAsync("ChannelClosed", channelId, reason);
    }

    /// <summary>
    /// Headquarters-signed tickets are verified with the route key. Directory tickets are verified with the directory
    /// key and must name the installation the operator bound to this route.
    /// </summary>
    private bool TicketSignedByTrustedIssuer(MobileRelayRoute route, string? installationId, byte[] body, string signature)
    {
        if (installationId is null)
            return MobileRelayProofs.TryParseKey(route.HeadquartersKey, out var headquartersKey, out _) && MobileRelayProofs.Verify(headquartersKey, body, signature);
        return !string.IsNullOrEmpty(route.InstallationId) && string.Equals(route.InstallationId, installationId, StringComparison.OrdinalIgnoreCase) &&
            MobileRelayProofs.TryParseKey(options.Value.DirectoryTicketKey, out var directoryKey, out _) && MobileRelayProofs.Verify(directoryKey, body, signature);
    }

    private MobileRelayRoute Route(string routeId) =>
        options.Value.Routes.FirstOrDefault(x => string.Equals(x.RouteId, routeId, StringComparison.Ordinal))
        ?? throw new HubException("Unknown route.");

    private string TakeNonce()
    {
        if (!Context.Items.Remove(NonceKey, out var value) || value is not string nonce)
            throw new HubException("Request a challenge first.");
        return nonce;
    }
}

public sealed class MobileRelayModule : IConnectionModule
{
    public string Kind => "mobile-relay";
    public string Protocol => MobileRelayProofs.Protocol;

    public void MapEndpoints(IEndpointRouteBuilder endpoints) =>
        endpoints.MapHub<MobileRelayHub>(MobileRelayProofs.HubPath, o =>
        {
            o.Transports = HttpTransportType.WebSockets;
            o.ApplicationMaxBufferSize = 128 * 1024;
            o.TransportMaxBufferSize = 128 * 1024;
        });
}

public static class MobileRelayHosting
{
    /// <summary>Call after building the app. Enables WebSockets for the relay hub when the relay is on.</summary>
    public static WebApplication UseMobileRelay(this WebApplication app)
    {
        if (app.Services.GetService<MobileRelayRouter>() is not null) app.UseWebSockets();
        return app;
    }

    /// <summary>
    /// Pipeline for a relay-only deployment: trusted forwarded headers, HTTPS required (except Development), and the
    /// same restrictive response headers as the managed service.
    /// </summary>
    public static WebApplication UseRelayOnlyHosting(this WebApplication app)
    {
        var settings = app.Services.GetRequiredService<IOptions<MobileRelayOptions>>().Value;
        if (settings.KnownProxyAddresses.Length > 0)
        {
            var forwarded = new Microsoft.AspNetCore.Builder.ForwardedHeadersOptions
            {
                ForwardedHeaders = Microsoft.AspNetCore.HttpOverrides.ForwardedHeaders.XForwardedFor | Microsoft.AspNetCore.HttpOverrides.ForwardedHeaders.XForwardedProto,
                ForwardLimit = 1
            };
            forwarded.KnownIPNetworks.Clear();
            forwarded.KnownProxies.Clear();
            foreach (var address in settings.KnownProxyAddresses) forwarded.KnownProxies.Add(System.Net.IPAddress.Parse(address));
            app.UseForwardedHeaders(forwarded);
        }
        var development = app.Environment.EnvironmentName == "Development";
        app.Use(async (context, next) =>
        {
            context.Response.Headers.CacheControl = "no-store";
            context.Response.Headers["Referrer-Policy"] = "no-referrer";
            context.Response.Headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'";
            context.Response.Headers.XContentTypeOptions = "nosniff";
            if (!context.Request.IsHttps && !development) { context.Response.StatusCode = 400; return; }
            await next();
        });
        return app.UseMobileRelay();
    }

    /// <summary>Adds the relay when <c>MobileRelay:Enabled</c> is true. Off by default.</summary>
    public static WebApplicationBuilder AddMobileRelay(this WebApplicationBuilder builder)
    {
        var section = builder.Configuration.GetSection(MobileRelayOptions.Section);
        builder.Services.Configure<MobileRelayOptions>(section);
        if (!section.GetValue<bool>(nameof(MobileRelayOptions.Enabled))) return builder;
        builder.Services.TryAddSingleton(TimeProvider.System);
        builder.Services.AddSingleton<MobileRelayRouter>();
        builder.Services.AddSignalR(o =>
        {
            o.MaximumReceiveMessageSize = 64 * 1024;
            o.MaximumParallelInvocationsPerClient = 1;
            o.EnableDetailedErrors = false;
        }).AddMessagePackProtocol();
        builder.Services.AddSingleton<IConnectionModule, MobileRelayModule>();
        return builder;
    }
}
