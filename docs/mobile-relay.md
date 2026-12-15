# Mobile relay (H4)

The relay carries opaque frames between a phone and its Headquarters. Both connect outbound over WebSockets to
`/hubs/mobile/v1`; the bytes are an inner TLS session pinned to the Headquarters key, which the relay cannot read.
It grants routing only, never business access. Off unless `MobileRelay:Enabled`.

## Who signs what

| Key | Holder | Used for |
| --- | --- | --- |
| Route key | Headquarters (its C-Sweet installation key) | Proves ownership on attachment. The directory certifies the public key for hosted routes. Operators configure it for static routes. |
| Directory ticket key | C-Sweet Market (`AccountIssuer:RelayTicketKeyPath`) | Admission tickets for members' phones; public key goes in `MobileRelay:DirectoryTicketKey` |
| Phone device key | The phone | Proving it owns the ticket, and as its TLS client key |
| Headquarters TLS key | Headquarters | The inner TLS identity phones pin; published to the Market directory |

A directory ticket must match the route and its `InstallationId`. Hosted routes accept only directory tickets.

## Settings

| Setting | Meaning |
| --- | --- |
| `MobileRelay:Enabled` | Turn the relay on |
| `MobileRelay:RelayOnly` | Run only the relay in this process (no managed OAuth store, keys or provider adapters) |
| `MobileRelay:KnownProxyAddresses` | Reverse proxies whose `X-Forwarded-Proto` is trusted (relay-only mode); plain HTTP is refused outside Development |
| `MobileRelay:DirectoryTicketKey` | Market's relay ticket public key (base64url SPKI) |
| `MobileRelay:AllowDirectoryRoutes` | Allow automatic hosted routes signed by the configured directory. Off by default. |
| `MobileRelay:Routes[n]:RouteId` / `HeadquartersKey` / `InstallationId` | One entry per static route. These take precedence over hosted routes. |
| `MobileRelay:MaxFrameBytes`, `MaxChannelsPerPhone`, `MaxChannelsPerRoute`, `MaxTicketLifetimeSeconds` | Limits (32 KiB, 2, 64, 300 s) |

## Local test with an Android phone

1. Start the Market AppHost. Copy the relay ticket key from the Market log line "Relay ticket public key", or from `http://localhost:5163/api/directory/ticket-key`.
2. Link a test Headquarters to the local Market issuer. With no saved service selection, set `MobileRelay__Enabled=true`, `MobileRelay__Origin=http://localhost:5190/` and `MobileRelay__RouteId=dev-hq` on the API. Copy the installation ID and public key from the loopback relay log.
3. Start the relay from this repository (PowerShell):

   ```powershell
   $env:ASPNETCORE_ENVIRONMENT = "Development"
   $env:ASPNETCORE_URLS = "http://localhost:5190"
   $env:MobileRelay__Enabled = "true"
   $env:MobileRelay__RelayOnly = "true"
   $env:MobileRelay__DirectoryTicketKey = "<Market relay ticket key>"
   $env:MobileRelay__Routes__0__RouteId = "dev-hq"
   $env:MobileRelay__Routes__0__HeadquartersKey = "<Headquarters route key>"
   $env:MobileRelay__Routes__0__InstallationId = "<installation id>"
   dotnet run --project src/CSweet.ConnectionService
   ```

   Headquarters retries automatically and logs "Attached to the mobile relay" after attachment and publication.
4. `adb reverse tcp:5163 tcp:5163` and `adb reverse tcp:5190 tcp:5190`.
5. In the app open the Headquarters and tap **Connect**. Expected: "Connected securely to … (TLS 1.3)" and a note that the phone still needs approval.

## Mac Studio behind Cloudflare

Runs next to the Market stack and uses its tunnel connector. Deploy Market with
`POST /api/installations/{installationId}/relay/authorize` first. Reuse the existing ticket key on upgrades.

1. For a new deployment create `secrets/account-issuer-relay-ticket.pem` as described in section 7 of the Market deployment guide. Read the public key from `https://account.c-sweet.com/api/directory/ticket-key`.
2. Route `mobile.c-sweet.app` to `http://172.29.42.20:8080` on the same Cloudflare tunnel. The WebSocket clients at `/hubs/mobile/v1` cannot solve browser challenges.
3. Create `.env.relay` (not committed):

   ```text
   RELAY_DIRECTORY_TICKET_KEY=<Market relay ticket key>
   MARKET_NETWORK=<the Market stack's network, docker network ls; default csweet-market_private>
   ```

4. Run `docker compose -f compose.relay.yml --env-file .env.relay up -d --build`, then check `https://mobile.c-sweet.app/features` lists `mobile-relay`.
5. Register a fresh Headquarters with a **C-Sweet account**. In **Settings → Connections**, verify that **Check phone setup** reports the relay is configured without saving anything. Open the mobile app and approve the phone in Headquarters.

`compose.relay.yml` enables directory routes. Existing deployments can keep their optional
`RELAY_ROUTE_ID`, `RELAY_ROUTE_HEADQUARTERS_KEY` and `RELAY_ROUTE_INSTALLATION_ID` for a legacy static route.
New installations use `hq-{installationId:N}`. On each attachment, `AttachHostedHeadquarters` verifies
Market's two-minute authorization and a fresh relay challenge signed by the same installation key.
Adding a Headquarters requires no relay configuration change or restart.
