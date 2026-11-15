# Mobile relay (H4)

The relay carries opaque frames between a phone and its Headquarters. Both connect outbound over WebSockets to
`/hubs/mobile/v1`; the bytes are an inner TLS session pinned to the Headquarters key, which the relay cannot read.
It grants routing only, never business access. Off unless `MobileRelay:Enabled`.

## Who signs what

| Key | Holder | Used for |
| --- | --- | --- |
| Route key | Headquarters (its C-Sweet installation key) | Attaching to its route; operator copies the public key into `Routes[].HeadquartersKey` |
| Directory ticket key | C-Sweet Market (`AccountIssuer:RelayTicketKeyPath`) | Admission tickets for members' phones; public key goes in `MobileRelay:DirectoryTicketKey` |
| Phone device key | The phone | Proving it owns the ticket, and as its TLS client key |
| Headquarters TLS key | Headquarters | The inner TLS identity phones pin; published to the Market directory |

A directory ticket is accepted only for a route the operator bound to the same `InstallationId`.

## Settings

| Setting | Meaning |
| --- | --- |
| `MobileRelay:Enabled` | Turn the relay on |
| `MobileRelay:RelayOnly` | Run only the relay in this process (no managed OAuth store, keys or provider adapters) |
| `MobileRelay:KnownProxyAddresses` | Reverse proxies whose `X-Forwarded-Proto` is trusted (relay-only mode); plain HTTP is refused outside Development |
| `MobileRelay:DirectoryTicketKey` | Market's relay ticket public key (base64url SPKI) |
| `MobileRelay:Routes[n]:RouteId` / `HeadquartersKey` / `InstallationId` | One entry per Headquarters |
| `MobileRelay:MaxFrameBytes`, `MaxChannelsPerPhone`, `MaxChannelsPerRoute`, `MaxTicketLifetimeSeconds` | Limits (32 KiB, 2, 64, 300 s) |

## Local test with an Android phone

1. Start the Market AppHost. Copy the relay ticket key from the Market log line "Relay ticket public key", or from `http://localhost:5163/api/directory/ticket-key`.
2. In Headquarters' `appsettings.Development.json` set `MobileRelay:Enabled` to `true` (origin `http://localhost:5190/`, route `dev-hq`). Start Headquarters and copy the installation id and route key from the log line "Mobile relay … route dev-hq".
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

   Headquarters retries every few seconds and logs "Attached to the mobile relay as route dev-hq".
4. `adb reverse tcp:5163 tcp:5163` and `adb reverse tcp:5190 tcp:5190`.
5. In the app open the Headquarters and tap **Connect**. Expected: "Connected securely to … (TLS 1.3)" and a note that the phone still needs approval.

## Mac Studio behind Cloudflare

Runs next to the Market stack and uses its tunnel connector.

1. Market: create `secrets/account-issuer-relay-ticket.pem` (see the Market deployment guide, section 7) and redeploy; read the public key from `https://account.c-sweet.com/api/directory/ticket-key`.
2. Cloudflare: add public hostname `connections.c-sweet.com` → `http://172.29.42.20:8080` on the same tunnel. WebSockets are on by default; do not put Cloudflare Access or a browser challenge in front of `/hubs/`: add a WAF custom rule for that hostname with action **Skip** (custom rules, rate limiting, managed rules, Super Bot Fight Mode), since Headquarters and phones connect without a browser.
3. Create `.env.relay` (not committed):

   ```text
   RELAY_DIRECTORY_TICKET_KEY=<Market relay ticket key>
   RELAY_ROUTE_ID=<route id, for example crosswired-hq>
   RELAY_ROUTE_HEADQUARTERS_KEY=<Headquarters route key from its log>
   RELAY_ROUTE_INSTALLATION_ID=<installation id>
   MARKET_NETWORK=<the Market stack's network, docker network ls; default csweet-market_private>
   ```

4. `docker compose -f compose.relay.yml --env-file .env.relay up -d --build`, then check `https://connections.c-sweet.com/features` lists `mobile-relay`.
5. Headquarters: `MobileRelay:Origin` = `https://connections.c-sweet.com/`, same `RouteId`.

Adding a Headquarters means adding a route entry and restarting the relay. Self-service route provisioning is later work.
