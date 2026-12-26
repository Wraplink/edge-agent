# Deploy a new WrapLink Edge Agent (Debian 13)

This procedure deploys **only** the edge-agent, not the central WrapLink platform. Run commands on the new edge host unless noted.

## 1. Prerequisites

- Debian 13, Docker Engine and Docker Compose plugin, Git, outbound HTTPS to central control APIs.
- Public IPv4 or IPv6 assigned to the host, and inbound TCP/443 forwarded to this host for SNI traffic.
- Central Nginx HTTPS vhosts `https://api.wraplink.ir` and `https://dns-api.wraplink.ir` with valid certificates.
- The edge host's **actual outbound IPv4** must be allowed by the central Nginx API allowlist. Determine it using `curl --noproxy '*' -4fsS https://api.ipify.org`.
- Obtain the correct DNS Control agent token and Backend network control key **through a secure channel**. Never commit them.

On the edge host, test `curl --noproxy '*' -Iv https://api.wraplink.ir` and `curl --noproxy '*' -Iv https://dns-api.wraplink.ir`. HTTP 401/404 can be normal without credentials; TLS validation must pass. A 403 suggests IP allowlisting.

### Authorize the new agent on the central platform

**Run these commands on the central platform host, not the edge host.** First determine the edge host's public egress IPv4 using the command above. Add it to the central platform's private `.env`, retaining the addresses of **all existing authorized agents**:

```dotenv
# Example: two authorized Edge Agent egress addresses
EDGE_AGENT_ALLOWED_IPS=185.194.190.84,185.194.191.11
```

`EDGE_AGENT_ALLOWED_IPS` takes precedence over the legacy single-address `EDGE_AGENT_ALLOWED_IP`. The central setup script applies the list to both `api.wraplink.ir` and `dns-api.wraplink.ir` and retains `deny all` for all other sources. Source-IP authorization does **not** replace token authentication.

If the control API HTTPS certificate already exists on the central host, apply the allowlist without renewing certificates:

```bash
cd /opt/wraplink/platform  # or your actual platform checkout
set -a
source .env
set +a
./scripts/setup-control-api.sh --skip-certbot
```

`--skip-certbot` requires the existing `letsencrypt/live/wraplink-control-api/` certificate and private key. For initial certificate issuance, follow [the platform HTTPS control API guide](https://github.com/Wraplink/platform/blob/main/docs/control-api-https.md) and configure `LE_EMAIL` instead of using the skip flag. Inspect `nginx/generated/api-vhosts/control-api.conf`, confirm each expected `allow` directive and `deny all`, and verify that Nginx validation and reload succeeded. Never replace the allowlist with `allow all` to troubleshoot registration.

## 2. Check out code

```bash
git clone https://github.com/Wraplink/edge-agent.git /opt/wraplink/edge-agent
cd /opt/wraplink/edge-agent
```

Use a reviewed release or merged branch containing environment-driven config. Do not run the central platform's Compose file.

## 3. Configure this agent

```bash
cp .env.example .env.local
chmod 600 .env.local
nano .env.local
```

Example (replace values, never share credentials):

```dotenv
EDGE_AGENT_ID=edge-eu-02
EDGE_AGENT_REGION=eu-1
EDGE_PUBLIC_IP=<this-agent-public-inbound-ip>
EDGE_SNI_CAPACITY=5000
EDGE_ROUTE_CAPACITY=0
EDGE_SNI_ENABLED=true
EDGE_SNI_LISTEN_ADDRESS=0.0.0.0:443
DNS_CONTROL_API_URL=https://dns-api.wraplink.ir
DNS_CONTROL_AGENT_TOKEN=<secret>
WRAPLINK_BACKEND_URL=https://api.wraplink.ir
NETWORK_CONTROL_KEY=<secret>
```

`DNS_CONTROL_AGENT_TOKEN` must match the dedicated DNS Control registration token on the central platform. Do **not** substitute the general `DNS_CONTROL_API_TOKEN`. The `EDGE_PUBLIC_IP` is the inbound address advertised by the agent; it may differ from the **egress** IP seen by central Nginx when NAT or outbound proxies are in use.

On a fresh standalone checkout, run `cp config.yml.example config.yml` and edit the local `config.yml`. Keep your existing config when upgrading.

`config.yml` references these values with `${VARIABLE}`; the Go config loader expands them at runtime. Compose `env_file` passes `.env.local` into the container. Missing variables cause configuration failure. Set `edge.addresses` only to IPs assigned to this host; do not duplicate addresses.

Initially use `EDGE_ROUTE_CAPACITY=0` and `backend.route_public_ips: []`. Full Route requires dedicated public IPv4 or IPv6 addresses, corresponding route inventory in Backend, and reviewed nftables forwarding rules; do not enable it on a single SNI IP without planning.

## 4. Start

For agents using native origin DNS TLS, complete the [certificate setup below](#cloudflare-dns-01-certificate-setup-debian-13) first and use `bash scripts/deploy.sh` (which automatically includes the TLS overlay), or use the explicit two-file Compose commands in the Gaming DNS resolver endpoint section. The following base-only startup commands are for agents without native TLS. Keep the TLS overlay on every subsequent Compose recreation for TLS-enabled agents.

```bash
docker compose -f docker-compose.yml config --quiet
docker compose -f docker-compose.yml up -d --build
docker compose -f docker-compose.yml ps
docker compose -f docker-compose.yml logs --tail=100 -f edge-agent
```

This container uses host networking and `NET_ADMIN`/`NET_RAW` privileges. Verify that port 443 is free first (`ss -lntp | grep ':443 '`). The supplied Compose file overrides the image user to UID 0:0; confirm required host networking capabilities and nftables access are actually available before enabling routing.

## 5. Verify

- Logs should show successful registration and periodic heartbeats to the control plane.
- On the central Backend/DNS Control admin diagnostics, confirm the expected agent ID, observed IP, advertised IPs, SNI status, last seen, and capacity.
- Verify TCP/443 from an external client and test a managed SNI domain end-to-end. Do not infer success solely from the container being up.
- Check `docker compose logs --tail=200 edge-agent` for TLS, authentication, port binding, and permission errors.

## 6. Troubleshooting

- TLS/connection refused: test from the edge host; the central server may not support hairpin NAT to its own public IP.
- HTTP 403: check edge **egress** IP against central `EDGE_AGENT_ALLOWED_IPS`, then regenerate and reload the central API vhosts; inspect Nginx access/error logs. An HTTP 403 is not proof of a token mismatch.
- HTTP 401: verify `DNS_CONTROL_AGENT_TOKEN` against DNS Control's registration token and `NETWORK_CONTROL_KEY` against Backend's network sync key, without printing secrets.
- Port 443 conflict: `ss -lntp | grep ':443 '`.
- Missing `${VARIABLE}`: update `.env.local`; do not disable strict config validation.
- After changing `.env.local`, recreate the container with `docker compose up -d --force-recreate`.

Do not expose the diagnostics API publicly. See the central platform's `docs/control-api-https.md` for certificate and allowlist setup.

## Backend agent-health registration

The Edge Agent now registers and heartbeats directly with Backend using `backend.url` (`WRAPLINK_BACKEND_URL`) and `backend.control_key` (`NETWORK_CONTROL_KEY`). Configure both even for SNI-only agents before enabling Backend-authoritative DNS snapshots. The key must match Backend `NETWORK_CONTROL_SYNC_KEY`; no separate agent-health secret is required. Check agent logs for `Backend health synchronization failed` and verify `network_agent_health` in Backend PostgreSQL. For Full Route, both the route-IP inventory heartbeat and agent-health heartbeat must remain fresh. See [coordinated rollout](https://github.com/Wraplink/backend/blob/master/docs/agent-registry-rollout.md).

## Optional private diagnostics API

Diagnostics are disabled by default and are **not required** for Backend agent registration or heartbeat reporting. To enable them, generate a random secret (`openssl rand -hex 32`), add `WRAPLINK_DIAGNOSTICS_TOKEN=<secret>` to the untracked `.env.local`, and update `config.yml`:

```yaml
diagnostics:
  enabled: true
  listen_address: "127.0.0.1:9091"
  token: "${WRAPLINK_DIAGNOSTICS_TOKEN}"
```

The shipped configuration uses an empty literal token and `enabled: false`; merely adding the environment variable does not enable diagnostics. Bind to loopback and access via SSH tunnel when needed; never publish this endpoint to the internet. Recreate the container after changing its configuration.


## Optional Online Users session disconnect (not production-ready)

The Edge Agent supports **opt-in** SNI session disconnect polling. Backend PR #109 and Edge Agent PR #66 are now merged. Keep this feature disabled in production until Backend migration `000094_network_sessions` is applied, secure per-agent credentials are provisioned, and authenticated session reporting and user/subscription attribution are verified.

On the **central platform**, `WRAPLINK_NETWORK_SESSIONS_ENABLED=false` is the default in `.env` and is passed to Backend by Compose. Setting it to `true` registers the agent report/command/ack endpoints; it does not automatically enable Edge Agent polling or reporting.

On each **edge host**, `WRAPLINK_SESSION_AGENT_TOKEN` is empty by default in `.env.example`. Only after provisioning a **distinct** token for that agent's Backend `network_agent_health.id` should you set it in the private `.env.local`. The Backend must store only the corresponding SHA-256 token digest in `network_session_agent_credentials`. Never copy the shared `NETWORK_CONTROL_KEY`, `NETWORK_CONTROL_SYNC_KEY`, or DNS Control registration token into this variable.

When configured, the SNI agent reports active sessions and polls `https://api.wraplink.ir/api/v1/internal/network/sessions/commands` every 10 seconds and acknowledges targeted disconnects. The URL must use HTTPS and the agent ID must match the Backend registration identity. If credentials or the endpoint are unavailable, polling fails; do not enable the token until the backend is ready. **Full Route targeted termination is not implemented by this opt-in setting.** SNI session snapshots are authenticated but live end-to-end disconnect verification, lifecycle end events, durable delivery, and counter reconciliation remain outstanding.

## Optional origin DNS delegation through DNS Control (experimental)

This feature is disabled by default. SNI lease activation normally
resolves upstream origin IPs using `edge.upstream_dns`. It can instead
request the origin address from DNS Control, which may itself delegate the
lookup to a configured Edge Agent resolver pool.

### 1. Set up a dedicated origin resolver Edge Agent

Generate a **new**, independent bearer token:

```bash
openssl rand -hex 32
```

Put the value in this agent's private `.env.local`:

```dotenv
DNS_ORIGIN_AGENT_TOKEN=<unique-random-secret>
```

Enable the optional listener in `config.yml`:

```yaml
origin_dns:
  enabled: true
  listen_address: "127.0.0.1:9092"
  token: "${DNS_ORIGIN_AGENT_TOKEN}"
```

This example is the legacy private HTTP listener. For direct HTTPS without a reverse proxy, follow the Gaming DNS resolver endpoint section below. Keep plaintext HTTP private.

Set `edge.upstream_dns` to **independent public or trusted recursive
resolvers**, never the WrapLink DNS Control service. Origin DNS currently
uses DNS-over-TCP to these upstreams: allow outbound TCP/53. The
configuration rejects loopback, unspecified, link-local and multicast
upstream addresses.

### 2. Configure DNS Control

Set `dns.origin_agent_url` to the HTTPS origin (or comma-separated HTTPS origins on DNS Control versions supporting multiple general endpoints) and
`dns.origin_agent_token` to the same secret in DNS Control's
`config.yaml`. See
[DNS Control setup](https://github.com/Wraplink/dns-control/blob/main/docs/new-dns-control-setup.md).

The agent's `origin_dns` listener and the `edge.origin_dns_mode`
switch are independent. You can run a dedicated origin-resolver agent
while keeping SNI proxy agents in local resolution mode.

### 3. Opt SNI proxy agents into DNS Control resolution

On an SNI proxy agent, configure:

```yaml
edge:
  origin_dns_mode: dns_control
```

The default is `local`. This switch uses the agent's existing
authenticated DNS Control API connection to request
`POST /api/v1/dns/origin-ipv4` with an IPv6 fallback through `POST /api/v1/dns/origin-ipv6`. DNS Control may delegate to its
configured origin resolver pool, if enabled. The option affects
SNI lease origin lookup; it does not change ordinary client DNS
answers or automatically select an agent for each lease.

### 4. Recreate, verify, and roll back

```bash
docker compose -f docker-compose.yml config --quiet
docker compose -f docker-compose.yml up -d --force-recreate edge-agent
docker compose -f docker-compose.yml logs --tail=100 edge-agent
```

Verify HTTPS and authentication from DNS Control to the agent's proxy,
then test origin resolution for a known valid domain and SNI forwarding
from an authorized client. Invalid domains such as
`ea.akamaihd.net` may still return NXDOMAIN; do not interpret that as
a failure of the delegation mechanism.

Roll back by restoring `edge.origin_dns_mode: local` on SNI agents,
disabling `dns.origin_agent_url` in DNS Control, and recreating the
services. Verify the selected deployment end-to-end before enabling production traffic.

**Secrets:** `DNS_ORIGIN_AGENT_TOKEN` is distinct from
`DNS_CONTROL_AGENT_TOKEN`, `DNS_CONTROL_API_TOKEN`,
`NETWORK_CONTROL_KEY`, and `WRAPLINK_SESSION_AGENT_TOKEN`.

## Enable IPv6

Upgrade the Edge Agents and DNS Control before enabling IPv6 entitlements or advertising IPv6 inventory. Apply Backend migration `000103_dual_stack_network` before using IPv6 saved addresses, approvals, or route assignments.

List the host's reachable IPv4 and IPv6 addresses under `edge.addresses`. Use a dual-stack SNI listener such as `"[::]:443"` on Linux and permit inbound IPv6 TCP/443. Keep the SNI addresses separate from the dedicated addresses listed under `backend.route_public_ips`.

For IPv6 Full Route, enable `net.ipv6.conf.all.forwarding=1` on the edge host and confirm that the host retains a working IPv6 default route. Configure IPv6 forwarding and source NAT in the host firewall or use automatic route egress on a host with an IPv6 Docker `DOCKER-USER` chain. The automatic setup uses `ip6tables` and an IPv6 gateway. If the gateway is ambiguous, set `edge.route_egress` for the assigned address. Verify the IPv6 lease and TCP and UDP traffic before using it with a console.

### Bind SNI to selected public IPs

On a host with multiple public IPs, configure explicit listeners under
`edge.sni.listen_addresses`. Replace these example addresses with addresses
assigned to the edge host.

```yaml
edge:
  addresses:
    - "192.0.2.10"
    - "2001:db8::10"
  sni:
    listen_addresses:
      - "192.0.2.10:443"
      - "[2001:db8::10]:443"
```

Merge the example into your existing `edge` and `sni` sections. A nonempty
`listen_addresses` list takes precedence over `listen_address`. The agent
advertises an SNI address only if it appears in both lists. All SNI listeners
share authorization and the configured connection limit. If a configured
address cannot be bound, startup fails.

With the repository's Docker Compose deployment, apply the change with
`docker compose up -d --build --no-deps edge-agent`. Verify the listening
addresses with `ss -lntp 'sport = :443'`.

## Optional shared allocation mode

Set `WRAPLINK_SHARED_ALLOCATIONS_ENABLED=true` in `.env.local` only during coordinated migration. Configure the backend HTTPS URL, `NETWORK_CONTROL_KEY` and individual `WRAPLINK_SESSION_AGENT_TOKEN` even for SNI-only agents and when disconnect polling is disabled. Existing DNS registration and entitlement synchronization remain in use; lease poll, report and renewal move to backend. Recreate the container and verify the shared backend allocation lifecycle startup log. See [platform migration](https://github.com/Wraplink/platform/blob/main/docs/shared-allocations-migration.md).

## Gaming DNS resolver endpoint

Native HTTPS requires no reverse proxy on the edge. Configure a public DNS-only hostname pointing to the edge and obtain a trusted certificate for it (for example via ACME DNS-01). Store the PEM full chain and private key in `./tls` in the edge-agent project directory, next to `config.yml`. Set the directory permissions to 0700 and private key to 0600. `docker-compose.tls.yml` mounts this directory read-only at `/etc/edge-agent/tls`. Set `EDGE_ORIGIN_TLS_DIR=./tls` in `.env.local` or leave it unset to use the default. An absolute certificate directory remains supported for existing deployments. Copy actual PEM files, not Certbot symlinks, and never commit the certificates or private key.

```yaml
origin_dns:
  enabled: true
  listen_address: "0.0.0.0:9092"
  token: "${DNS_ORIGIN_AGENT_TOKEN}"
  public_url: "${EDGE_ORIGIN_DNS_PUBLIC_URL}"
  allowed_ips:
    - "192.0.2.10"
  tls:
    enabled: true
    cert_file: "/etc/edge-agent/tls/fullchain.pem"
    key_file: "/etc/edge-agent/tls/privkey.pem"
```

Replace the example allowed IP with actual DNS Control egress addresses (IPv4, IPv6 or CIDR). Restrict TCP/9092 at the host firewall as well. Use a shared secret of at least 32 characters matching DNS Control. Set EDGE_ORIGIN_DNS_PUBLIC_URL to the trusted HTTPS origin, including port 9092, and explicitly configure the same URL in DNS_GAMING_EDGE_URLS or DNS_ORIGIN_AGENT_URL on DNS Control, as appropriate. Upgraded DNS Control supports multiple HTTPS endpoints in both variables with round-robin and failover. The public URL is diagnostic metadata only. Use independent local upstream resolvers.

```bash
docker compose --env-file .env.local -f docker-compose.yml -f docker-compose.tls.yml config --quiet
docker compose --env-file .env.local -f docker-compose.yml -f docker-compose.tls.yml up -d --build
```

Renew both PEM files in the mounted directory; new TLS handshakes reload the certificate pair. A mismatched or unreadable pair fails the handshake, so coordinate file replacement. Verify the hostname and trust chain from an authorized DNS Control host using openssl s_client with -verify_return_error and -verify_hostname. Legacy HTTP deployments can omit the TLS overlay and retain their existing private listener and external TLS termination. Do not send bearer tokens over public plaintext HTTP.


### Cloudflare DNS-01 certificate setup (Debian 13)

Run on the edge host. The example hostname is `edge-eu-02-resolver.wraplink.ir`; substitute your own hostname and addresses.

1. In Cloudflare DNS, create a DNS-only (gray cloud) A record pointing to the edge public IPv4. Add an AAAA record only if the endpoint is reachable over IPv6 and its firewall is configured. Do not proxy port 9092 through Cloudflare.
2. In Cloudflare API Tokens, create a token restricted to the relevant zone, with Zone / DNS / Edit and Zone / Zone / Read. Do not use the global API key.
3. Install Certbot and its Cloudflare plugin:

```bash
sudo apt update
sudo apt install -y certbot python3-certbot-dns-cloudflare
sudo install -d -m 700 /etc/letsencrypt
sudo test -e /etc/letsencrypt/cloudflare.ini || sudo install -m 600 /dev/null /etc/letsencrypt/cloudflare.ini
sudo chmod 600 /etc/letsencrypt/cloudflare.ini
sudoedit /etc/letsencrypt/cloudflare.ini
```

For a new credentials file, enter the following (do not overwrite an existing working credentials file with the install command):

```ini
dns_cloudflare_api_token = YOUR_CLOUDFLARE_API_TOKEN
```

```bash
sudo certbot certonly --dns-cloudflare \
  --dns-cloudflare-credentials /etc/letsencrypt/cloudflare.ini \
  --dns-cloudflare-propagation-seconds 60 \
  -d edge-eu-02-resolver.wraplink.ir \
  --agree-tos --no-eff-email -m admin@example.com
```

Replace the email with your real administrative address. DNS-01 does not require inbound TCP/80 or an Nginx server. Use the Let's Encrypt certificate, not a Cloudflare Origin CA certificate, for direct clients using the normal public trust store.

### Install and renew the certificate

Copy the issued certificate and private key into the project-local `./tls` directory, alongside `config.yml`. The renewal hook below performs the initial copy and refreshes the same files on every successful renewal. The supplied Compose file runs as root; if you override its user, grant that user narrowly scoped read access. The `tls/` directory is excluded from Git and Docker build contexts; never force-add its contents.

```bash
cd /opt/wraplink/edge-agent
sudo install -d -m 700 ./tls
sudo install -d -m 755 /etc/letsencrypt/renewal-hooks/deploy
sudo tee /etc/letsencrypt/renewal-hooks/deploy/wraplink-edge-origin.sh >/dev/null <<'EOF'
#!/bin/sh
set -eu
lineage=/etc/letsencrypt/live/edge-eu-02-resolver.wraplink.ir
[ "${RENEWED_LINEAGE:-}" = "$lineage" ] || exit 0
dest=/opt/wraplink/edge-agent/tls
install -m 644 "$lineage/fullchain.pem" "$dest/fullchain.pem.new"
install -m 600 "$lineage/privkey.pem" "$dest/privkey.pem.new"
mv -f "$dest/fullchain.pem.new" "$dest/fullchain.pem"
mv -f "$dest/privkey.pem.new" "$dest/privkey.pem"
EOF
sudo chmod 700 /etc/letsencrypt/renewal-hooks/deploy/wraplink-edge-origin.sh
sudo env RENEWED_LINEAGE=/etc/letsencrypt/live/edge-eu-02-resolver.wraplink.ir \
  /etc/letsencrypt/renewal-hooks/deploy/wraplink-edge-origin.sh
sudo systemctl enable --now certbot.timer
sudo certbot renew --dry-run
```

If your checkout is not `/opt/wraplink/edge-agent`, adjust both the `cd` command and the absolute `dest` in the hook to your actual project directory (Certbot renewal hooks can run from a different working directory). Adjust the lineage if Certbot reports a different certificate name. The hook copies real PEM files and replaces each file separately; a handshake during the brief replacement window can fail. The agent reloads the pair on new handshakes. The dry run verifies ACME renewal, not the deploy hook; the manual invocation above verifies the copy operation.

After the initial hook invocation, verify that both files exist:

```bash
sudo ls -l ./tls/fullchain.pem ./tls/privkey.pem
```

The project layout should be:

```text
edge-agent/
├── config.yml
├── .env.local
└── tls/
    ├── fullchain.pem
    └── privkey.pem
```

Add to the private `.env.local`:

```dotenv
EDGE_ORIGIN_TLS_DIR=./tls
EDGE_ORIGIN_DNS_PUBLIC_URL=https://edge-eu-02-resolver.wraplink.ir:9092
DNS_ORIGIN_AGENT_TOKEN=<shared-secret-at-least-32-characters>
```

Use the native TLS YAML and Compose overlay above. Retain the overlay on subsequent recreations. Restrict inbound TCP/9092 (both address families) to the actual DNS Control egress addresses at the provider/host firewall and in `origin_dns.allowed_ips`. Keep TCP/443 available for authorized SNI clients. Never print the complete interpolated Compose configuration or commit credentials.

From the authorized DNS Control host:

```bash
openssl s_client -connect edge-eu-02-resolver.wraplink.ir:9092 \
  -servername edge-eu-02-resolver.wraplink.ir \
  -verify_hostname edge-eu-02-resolver.wraplink.ir \
  -verify_return_error -brief </dev/null
curl -4 -sS --noproxy '*' --connect-timeout 5 --max-time 10 \
  -o /dev/null -w 'HTTP status: %{http_code}\n' \
  -X POST https://edge-eu-02-resolver.wraplink.ir:9092/api/v1/dns/resolve
```

Expect certificate verification success and HTTP 401 without a token. HTTP 403 indicates source authorization failure. Neither test alone proves authenticated DNS resolution; test Gaming A/AAAA queries from an entitled client after configuring the platform. See the [platform HTTPS guide](https://github.com/Wraplink/platform/blob/main/docs/control-api-https.md#cloudflare-dns-01-for-edge-origin-resolvers).

## Gaming mode and global block policies

Enable dynamic Gaming forwarding only after upgrading DNS Control and the backend to compatible versions. Keep the existing listener addresses and limits, and add these properties under `edge.sni`:

```yaml
gaming_dynamic: true
block_list_ttl: 45s
```

Optionally override the TTL in `.env.local`:

```dotenv
EDGE_SNI_BLOCK_LIST_TTL=45s
```

Docker Compose passes this variable through the existing env_file. The TTL must exceed the agent heartbeat interval. The default is 45 seconds. An explicit empty block snapshot clears restrictions; an omitted snapshot does not refresh freshness. Dynamic Gaming-enabled proxies deny SNI forwarding when the snapshot is missing or expired. Parent-domain blocks override child routing policies in both connection modes. Newly blocked SNI sessions are closed.

Use independent origin DNS resolvers and exclude all edge and infrastructure addresses from dynamic origin forwarding. Gaming DNS rewriting and SNI forwarding support TLS connections on TCP/443; arbitrary UDP, non-TLS traffic and hardcoded destination IPs require separate routing support.

After the coordinated upgrade, recreate the edge container:

```bash
docker compose up -d --build --force-recreate edge-agent
docker compose logs --tail=100 edge-agent
```

Before enabling production traffic, verify an entitled client's blocked domain returns REFUSED with no answers, a blocked subdomain is denied even with a child routing policy, an allowed domain returns the expected edge addresses, and existing blocked TLS sessions terminate. Do not treat successful DNS resolution alone as proof that a game is reachable.

The local gaming_dynamic option advertises capability only. Registered heartbeats supply gaming_policies and gaming_hijack_all. Missing policy maps deny dynamic SNI. Explicit Gaming names, wildcard exceptions and parent policies take priority. Dynamic sessions close when no longer allowed. Verify direct TLS rejection under Selective even with a valid Gaming grant. A dynamic origin lookup should occur only for an unmatched name under Hijack All.

Drain old nodes before upgrading agents and controllers together. Old controllers can issue unusable dynamic answers to upgraded agents. Old agents ignore the gate. Wait for fresh policy heartbeats and cached DNS expiry before reopening traffic. Keep the usage outbox, reservations and identity across rollback. See DNS Control docs/gaming-strategy.md for the full sequence and console checks.

## Affinity readiness

Configure edge.addresses and SNI listeners together. Registration reports the same listener-supported address set used by the SNI allocator. Use explicit listen_addresses for exact per-IP binding. A single IPv4 listener excludes IPv6. Keep Full Route inventory separate. Check successful listener startup, SNI capacity, authenticated health registration and live shared lease activation before enabling affinity. Verify each advertised IP is assigned or correctly NAT-mapped, reachable through the firewall and serves a controlled TLS origin from an external dual-stack client. Diagnostic advertisements alone do not prove reachability. Verify UDP on an assigned Full Route independently. Drain an agent in Admin → Config → Edge failover before planned maintenance, allow cached answers and active sessions to finish, and retain journals through restart.
