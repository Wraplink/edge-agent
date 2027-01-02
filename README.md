# WrapLink Edge Agent

Standalone SNI forwarding and Full Route agent. Requires a compatible WrapLink platform, Linux host, Docker Engine and Docker Compose v2 with support for `up --wait`.

## Fresh installation

Install Docker Engine and the Compose plugin using the [official Debian guide](https://docs.docker.com/engine/install/debian/). Configure the platform agent token, control key and control API allowlist before admitting traffic.

```bash
git clone git@github.com:Wraplink/edge-agent.git
cd edge-agent
umask 077
cp -n config.yml.example config.yml
touch .env.local
chmod 600 .env.local config.yml
```

Edit `.env.local` with the actual deployment values:

```dotenv
DNS_CONTROL_API_URL=https://dns-api.example.com
DNS_CONTROL_AGENT_TOKEN=REPLACE_ME
WRAPLINK_BACKEND_URL=https://api.example.com
NETWORK_CONTROL_KEY=REPLACE_ME
EDGE_AGENT_ID=edge-eu-01
EDGE_AGENT_REGION=eu-1
EDGE_PUBLIC_IP=192.0.2.10
EDGE_SNI_CAPACITY=1000
EDGE_ROUTE_CAPACITY=0
EDGE_SNI_ENABLED=true
EDGE_SNI_LISTEN_ADDRESS=0.0.0.0:443
```

Replace example addresses and secrets. Choose a unique agent ID. Configure capacities for the intended role. For Full Route, configure dedicated route IPs assigned to the host, forwarding and firewall policy; the Backend URL and control key are required. Review config.yml for optional gaming, origin DNS and diagnostics settings. Keep diagnostics private and use independent origin resolvers, not the hijacking listener. Never commit secrets.

The Compose service uses host networking and runs as root with NET_ADMIN and NET_RAW for nftables. Restrict host access and open only the required listener ports. Preserve these settings.

## Deploy

```bash
bash scripts/deploy.sh
```

The script validates that local configuration files exist and are readable and nonempty, validates Compose configuration, builds the local image, starts or recreates the service, waits for Compose startup and prints status. It does not create or overwrite configuration files, pull Git changes or remove volumes. Unlike Edge Proxy, the existing Edge Agent Compose file is build-only, so there is no registry-image option.

For Origin DNS TLS, set `EDGE_ORIGIN_TLS_DIR=./tls` in .env.local (or use an absolute certificate directory), and install readable, nonempty fullchain.pem and privkey.pem there. The deploy script automatically includes docker-compose.tls.yml when this variable is set or either default certificate file exists. It validates both files before starting. Non-TLS nodes without these settings or files continue to use the base Compose file. Ensure certificate symlink targets are accessible inside the container.

## Upgrade

Use a maintenance window: recreating the agent can interrupt active connections. Back up config.yml and .env.local securely outside the checkout, and record the current commit. Review changes to config.yml.example and platform compatibility before upgrading.

```bash
git status --short
git pull --ff-only origin main
bash scripts/deploy.sh
```

Do not overwrite existing configuration with examples. If the upgrade fails, review logs and redeploy the previous approved commit with its compatible configuration. Do not flush host nftables rules as a routine rollback.

## Verify

```bash
docker compose -f docker-compose.yml ps
docker compose -f docker-compose.yml logs --tail=100 edge-agent
```

The existing Compose file has no healthcheck, so successful startup is not proof of readiness. Verify agent registration and fresh heartbeats in the platform, expected capacities and IPs, and actual SNI or Full Route traffic from an authorized test client before admitting production traffic. Check nftables and usage accounting for Full Route nodes.

## Metered Gaming and Developer edges

Upgrade Backend first. Provision a unique session agent token and HTTPS Backend URL.
Drain existing connections and legacy reports before switching a node. Set
`WRAPLINK_REQUIRE_SHARED_EDGE_QUOTA=true` in its .env.local to require shared
reservations for every enabled service. Route capacity also requires shared
allocations, a control key, dedicated route addresses, legacy route reporting
disabled and local OUTPUT DNAT off. Keep the existing per-service switches for
staged deployments. The global requirement takes precedence.

The standalone Compose volume persists /var/lib/edge-agent/usage. Existing
config.yml files work without editing. An explicit backend.usage_outbox_dir
takes precedence over EDGE_USAGE_OUTBOX_DIR and the shared quota default.
Mount custom directories persistently. Never share a journal across agents.
Before adding the volume on an existing host, preserve any journal in the old
container and restore it under the same agent identity before resuming.
Check startup accounting flags and edge accounting sync logs after a test
transfer. An interrupted armed write or lost kernel counter requires audited
reconciliation. Never delete an outstanding journal to release a hold.

### Accounting preflight

With the existing config.yml and .env.local preserved, run

```sh
docker compose --env-file .env.local build edge-agent
docker compose --env-file .env.local run --rm --no-deps edge-agent -check-accounting
```

Deployment now runs this check before replacement. Enable strict mode after
provisioning a separate session credential and shared allocation support.
Legacy drain requires EDGE_USAGE_OUTBOX_DIR=/var/lib/edge-agent/usage and
the matching NETWORK_USAGE_INGEST_KEY. Full Route drain also requires
backend.route_usage_enabled in existing YAML. Keep the volume and the same
agent ID through cutover. Unknown writes and lost counters require review
in Backend's admin network usage holds endpoint.

## Gaming DNS strategy

See [Gaming forwarding](docs/new-agent-setup.md#gaming-mode-and-global-block-policies). Dynamic capability requires explicit authorization from DNS Control.

## Administrative lifecycle

Upgrade with Backend schema 152 and DNS Control before operating the switch. Keep the stable agent ID and existing Backend health and shared allocation credentials. A disabled heartbeat releases forwarding leases and clears entitlement grants. Registration and health reports continue. The next successful poll acknowledges the applied revision. Confirm inventory and listener readiness before enabling. TCP and UDP flows may need to reconnect. A failed control cycle clears access rather than extending stale grants.

## Centralized provisioning

See the [Platform operator guide](https://github.com/Wraplink/platform/blob/main/docs/node-provisioning.md) before installing or upgrading. Preserve existing IDs and environment files. Stage existing DNS identities on schema 152 before Backend migration 153. New registrations on the upgraded Backend remain disabled while heartbeats and configuration sync continue. Complete controlled validation from Platform, then explicitly enable in Network administration or the wizard. Never store real environment files, private keys or inventory in Git.
Before pulling this release, save .env.local outside the checkout with owner-only permissions. This release removes the tracked copy. Restore your per-host file after checkout and rotate any credentials previously committed.
