# Independent forwarding monitoring

Run the monitor on a host outside the edge dataplane. Use a dedicated, explicitly provisioned controlled route to an independent echo destination. Never replace a customer assignment or probe arbitrary game endpoints. Without a safe route, leave health unverified.

## Echo destination

Set ECHO_BIND_IP to an address on the echo host and ECHO_ALLOWED_SOURCES to the actual source IPs seen after forwarding/SNAT (comma separated). Restrict TCP and UDP port 19090 at the host/network firewall to those sources. Verify Docker port publishing preserves the expected source addresses.

```sh
docker compose -f compose.echo.yml up -d --build
```

## Backend

Generate a dedicated secret with `openssl rand -hex 32`. Set WRAPLINK_FORWARDING_MONITOR_KEY in the backend environment and on the monitor only. Do not commit the secret. Apply migration 000110 before starting the updated backend. Ensure the HTTPS reverse proxy permits POST /api/v1/internal/network/agents/forwarding-health from the monitor. Do not expose other internal endpoints or reuse the network-control key.

## Monitoring host

Set MONITOR_AGENT_ID, MONITOR_ADDRESS (controlled route IP:port), MONITOR_BACKEND (HTTPS base URL), and WRAPLINK_FORWARDING_MONITOR_KEY in a protected environment file. Then run:

```sh
docker compose --env-file .env.monitoring -f compose.monitoring.yml up -d --build
docker compose --env-file .env.monitoring -f compose.monitoring.yml logs -f
```

Both protocols are probed sequentially, with a 30-second delay between cycles. Two successes confirm health; three failures mark unhealthy. Reports older than 120 seconds are unverified. Report delivery failures are not proof of forwarding failure. Verify results in Admin Network route inventory. Stop monitoring before withdrawing or repurposing the controlled route.

Gaming DNS and SNI checks are separate capabilities; TCP/UDP echo results do not establish their health.
