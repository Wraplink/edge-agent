#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

if [[ ${1:-} == --help && $# == 1 ]]; then
  echo "Usage: bash scripts/deploy.sh"
  exit 0
fi
if (( $# != 0 )); then
  echo "Usage: bash scripts/deploy.sh" >&2
  exit 2
fi

for file in .env.local config.yml; do
  if [[ ! -f "$file" || ! -r "$file" || ! -s "$file" ]]; then
    echo "Missing, empty or unreadable configuration: $file" >&2
    exit 1
  fi
done

# Use the same environment for Compose interpolation and the service.
compose=(docker compose --env-file .env.local -f docker-compose.yml)
# Ask Compose to resolve dotenv values instead of sourcing shell code.
compose_env=$("${compose[@]}" config --environment)
tls_dir=$(printf '%s\n' "$compose_env" | sed -n 's/^EDGE_ORIGIN_TLS_DIR=//p')
unset compose_env
# An explicit directory opts in; existing default certificates also opt in.
if [[ -n "$tls_dir" || -e ./tls/fullchain.pem || -L ./tls/fullchain.pem || -e ./tls/privkey.pem || -L ./tls/privkey.pem ]]; then
  tls_dir=${tls_dir:-./tls}
  for file in "$tls_dir/fullchain.pem" "$tls_dir/privkey.pem"; do
    if [[ ! -f "$file" || ! -r "$file" || ! -s "$file" ]]; then
      echo "Missing, empty or unreadable Origin DNS TLS file: $file" >&2
      exit 1
    fi
  done
  compose+=(-f docker-compose.tls.yml)
fi
"${compose[@]}" config --quiet
"${compose[@]}" build edge-agent
"${compose[@]}" run --rm --no-deps edge-agent -config /etc/edge-agent/config.yml -check-accounting
"${compose[@]}" up -d --no-build --wait --wait-timeout 120
"${compose[@]}" ps
