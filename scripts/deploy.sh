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

compose=(docker compose -f docker-compose.yml)
"${compose[@]}" config --quiet
"${compose[@]}" up -d --build --wait --wait-timeout 120
"${compose[@]}" ps
