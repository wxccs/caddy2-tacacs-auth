#!/usr/bin/env bash
# Build the integration environment, run the tagged Go tests against it, then
# tear it down. Proxy defaults are inherited from the environment (see
# docker-compose.yml).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"

COMPOSE="docker compose -f $SCRIPT_DIR/docker-compose.yml"

cleanup() {
	echo "==> tearing down"
	$COMPOSE down -v
}
trap cleanup EXIT

echo "==> building and starting environment"
$COMPOSE up -d --build

echo "==> running integration tests"
# TestMain waits for the Caddy /health endpoint before the suite runs.
CADDY_URL="${CADDY_URL:-http://localhost:${CADDY_HOST_PORT:-38080}}" \
	go test -C "$REPO_DIR" -tags integration -count=1 -v ./test
