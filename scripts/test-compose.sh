#!/usr/bin/env bash
# Prueba local, sin contactar al servidor de bóveda.
set -euo pipefail
cd "$(dirname "$0")/.."
dir=$(mktemp -d)
export VAULTMCP_TOKEN_PATH="$dir/token"
export VAULTMCP_IMAGE=${1:-vaultmcp:local}
export VAULTMCP_SERVER_URL=http://127.0.0.1:9
compose=(docker compose -p "vaultmcp-smoke-${RANDOM}-$$" --env-file deploy/.env.example --profile vaultmcp)
cleanup() {
    "${compose[@]}" -f deploy/docker-compose.yml down
    rm -rf "$dir"
}
trap cleanup EXIT
scripts/gen-token.sh "$dir/token"
test "$(stat -c %a "$dir/token")" = 600
grep -Eq '^[a-zA-Z0-9_-]{43}$' "$dir/token"
if scripts/gen-token.sh "$dir/token" 2>/dev/null; then exit 1; fi
docker run --rm --platform "$(docker image inspect -f '{{.Os}}/{{.Architecture}}' "$VAULTMCP_IMAGE")" --network none -v "$dir:/fixture" \
    alpine:3.21@sha256:bc21487101ae47172509130ee1092cc273a831968d64b617776d1f69c81e42ab \
    chown 65532:65532 /fixture/token
"${compose[@]}" -f deploy/docker-compose.vaultwarden.yml config -q
dc=("${compose[@]}" -f deploy/docker-compose.yml)
"${dc[@]}" up --wait --wait-timeout 45 vaultmcp
cid=$("${dc[@]}" ps -q vaultmcp)
test "$(docker inspect -f '{{.Config.User}} {{.HostConfig.ReadonlyRootfs}}' "$cid")" = "65532:65532 true"
test "$(docker inspect -f '{{eq .HostConfig.Memory .HostConfig.MemorySwap}}' "$cid")" = true
test "$("${dc[@]}" exec -T vaultmcp vaultmcp status)" = locked
echo "healthy, locked"
"${dc[@]}" stop vaultmcp
test "$(docker inspect -f '{{.State.ExitCode}}' "$cid")" = 0
docker logs "$cid" 2>&1 | grep -F 'stopped, session locked'
