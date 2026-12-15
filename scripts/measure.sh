#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
image=${1:-vaultmcp:local}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
scripts/gen-token.sh "$work/token"
rustc --edition=2024 -C target-feature=+crt-static scripts/unlock.rs -o "$work/unlock"
cargo build --locked --example seed
size=$(docker image inspect --format '{{.Size}}' "$image")
compressed=$(docker save "$image" | gzip -c | wc -c)
printf '| Recurso | Bytes |\n|---|---:|\n| Imagen (docker image inspect) | %s |\n| Imagen gzip | %s |\n' "$size" "$compressed"
python3 -u scripts/measure.py "$image" "$work" "${CARGO_TARGET_DIR:-target}/debug/examples/seed"
