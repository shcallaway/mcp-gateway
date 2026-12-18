#!/usr/bin/env bash
# Assembles the dashboard's Railway deploy bundle (the tailnet node `gateway`):
# the already-built Vite dist + the dependency-free static server + a
# Dockerfile. Credential-free: no dependency install at deployment time.
#
#   scripts/assemble-web-bundle.sh <built dist dir> <output dir>
set -euo pipefail
dist="${1:?built dist dir}"
out="${2:?output dir}"
here="$(cd "$(dirname "$0")/.." && pwd)"
test -f "$dist/index.html" || { echo "no index.html in $dist" >&2; exit 1; }
rm -rf "$out"
mkdir -p "$out"
cp -R "$dist" "$out/dist"
cp "$here/apps/web/server/static-server.ts" "$out/server.ts"
cp "$here/apps/web/server/runtime-config.ts" "$out/runtime-config.ts"
cp "$here/apps/web/server/Dockerfile" "$out/Dockerfile"
cp "$here/apps/web/server/railway.toml" "$out/railway.toml"
echo "web bundle ready in $out ($(find "$out" -type f | wc -l) files)"
