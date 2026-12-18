#!/usr/bin/env bash
# Create a Vercel Build Output API deployment without reading production env.
set -euo pipefail
dist="${1:?built dist dir}"
out="${2:?deployment dir}/.vercel/output"
here="$(cd "$(dirname "$0")/.." && pwd)"
test -f "$dist/index.html"
mkdir -p "$out/static" "$out/functions"
cp -R "$dist/." "$out/static/"
rm "$out/static/index.html" "$out/static/config.js"
for kind in config shell; do
  fn="$out/functions/gateway-$kind.func"
  mkdir -p "$fn"
  bun build --target node --format cjs "$here/apps/web/server/vercel.ts" --outfile "$fn/server.cjs"
  if [[ "$kind" == shell ]]; then
    printf '%s\n' 'module.exports = require("./server.cjs").serve(require("node:path").join(__dirname, "index.html"));' > "$fn/index.cjs"
  else
    printf '%s\n' 'module.exports = require("./server.cjs").serve();' > "$fn/index.cjs"
  fi
  printf '%s\n' '{"runtime":"nodejs24.x","handler":"index.cjs","launcherType":"Nodejs"}' > "$fn/.vc-config.json"
done
cp "$dist/index.html" "$out/functions/gateway-shell.func/index.html"
printf '%s\n' '{"version":3,"routes":[{"src":"/config\\.js","dest":"/gateway-config"},{"src":"/index\\.html","dest":"/gateway-shell"},{"handle":"filesystem"},{"src":"/assets/.*","status":404},{"src":"/.*","dest":"/gateway-shell"}]}' > "$out/config.json"
