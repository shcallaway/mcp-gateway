FROM tailscale/tailscale:v1.106.6@sha256:b6f00ab1c0a8423591e587847c58ac21f64c043fc644a161a7f85791dbd94f45 AS tailscale

FROM oven/bun:1.4.5-slim@sha256:b780593f3e10918cbdaec3d5a08d52224b9198069a65eb47812085c2ec007643
WORKDIR /app
ENV NODE_ENV=production

# Tailscale for reaching upstreams on a private tailnet. The API spawns
# tailscaled at runtime from stored settings (src/tailnet.ts); userspace
# networking, no TUN device.
COPY --from=tailscale /usr/local/bin/tailscaled /usr/local/bin/tailscale /usr/local/bin/

# Install only the API and agent dependencies; workspace manifests keep the lockfile valid.
COPY --chown=bun:bun package.json bun.lock ./
COPY --chown=bun:bun apps/api/package.json apps/api/
COPY --chown=bun:bun apps/agent/package.json apps/agent/
COPY --chown=bun:bun apps/web/package.json apps/web/
COPY --chown=bun:bun packages/shared/package.json packages/shared/
RUN bun install --production --frozen-lockfile --filter api --filter agent

COPY --chown=bun:bun apps/api apps/api
COPY --chown=bun:bun packages/shared packages/shared
COPY --chown=bun:bun tsconfig.base.json ./

EXPOSE 3001
USER bun
CMD ["bun", "--preload", "./apps/api/vendor/mcp-kit-telemetry.mjs", "apps/api/src/index.ts"]
