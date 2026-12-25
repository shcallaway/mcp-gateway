FROM tailscale/tailscale:v1.106.5@sha256:9119cc18a8d35d208f30dab95072c4311516c05f2419bc58b6f380008d10b387 AS tailscale

FROM oven/bun:1.5.0-slim@sha256:87bb0c95059d336a4f0eeb75385e4035a6027e7323ac0d91587c2fa83e44123d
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

EXPOSE 3001
USER bun
CMD ["bun", "--preload", "./apps/api/vendor/mcp-kit-telemetry.mjs", "apps/api/src/index.ts"]
