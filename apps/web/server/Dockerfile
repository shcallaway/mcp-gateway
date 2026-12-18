# Deploy bundle for the dashboard's tailnet node (see scripts/assemble-web-bundle.sh):
# this file, server.ts, runtime-config.ts, and dist/ sit side by side.
FROM oven/bun:1.4.5-slim@sha256:b780593f3e10918cbdaec3d5a08d52224b9198069a65eb47812085c2ec007643
WORKDIR /app
ENV NODE_ENV=production PORT=8080
COPY --chown=bun:bun server.ts runtime-config.ts ./
COPY --chown=bun:bun dist ./dist
USER bun
EXPOSE 8080
CMD ["bun", "server.ts"]
