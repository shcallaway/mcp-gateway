-- Loopback OAuth (PRDs/MCP gateway loopback OAuth). Additive and idempotent.
ALTER TABLE "upstreams" ADD COLUMN IF NOT EXISTS "oauth_redirect_mode" text DEFAULT 'gateway' NOT NULL;
