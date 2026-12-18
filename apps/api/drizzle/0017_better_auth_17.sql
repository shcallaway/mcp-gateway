-- better-auth 1.6 -> 1.7: the `mcp` plugin is gone; inbound MCP OAuth now runs on
-- @better-auth/oauth-provider + jwt. The 1.6 tables are kept as legacy_* (read-only)
-- and their clients, consents and unexpired refresh tokens are copied into the new
-- tables, so existing claude.ai connectors keep working without reconnecting.
-- Secrets and tokens are stored the way oauth-provider stores them: base64url(sha256()).
ALTER TABLE "oauth_client_policies" DROP CONSTRAINT "oauth_client_policies_client_id_oauth_application_client_id_fk";
--> statement-breakpoint
ALTER TABLE "oauth_access_token" RENAME TO "legacy_oauth_access_token";
--> statement-breakpoint
ALTER TABLE "legacy_oauth_access_token" RENAME CONSTRAINT "oauth_access_token_pkey" TO "legacy_oauth_access_token_pkey";
--> statement-breakpoint
ALTER TABLE "legacy_oauth_access_token" RENAME CONSTRAINT "oauth_access_token_access_token_unique" TO "legacy_oauth_access_token_access_token_unique";
--> statement-breakpoint
ALTER TABLE "legacy_oauth_access_token" RENAME CONSTRAINT "oauth_access_token_refresh_token_unique" TO "legacy_oauth_access_token_refresh_token_unique";
--> statement-breakpoint
ALTER TABLE "legacy_oauth_access_token" DROP CONSTRAINT "oauth_access_token_client_id_oauth_application_client_id_fk";
--> statement-breakpoint
ALTER TABLE "legacy_oauth_access_token" RENAME CONSTRAINT "oauth_access_token_user_id_user_id_fk" TO "legacy_oauth_access_token_user_id_user_id_fk";
--> statement-breakpoint
ALTER INDEX "oauth_access_token_client" RENAME TO "legacy_oauth_access_token_client";
--> statement-breakpoint
ALTER INDEX "oauth_access_token_user" RENAME TO "legacy_oauth_access_token_user";
--> statement-breakpoint
ALTER TABLE "oauth_consent" RENAME TO "legacy_oauth_consent";
--> statement-breakpoint
ALTER TABLE "legacy_oauth_consent" RENAME CONSTRAINT "oauth_consent_pkey" TO "legacy_oauth_consent_pkey";
--> statement-breakpoint
ALTER TABLE "legacy_oauth_consent" DROP CONSTRAINT "oauth_consent_client_id_oauth_application_client_id_fk";
--> statement-breakpoint
ALTER TABLE "legacy_oauth_consent" RENAME CONSTRAINT "oauth_consent_user_id_user_id_fk" TO "legacy_oauth_consent_user_id_user_id_fk";
--> statement-breakpoint
ALTER INDEX "oauth_consent_client" RENAME TO "legacy_oauth_consent_client";
--> statement-breakpoint
ALTER INDEX "oauth_consent_user" RENAME TO "legacy_oauth_consent_user";
--> statement-breakpoint
ALTER TABLE "oauth_application" RENAME TO "legacy_oauth_application";
--> statement-breakpoint
ALTER TABLE "legacy_oauth_application" RENAME CONSTRAINT "oauth_application_pkey" TO "legacy_oauth_application_pkey";
--> statement-breakpoint
ALTER TABLE "legacy_oauth_application" RENAME CONSTRAINT "oauth_application_client_id_unique" TO "legacy_oauth_application_client_id_unique";
--> statement-breakpoint
ALTER TABLE "legacy_oauth_application" RENAME CONSTRAINT "oauth_application_user_id_user_id_fk" TO "legacy_oauth_application_user_id_user_id_fk";
--> statement-breakpoint
ALTER INDEX "oauth_application_user" RENAME TO "legacy_oauth_application_user";
--> statement-breakpoint
CREATE TABLE "jwks" (
	"id" text PRIMARY KEY NOT NULL,
	"public_key" text NOT NULL,
	"private_key" text NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	"expires_at" timestamp with time zone,
	"alg" text,
	"crv" text
);
--> statement-breakpoint
CREATE TABLE "oauth_access_token" (
	"id" text PRIMARY KEY NOT NULL,
	"token" text NOT NULL,
	"client_id" text NOT NULL,
	"session_id" text,
	"user_id" text,
	"reference_id" text,
	"authorization_code_id" text,
	"resources" text[],
	"requested_user_info_claims" text[],
	"refresh_id" text,
	"expires_at" timestamp with time zone NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	"revoked" timestamp with time zone,
	"confirmation" jsonb,
	"scopes" text[] NOT NULL,
	CONSTRAINT "oauth_access_token_token_unique" UNIQUE("token")
);
--> statement-breakpoint
CREATE TABLE "oauth_client" (
	"id" text PRIMARY KEY NOT NULL,
	"client_id" text NOT NULL,
	"client_secret" text,
	"client_discovery_id" text,
	"disabled" boolean DEFAULT false,
	"skip_consent" boolean,
	"enable_end_session" boolean,
	"subject_type" text,
	"scopes" text[],
	"client_credentials_scopes" text[],
	"user_id" text,
	"created_at" timestamp with time zone DEFAULT now(),
	"updated_at" timestamp with time zone DEFAULT now(),
	"name" text,
	"uri" text,
	"icon" text,
	"contacts" text[],
	"tos" text,
	"policy" text,
	"software_id" text,
	"software_version" text,
	"software_statement" text,
	"redirect_uris" text[] NOT NULL,
	"post_logout_redirect_uris" text[],
	"backchannel_logout_uri" text,
	"backchannel_logout_session_required" boolean,
	"token_endpoint_auth_method" text,
	"application_type" text,
	"jwks" text,
	"jwks_uri" text,
	"grant_types" text[],
	"response_types" text[],
	"require_pkce" boolean,
	"dpop_bound_access_tokens" boolean DEFAULT false,
	"reference_id" text,
	"metadata" jsonb,
	CONSTRAINT "oauth_client_client_id_unique" UNIQUE("client_id")
);
--> statement-breakpoint
CREATE TABLE "oauth_client_assertion" (
	"id" text PRIMARY KEY NOT NULL,
	"expires_at" timestamp with time zone NOT NULL
);
--> statement-breakpoint
CREATE TABLE "oauth_client_resource" (
	"id" text PRIMARY KEY NOT NULL,
	"client_id" text NOT NULL,
	"resource_id" text NOT NULL,
	"metadata" jsonb,
	"created_at" timestamp with time zone DEFAULT now()
);
--> statement-breakpoint
CREATE TABLE "oauth_consent" (
	"id" text PRIMARY KEY NOT NULL,
	"client_id" text NOT NULL,
	"user_id" text,
	"reference_id" text,
	"resources" text[],
	"requested_user_info_claims" text[],
	"scopes" text[] NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	"updated_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE TABLE "oauth_refresh_token" (
	"id" text PRIMARY KEY NOT NULL,
	"token" text NOT NULL,
	"client_id" text NOT NULL,
	"session_id" text,
	"user_id" text NOT NULL,
	"reference_id" text,
	"authorization_code_id" text,
	"resources" text[],
	"requested_user_info_claims" text[],
	"expires_at" timestamp with time zone NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	"revoked" timestamp with time zone,
	"rotated_at" timestamp with time zone,
	"rotation_replay_response" text,
	"rotation_replay_expires_at" timestamp with time zone,
	"auth_time" timestamp with time zone,
	"confirmation" jsonb,
	"scopes" text[] NOT NULL,
	CONSTRAINT "oauth_refresh_token_token_unique" UNIQUE("token")
);
--> statement-breakpoint
CREATE TABLE "oauth_resource" (
	"id" text PRIMARY KEY NOT NULL,
	"identifier" text NOT NULL,
	"name" text NOT NULL,
	"access_token_ttl" integer,
	"refresh_token_ttl" integer,
	"signing_algorithm" text,
	"signing_key_id" text,
	"allowed_scopes" text[],
	"custom_claims" jsonb,
	"dpop_bound_access_tokens_required" boolean DEFAULT false,
	"disabled" boolean DEFAULT false,
	"created_at" timestamp with time zone DEFAULT now(),
	"updated_at" timestamp with time zone DEFAULT now(),
	"policy_version" integer DEFAULT 0,
	"metadata" jsonb,
	CONSTRAINT "oauth_resource_identifier_unique" UNIQUE("identifier")
);
--> statement-breakpoint
-- Clients keep their client_id; confidential secrets are hashed. 1.6 took the secret
-- via Basic or POST, so app.ts moves a POSTed secret to Basic for these clients.
INSERT INTO "oauth_client" ("id","client_id","client_secret","disabled","scopes","user_id","created_at","updated_at","name","icon","redirect_uris","token_endpoint_auth_method","grant_types","response_types","require_pkce","metadata")
SELECT "id", "client_id",
  CASE WHEN "type" = 'public' OR coalesce("client_secret", '') = '' THEN NULL
    ELSE rtrim(translate(encode(sha256(convert_to("client_secret", 'UTF8')), 'base64'), '+/', '-_'), '=') END,
  "disabled", ARRAY['openid','profile','email','offline_access'], "user_id", "created_at", "updated_at", "name", "icon",
  string_to_array("redirect_urls", ','),
  CASE WHEN "type" = 'public' OR coalesce("client_secret", '') = '' THEN 'none' ELSE 'client_secret_basic' END,
  ARRAY['authorization_code','refresh_token'], ARRAY['code'], true,
  jsonb_build_object('legacy_mcp', true)
FROM "legacy_oauth_application";
--> statement-breakpoint
INSERT INTO "oauth_consent" ("id","client_id","user_id","scopes","created_at","updated_at")
SELECT "id", "client_id", "user_id", string_to_array("scopes", ' '), "created_at", "updated_at"
FROM "legacy_oauth_consent" WHERE "consent_given";
--> statement-breakpoint
-- Unexpired refresh tokens (digest) of offline_access grants (1.6 refused the rest).
-- resources stays NULL: app.ts binds refreshes to <API_URL>/mcp, so the rotated
-- tokens are audience-bound JWTs.
INSERT INTO "oauth_refresh_token" ("id","token","client_id","user_id","expires_at","created_at","scopes")
SELECT "id", rtrim(translate(encode(sha256(convert_to("refresh_token", 'UTF8')), 'base64'), '+/', '-_'), '='),
  "client_id", "user_id", "refresh_token_expires_at", "created_at", string_to_array("scopes", ' ')
FROM "legacy_oauth_access_token"
WHERE "user_id" IS NOT NULL AND "refresh_token_expires_at" > now()
  AND 'offline_access' = ANY(string_to_array("scopes", ' '));
--> statement-breakpoint
ALTER TABLE "oauth_access_token" ADD CONSTRAINT "oauth_access_token_client_id_oauth_client_client_id_fk" FOREIGN KEY ("client_id") REFERENCES "public"."oauth_client"("client_id") ON DELETE cascade ON UPDATE no action;
--> statement-breakpoint
ALTER TABLE "oauth_access_token" ADD CONSTRAINT "oauth_access_token_session_id_session_id_fk" FOREIGN KEY ("session_id") REFERENCES "public"."session"("id") ON DELETE set null ON UPDATE no action;
--> statement-breakpoint
ALTER TABLE "oauth_access_token" ADD CONSTRAINT "oauth_access_token_user_id_user_id_fk" FOREIGN KEY ("user_id") REFERENCES "public"."user"("id") ON DELETE cascade ON UPDATE no action;
--> statement-breakpoint
ALTER TABLE "oauth_access_token" ADD CONSTRAINT "oauth_access_token_refresh_id_oauth_refresh_token_id_fk" FOREIGN KEY ("refresh_id") REFERENCES "public"."oauth_refresh_token"("id") ON DELETE cascade ON UPDATE no action;
--> statement-breakpoint
ALTER TABLE "oauth_client" ADD CONSTRAINT "oauth_client_user_id_user_id_fk" FOREIGN KEY ("user_id") REFERENCES "public"."user"("id") ON DELETE cascade ON UPDATE no action;
--> statement-breakpoint
ALTER TABLE "oauth_client_policies" ADD CONSTRAINT "oauth_client_policies_client_id_oauth_client_client_id_fk" FOREIGN KEY ("client_id") REFERENCES "public"."oauth_client"("client_id") ON DELETE cascade ON UPDATE no action;
--> statement-breakpoint
ALTER TABLE "oauth_client_resource" ADD CONSTRAINT "oauth_client_resource_client_id_oauth_client_client_id_fk" FOREIGN KEY ("client_id") REFERENCES "public"."oauth_client"("client_id") ON DELETE cascade ON UPDATE no action;
--> statement-breakpoint
ALTER TABLE "oauth_client_resource" ADD CONSTRAINT "oauth_client_resource_resource_id_oauth_resource_identifier_fk" FOREIGN KEY ("resource_id") REFERENCES "public"."oauth_resource"("identifier") ON DELETE cascade ON UPDATE no action;
--> statement-breakpoint
ALTER TABLE "oauth_consent" ADD CONSTRAINT "oauth_consent_client_id_oauth_client_client_id_fk" FOREIGN KEY ("client_id") REFERENCES "public"."oauth_client"("client_id") ON DELETE cascade ON UPDATE no action;
--> statement-breakpoint
ALTER TABLE "oauth_consent" ADD CONSTRAINT "oauth_consent_user_id_user_id_fk" FOREIGN KEY ("user_id") REFERENCES "public"."user"("id") ON DELETE cascade ON UPDATE no action;
--> statement-breakpoint
ALTER TABLE "oauth_refresh_token" ADD CONSTRAINT "oauth_refresh_token_client_id_oauth_client_client_id_fk" FOREIGN KEY ("client_id") REFERENCES "public"."oauth_client"("client_id") ON DELETE cascade ON UPDATE no action;
--> statement-breakpoint
ALTER TABLE "oauth_refresh_token" ADD CONSTRAINT "oauth_refresh_token_session_id_session_id_fk" FOREIGN KEY ("session_id") REFERENCES "public"."session"("id") ON DELETE set null ON UPDATE no action;
--> statement-breakpoint
ALTER TABLE "oauth_refresh_token" ADD CONSTRAINT "oauth_refresh_token_user_id_user_id_fk" FOREIGN KEY ("user_id") REFERENCES "public"."user"("id") ON DELETE cascade ON UPDATE no action;
--> statement-breakpoint
CREATE INDEX "oauth_access_token_client" ON "oauth_access_token" USING btree ("client_id");
--> statement-breakpoint
CREATE INDEX "oauth_access_token_user" ON "oauth_access_token" USING btree ("user_id");
--> statement-breakpoint
CREATE INDEX "oauth_access_token_session" ON "oauth_access_token" USING btree ("session_id");
--> statement-breakpoint
CREATE INDEX "oauth_access_token_code" ON "oauth_access_token" USING btree ("authorization_code_id");
--> statement-breakpoint
CREATE INDEX "oauth_access_token_refresh" ON "oauth_access_token" USING btree ("refresh_id");
--> statement-breakpoint
CREATE INDEX "oauth_client_user" ON "oauth_client" USING btree ("user_id");
--> statement-breakpoint
CREATE UNIQUE INDEX "oauth_client_resource_client_resource" ON "oauth_client_resource" USING btree ("client_id","resource_id");
--> statement-breakpoint
CREATE INDEX "oauth_client_resource_resource" ON "oauth_client_resource" USING btree ("resource_id");
--> statement-breakpoint
CREATE INDEX "oauth_consent_client" ON "oauth_consent" USING btree ("client_id");
--> statement-breakpoint
CREATE INDEX "oauth_consent_user" ON "oauth_consent" USING btree ("user_id");
--> statement-breakpoint
CREATE INDEX "oauth_refresh_token_client" ON "oauth_refresh_token" USING btree ("client_id");
--> statement-breakpoint
CREATE INDEX "oauth_refresh_token_user" ON "oauth_refresh_token" USING btree ("user_id");
--> statement-breakpoint
CREATE INDEX "oauth_refresh_token_session" ON "oauth_refresh_token" USING btree ("session_id");
--> statement-breakpoint
CREATE INDEX "oauth_refresh_token_code" ON "oauth_refresh_token" USING btree ("authorization_code_id");
