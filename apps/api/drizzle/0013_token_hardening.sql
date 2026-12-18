CREATE TABLE "audit_events" (
	"id" text PRIMARY KEY NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	"user_id" text,
	"credential_kind" text NOT NULL,
	"credential_id" text NOT NULL,
	"credential_label" text NOT NULL,
	"event" text NOT NULL,
	"operation" text,
	"ip" text,
	"user_agent" text
);
--> statement-breakpoint
CREATE TABLE "credential_networks" (
	"credential_id" text NOT NULL,
	"network" text NOT NULL,
	"first_seen_at" timestamp with time zone DEFAULT now() NOT NULL,
	"last_seen_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "credential_networks_credential_id_network_pk" PRIMARY KEY("credential_id","network")
);
--> statement-breakpoint
ALTER TABLE "gateway_tokens" ADD COLUMN "allowed_cidrs" text;--> statement-breakpoint
CREATE INDEX "audit_events_created" ON "audit_events" USING btree ("created_at");--> statement-breakpoint
CREATE INDEX "audit_events_credential" ON "audit_events" USING btree ("credential_id","created_at");--> statement-breakpoint
-- Every live token gets an expiry of at most 90 days from now.
UPDATE "gateway_tokens" SET "expires_at" = LEAST(COALESCE("expires_at", now() + interval '90 days'), now() + interval '90 days') WHERE "revoked_at" IS NULL;--> statement-breakpoint
-- The manage scope is only valid on tokens that live 7 days or less; strip it
-- from longer-lived tokens (they keep their other scopes).
UPDATE "gateway_tokens" SET "scopes" = array_to_string(array_remove(string_to_array("scopes", ','), 'manage'), ',') WHERE "revoked_at" IS NULL AND 'manage' = ANY(string_to_array("scopes", ',')) AND "expires_at" - "created_at" > interval '7 days 1 hour';
