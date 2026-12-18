CREATE TABLE IF NOT EXISTS "approval_policies" (
	"id" text PRIMARY KEY NOT NULL,
	"user_id" text NOT NULL REFERENCES "public"."user"("id") ON DELETE cascade,
	"upstream_slug" text NOT NULL,
	"policy" jsonb NOT NULL,
	"source" text DEFAULT 'user' NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	"updated_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE TABLE IF NOT EXISTS "approval_requests" (
	"id" text PRIMARY KEY NOT NULL,
	"user_id" text NOT NULL REFERENCES "public"."user"("id") ON DELETE cascade,
	"upstream_slug" text NOT NULL,
	"operation_id" text NOT NULL,
	"rule" text NOT NULL,
	"strength" text NOT NULL,
	"mode" text NOT NULL,
	"status" text NOT NULL,
	"args_hash" text NOT NULL,
	"args_preview" jsonb,
	"args_ciphertext" text,
	"credential_kind" text NOT NULL,
	"credential_id" text NOT NULL,
	"credential_label" text NOT NULL,
	"client_label" text,
	"read_only_hint" boolean,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	"expires_at" timestamp with time zone NOT NULL,
	"decided_at" timestamp with time zone,
	"decided_by" text,
	"decision_method" text,
	"executed_at" timestamp with time zone,
	"result_ciphertext" text,
	"result_is_error" boolean
);
--> statement-breakpoint
CREATE TABLE IF NOT EXISTS "webauthn_credentials" (
	"id" text PRIMARY KEY NOT NULL,
	"user_id" text NOT NULL REFERENCES "public"."user"("id") ON DELETE cascade,
	"public_key" text NOT NULL,
	"counter" bigint DEFAULT 0 NOT NULL,
	"transports" text,
	"name" text NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	"last_used_at" timestamp with time zone
);
--> statement-breakpoint
ALTER TABLE "audit_events" ADD COLUMN IF NOT EXISTS "approval_request_id" text;--> statement-breakpoint
CREATE UNIQUE INDEX IF NOT EXISTS "approval_policies_user_slug" ON "approval_policies" USING btree ("user_id","upstream_slug");--> statement-breakpoint
CREATE INDEX IF NOT EXISTS "approval_requests_user_created" ON "approval_requests" USING btree ("user_id","created_at");--> statement-breakpoint
CREATE INDEX IF NOT EXISTS "approval_requests_status" ON "approval_requests" USING btree ("status");--> statement-breakpoint
CREATE INDEX IF NOT EXISTS "webauthn_credentials_user" ON "webauthn_credentials" USING btree ("user_id");
