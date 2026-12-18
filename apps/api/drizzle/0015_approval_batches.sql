-- Bulk approvals (PRDs/MCP gateway bulk approvals). Additive and idempotent:
-- a new table and two nullable columns, all guarded so a re-run is a no-op.
CREATE TABLE IF NOT EXISTS "approval_batches" (
	"id" text PRIMARY KEY NOT NULL,
	"user_id" text NOT NULL REFERENCES "public"."user"("id") ON DELETE cascade,
	"title" text NOT NULL,
	"credential_kind" text NOT NULL,
	"credential_id" text NOT NULL,
	"credential_label" text NOT NULL,
	"client_label" text,
	"mode" text NOT NULL,
	"status" text NOT NULL,
	"items_digest" text NOT NULL,
	"items_preview" jsonb NOT NULL,
	"items_ciphertext" text,
	"item_state" jsonb DEFAULT '{}'::jsonb NOT NULL,
	"item_count" integer NOT NULL,
	"gated_count" integer NOT NULL,
	"strength" text,
	"on_error" text DEFAULT 'stop' NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	"expires_at" timestamp with time zone NOT NULL,
	"decided_at" timestamp with time zone,
	"decided_by" text,
	"decision_method" text,
	"started_at" timestamp with time zone,
	"finished_at" timestamp with time zone
);
--> statement-breakpoint
ALTER TABLE "approval_requests" ADD COLUMN IF NOT EXISTS "batch_id" text REFERENCES "public"."approval_batches"("id") ON DELETE cascade;--> statement-breakpoint
ALTER TABLE "approval_requests" ADD COLUMN IF NOT EXISTS "batch_index" integer;--> statement-breakpoint
CREATE INDEX IF NOT EXISTS "approval_batches_user_created" ON "approval_batches" USING btree ("user_id","created_at");--> statement-breakpoint
CREATE INDEX IF NOT EXISTS "approval_batches_status" ON "approval_batches" USING btree ("status");--> statement-breakpoint
CREATE INDEX IF NOT EXISTS "approval_requests_batch" ON "approval_requests" USING btree ("batch_id","batch_index");