ALTER TABLE "approval_batches" ADD COLUMN "decision_via" text;--> statement-breakpoint
ALTER TABLE "approval_requests" ADD COLUMN "decision_via" text;--> statement-breakpoint
ALTER TABLE "audit_events" ADD COLUMN "via" text;--> statement-breakpoint
ALTER TABLE "webauthn_credentials" ADD COLUMN "rp_id" text;--> statement-breakpoint
UPDATE "approval_requests" SET "decision_via" = split_part("decision_method", '+', 1) WHERE "decision_method" IS NOT NULL;--> statement-breakpoint
UPDATE "approval_batches" SET "decision_via" = split_part("decision_method", '+', 1) WHERE "decision_method" IS NOT NULL;