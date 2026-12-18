ALTER TABLE "approval_notify_subscriptions" ADD COLUMN "label" text;--> statement-breakpoint
ALTER TABLE "approval_notify_subscriptions" ADD COLUMN "created_at" timestamp with time zone;--> statement-breakpoint
ALTER TABLE "approval_notify_subscriptions" ALTER COLUMN "created_at" SET DEFAULT now();--> statement-breakpoint
ALTER TABLE "approval_notify_subscriptions" ADD COLUMN "last_used_at" timestamp with time zone;--> statement-breakpoint
ALTER TABLE "approver_keys" ADD COLUMN "created_at" timestamp with time zone;--> statement-breakpoint
ALTER TABLE "approver_keys" ALTER COLUMN "created_at" SET DEFAULT now();--> statement-breakpoint
ALTER TABLE "approver_keys" ADD COLUMN "last_used_at" timestamp with time zone;