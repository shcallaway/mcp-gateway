ALTER TABLE "upstreams" ADD COLUMN "health_status" text DEFAULT 'unknown' NOT NULL;--> statement-breakpoint
ALTER TABLE "upstreams" ADD COLUMN "health_reason" text;--> statement-breakpoint
ALTER TABLE "upstreams" ADD COLUMN "health_checked_at" timestamp with time zone;--> statement-breakpoint
ALTER TABLE "upstreams" ADD COLUMN "health_ok_at" timestamp with time zone;--> statement-breakpoint
ALTER TABLE "upstreams" ADD COLUMN "health_since" timestamp with time zone;--> statement-breakpoint
ALTER TABLE "upstreams" ADD COLUMN "health_failures" integer DEFAULT 0 NOT NULL;--> statement-breakpoint
ALTER TABLE "upstreams" ADD COLUMN "health_alerted_status" text;--> statement-breakpoint
ALTER TABLE "upstreams" ADD COLUMN "health_alerted_at" timestamp with time zone;