ALTER TABLE "upstreams" ADD COLUMN "network" text DEFAULT 'public' NOT NULL;--> statement-breakpoint
UPDATE "upstreams" SET "network" = 'legacy-org' WHERE "use_tailnet" = true;--> statement-breakpoint
ALTER TABLE "upstreams" ADD CONSTRAINT "upstreams_network_valid" CHECK ("upstreams"."network" in ('public', 'legacy-org', 'personal'));
