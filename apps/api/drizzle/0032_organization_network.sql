ALTER TABLE "upstreams" DROP CONSTRAINT "upstreams_network_valid";--> statement-breakpoint
UPDATE "upstreams" SET "network" = 'org' WHERE "network" NOT IN ('public', 'org', 'personal');--> statement-breakpoint
ALTER TABLE "upstreams" ADD CONSTRAINT "upstreams_network_valid" CHECK ("upstreams"."network" in ('public', 'org', 'personal'));