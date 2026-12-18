ALTER TABLE "upstreams" ALTER COLUMN "url" DROP NOT NULL;--> statement-breakpoint
ALTER TABLE "upstreams" ADD COLUMN "transport" text DEFAULT 'http' NOT NULL;