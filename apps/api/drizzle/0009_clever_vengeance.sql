ALTER TABLE "tailnet_settings" ADD COLUMN "user_id" text;--> statement-breakpoint
ALTER TABLE "tailnet_settings" ADD CONSTRAINT "tailnet_settings_user_id_user_id_fk" FOREIGN KEY ("user_id") REFERENCES "public"."user"("id") ON DELETE set null ON UPDATE no action;--> statement-breakpoint
-- Claim the pre-ownership settings row for the earliest account (the gateway's sole user when ownership shipped).
UPDATE "tailnet_settings" SET "user_id" = (SELECT "id" FROM "user" ORDER BY "created_at" ASC LIMIT 1) WHERE "user_id" IS NULL;