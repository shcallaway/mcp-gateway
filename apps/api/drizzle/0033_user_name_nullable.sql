ALTER TABLE "user" ALTER COLUMN "name" DROP NOT NULL;--> statement-breakpoint
UPDATE "user" SET "name" = NULL WHERE "name" = '' OR lower("name") = lower("email");