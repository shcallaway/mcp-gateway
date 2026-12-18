ALTER TABLE "upstreams" ALTER COLUMN "auth_token_ciphertext" DROP NOT NULL;--> statement-breakpoint
ALTER TABLE "upstreams" ADD COLUMN "auth_type" text DEFAULT 'bearer' NOT NULL;--> statement-breakpoint
ALTER TABLE "upstreams" ADD COLUMN "oauth_client_info_ciphertext" text;--> statement-breakpoint
ALTER TABLE "upstreams" ADD COLUMN "oauth_tokens_ciphertext" text;--> statement-breakpoint
ALTER TABLE "upstreams" ADD COLUMN "oauth_code_verifier_ciphertext" text;--> statement-breakpoint
ALTER TABLE "upstreams" ADD COLUMN "oauth_state" text;--> statement-breakpoint
CREATE INDEX "upstreams_oauth_state" ON "upstreams" USING btree ("oauth_state");