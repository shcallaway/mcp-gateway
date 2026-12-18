CREATE TABLE "oauth_client_policies" (
	"id" text PRIMARY KEY NOT NULL,
	"user_id" text NOT NULL,
	"client_id" text NOT NULL,
	"allowed_upstream_slugs" text,
	"read_only" boolean DEFAULT false NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	"updated_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE TABLE "rateLimit" (
	"id" text PRIMARY KEY NOT NULL,
	"key" text NOT NULL,
	"count" integer NOT NULL,
	"last_request" bigint NOT NULL,
	CONSTRAINT "rateLimit_key_unique" UNIQUE("key")
);
--> statement-breakpoint
ALTER TABLE "gateway_tokens" ADD COLUMN "allowed_upstream_slugs" text;--> statement-breakpoint
ALTER TABLE "gateway_tokens" ADD COLUMN "read_only" boolean DEFAULT false NOT NULL;--> statement-breakpoint
ALTER TABLE "gateway_tokens" ADD COLUMN "expires_at" timestamp with time zone;--> statement-breakpoint
ALTER TABLE "upstreams" ADD COLUMN "oauth_state_created_at" timestamp with time zone;--> statement-breakpoint
ALTER TABLE "upstreams" ADD COLUMN "oauth_browser_nonce_hash" text;--> statement-breakpoint
ALTER TABLE "upstreams" ADD COLUMN "oauth_authorization_url_ciphertext" text;--> statement-breakpoint
ALTER TABLE "oauth_client_policies" ADD CONSTRAINT "oauth_client_policies_user_id_user_id_fk" FOREIGN KEY ("user_id") REFERENCES "public"."user"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "oauth_client_policies" ADD CONSTRAINT "oauth_client_policies_client_id_oauth_application_client_id_fk" FOREIGN KEY ("client_id") REFERENCES "public"."oauth_application"("client_id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
CREATE UNIQUE INDEX "oauth_client_policies_user_client" ON "oauth_client_policies" USING btree ("user_id","client_id");