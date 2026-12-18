CREATE TABLE "tailnet_settings" (
	"id" text PRIMARY KEY NOT NULL,
	"enabled" boolean DEFAULT false NOT NULL,
	"auth_key_ciphertext" text,
	"hostname" text DEFAULT 'mcp-gateway' NOT NULL,
	"updated_at" timestamp with time zone DEFAULT now() NOT NULL
);
