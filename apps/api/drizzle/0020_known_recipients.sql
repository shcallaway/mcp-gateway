CREATE TABLE "known_recipients" (
	"user_id" text NOT NULL,
	"upstream_slug" text NOT NULL,
	"key_hash" text NOT NULL,
	"source" text NOT NULL,
	"first_seen_at" timestamp with time zone DEFAULT now() NOT NULL,
	"last_seen_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "known_recipients_user_id_upstream_slug_key_hash_pk" PRIMARY KEY("user_id","upstream_slug","key_hash")
);
--> statement-breakpoint
ALTER TABLE "approval_requests" ADD COLUMN "recipient_keys" jsonb;--> statement-breakpoint
ALTER TABLE "known_recipients" ADD CONSTRAINT "known_recipients_user_id_user_id_fk" FOREIGN KEY ("user_id") REFERENCES "public"."user"("id") ON DELETE cascade ON UPDATE no action;