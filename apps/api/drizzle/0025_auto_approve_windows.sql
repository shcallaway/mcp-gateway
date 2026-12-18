CREATE TABLE "auto_approve_windows" (
	"id" text PRIMARY KEY NOT NULL,
	"user_id" text NOT NULL,
	"scope" jsonb NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	"expires_at" timestamp with time zone NOT NULL,
	"revoked_at" timestamp with time zone,
	"created_via" text NOT NULL,
	"reason" text,
	"end_notified_at" timestamp with time zone,
	CONSTRAINT "auto_approve_windows_max_2h" CHECK ("auto_approve_windows"."expires_at" <= "auto_approve_windows"."created_at" + interval '2 hours')
);
--> statement-breakpoint
ALTER TABLE "auto_approve_windows" ADD CONSTRAINT "auto_approve_windows_user_id_user_id_fk" FOREIGN KEY ("user_id") REFERENCES "public"."user"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
CREATE INDEX "auto_approve_windows_user" ON "auto_approve_windows" USING btree ("user_id","expires_at");