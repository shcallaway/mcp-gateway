CREATE TABLE "approval_modes" (
	"id" text PRIMARY KEY NOT NULL,
	"user_id" text NOT NULL,
	"credential_id" text NOT NULL,
	"credential_label" text NOT NULL,
	"server_slug" text DEFAULT '' NOT NULL,
	"mode" text NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	"expires_at" timestamp with time zone NOT NULL,
	"set_by" text NOT NULL,
	"via" text NOT NULL,
	"approval_request_id" text,
	"ended_at" timestamp with time zone,
	"ended_reason" text
);
--> statement-breakpoint
ALTER TABLE "approval_requests" ADD COLUMN "judge_reason" text;--> statement-breakpoint
ALTER TABLE "approval_requests" ADD COLUMN "judge_model" text;--> statement-breakpoint
ALTER TABLE "approval_modes" ADD CONSTRAINT "approval_modes_user_id_user_id_fk" FOREIGN KEY ("user_id") REFERENCES "public"."user"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
CREATE INDEX "approval_modes_user_credential" ON "approval_modes" USING btree ("user_id","credential_id");--> statement-breakpoint
CREATE UNIQUE INDEX "approval_modes_active" ON "approval_modes" USING btree ("user_id","credential_id","server_slug") WHERE "approval_modes"."ended_at" is null;