CREATE TABLE "approval_notify_deliveries" (
	"id" text PRIMARY KEY NOT NULL,
	"subscription_id" text NOT NULL,
	"body" text NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	"next_at" timestamp with time zone DEFAULT now() NOT NULL,
	"attempts" integer DEFAULT 0 NOT NULL
);
--> statement-breakpoint
CREATE TABLE "approval_notify_subscriptions" (
	"id" text PRIMARY KEY NOT NULL,
	"user_id" text NOT NULL,
	"account_id" text NOT NULL,
	"url" text NOT NULL,
	"secret_ciphertext" text NOT NULL
);
--> statement-breakpoint
CREATE TABLE "approver_keys" (
	"id" text PRIMARY KEY NOT NULL,
	"user_id" text NOT NULL,
	"account_id" text NOT NULL,
	"verifier" text NOT NULL,
	"label" text NOT NULL,
	"expires_at" timestamp with time zone NOT NULL,
	CONSTRAINT "approver_keys_verifier_unique" UNIQUE("verifier")
);
--> statement-breakpoint
ALTER TABLE "approval_notify_deliveries" ADD CONSTRAINT "approval_notify_deliveries_subscription_id_approval_notify_subscriptions_id_fk" FOREIGN KEY ("subscription_id") REFERENCES "public"."approval_notify_subscriptions"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "approval_notify_subscriptions" ADD CONSTRAINT "approval_notify_subscriptions_user_id_user_id_fk" FOREIGN KEY ("user_id") REFERENCES "public"."user"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "approval_notify_subscriptions" ADD CONSTRAINT "approval_notify_subscriptions_account_id_account_id_fk" FOREIGN KEY ("account_id") REFERENCES "public"."account"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "approver_keys" ADD CONSTRAINT "approver_keys_user_id_user_id_fk" FOREIGN KEY ("user_id") REFERENCES "public"."user"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "approver_keys" ADD CONSTRAINT "approver_keys_account_id_account_id_fk" FOREIGN KEY ("account_id") REFERENCES "public"."account"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
CREATE INDEX "approval_notify_due" ON "approval_notify_deliveries" USING btree ("next_at");--> statement-breakpoint
CREATE INDEX "approval_notify_created" ON "approval_notify_deliveries" USING btree ("created_at");--> statement-breakpoint
CREATE INDEX "approval_notify_delivery_subscription" ON "approval_notify_deliveries" USING btree ("subscription_id");--> statement-breakpoint
CREATE INDEX "approval_notify_user" ON "approval_notify_subscriptions" USING btree ("user_id");
--> statement-breakpoint
-- Capture committed state transitions, including those made by runners and
-- sweepers. The same transaction commits the state and its immutable event.
CREATE FUNCTION enqueue_approval_notification() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
  resource_kind text := TG_ARGV[0];
  event_type text;
BEGIN
  IF resource_kind = 'request' THEN
    IF NEW.batch_id IS NOT NULL OR NEW.mode <> 'enforce' THEN RETURN NEW; END IF;
  ELSIF NEW.gated_count = 0 THEN RETURN NEW;
  END IF;
  IF TG_OP = 'INSERT' THEN
    IF NEW.status <> 'pending' THEN RETURN NEW; END IF;
    event_type := 'pending';
  ELSE
    IF OLD.status IS NOT DISTINCT FROM NEW.status OR OLD.status = 'shadow' THEN RETURN NEW; END IF;
    event_type := 'changed';
  END IF;
  WITH queued AS MATERIALIZED (
    SELECT gen_random_uuid()::text AS event_id, id AS subscription_id
    FROM approval_notify_subscriptions WHERE user_id = NEW.user_id
  )
  INSERT INTO approval_notify_deliveries (id, subscription_id, body)
  SELECT event_id, subscription_id, json_build_object(
    'event_id', event_id, 'subscription_id', subscription_id,
    'kind', resource_kind, 'id', NEW.id, 'event', event_type, 'status', NEW.status
  )::text
  FROM queued;
  RETURN NEW;
END;
$$;
--> statement-breakpoint
CREATE TRIGGER approval_request_notification AFTER INSERT OR UPDATE OF status ON approval_requests
FOR EACH ROW EXECUTE FUNCTION enqueue_approval_notification('request');
--> statement-breakpoint
CREATE TRIGGER approval_batch_notification AFTER INSERT OR UPDATE OF status ON approval_batches
FOR EACH ROW EXECUTE FUNCTION enqueue_approval_notification('batch');
