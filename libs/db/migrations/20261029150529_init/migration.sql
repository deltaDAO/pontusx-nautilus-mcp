CREATE TABLE "audit_events" (
	"seq" bigint PRIMARY KEY,
	"ts" timestamp with time zone NOT NULL,
	"prev_hash" text NOT NULL,
	"hash" text NOT NULL,
	"kc_sub" text,
	"username" text,
	"client_id" text,
	"action" text NOT NULL,
	"args" jsonb,
	"job_id" uuid,
	"op_id" text,
	"did" text,
	"tx_hashes" jsonb,
	"credential_ids" jsonb,
	"verifier" text,
	"outcome" text NOT NULL,
	"detail" text,
	"request_id" text
);
--> statement-breakpoint
CREATE TABLE "jobs" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid(),
	"wallet" text NOT NULL,
	"kind" text NOT NULL,
	"status" text NOT NULL,
	"requested_by_sub" text NOT NULL,
	"requested_by_username" text NOT NULL,
	"client_id" text NOT NULL,
	"input" jsonb NOT NULL,
	"summary" jsonb NOT NULL,
	"confirm_token_hash" text,
	"idempotency_key" text,
	"spend_estimate" text DEFAULT '0' NOT NULL,
	"result" jsonb,
	"error" text,
	"attempts" integer DEFAULT 0 NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	"confirmed_at" timestamp with time zone,
	"confirmed_by_sub" text,
	"started_at" timestamp with time zone,
	"finished_at" timestamp with time zone,
	"deadline_at" timestamp with time zone NOT NULL
);
--> statement-breakpoint
CREATE TABLE "secret_refs" (
	"id" text PRIMARY KEY,
	"owner_sub" text NOT NULL,
	"owner_username" text NOT NULL,
	"purpose" text NOT NULL,
	"status" text NOT NULL,
	"allowed_origins" jsonb DEFAULT '[]' NOT NULL,
	"request_token_hash" text,
	"request_expires_at" timestamp with time zone NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	"set_at" timestamp with time zone,
	"revoked_at" timestamp with time zone
);
--> statement-breakpoint
CREATE TABLE "shares" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid(),
	"share_id" text NOT NULL,
	"path" text NOT NULL,
	"sha256" text NOT NULL,
	"password_secret_id" text NOT NULL,
	"did" text,
	"job_id" uuid,
	"created_by_sub" text NOT NULL,
	"expires_at" timestamp with time zone NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	"revoked_at" timestamp with time zone
);
--> statement-breakpoint
CREATE INDEX "audit_sub_idx" ON "audit_events" ("kc_sub","seq");--> statement-breakpoint
CREATE INDEX "audit_job_idx" ON "audit_events" ("job_id");--> statement-breakpoint
CREATE INDEX "jobs_claim_idx" ON "jobs" ("wallet","status","created_at");--> statement-breakpoint
CREATE INDEX "jobs_user_idx" ON "jobs" ("requested_by_sub","status");--> statement-breakpoint
CREATE UNIQUE INDEX "jobs_active_idempotency_idx" ON "jobs" ("idempotency_key") WHERE "idempotency_key" is not null and "status" in ('awaiting_confirmation','queued','running');--> statement-breakpoint
CREATE INDEX "secret_refs_owner_idx" ON "secret_refs" ("owner_sub");