CREATE TABLE IF NOT EXISTS "proxy_upgrades" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"organization_id" uuid NOT NULL,
	"contract_id" uuid NOT NULL,
	"baseline_version_id" uuid,
	"target_version_id" uuid NOT NULL,
	"proxy_address" text,
	"proxy_type" text DEFAULT 'none' NOT NULL,
	"previous_implementation_address" text,
	"new_implementation_address" text,
	"admin_address" text,
	"beacon_address" text,
	"compatible" boolean NOT NULL,
	"risk_classification" text NOT NULL,
	"storage_issues" jsonb DEFAULT '[]'::jsonb NOT NULL,
	"initialization_risks" jsonb DEFAULT '[]'::jsonb NOT NULL,
	"authorization_risks" jsonb DEFAULT '[]'::jsonb NOT NULL,
	"implementation_comparison" jsonb DEFAULT '{}'::jsonb NOT NULL,
	"evidence_hash" text NOT NULL,
	"summary" text NOT NULL,
	"actor_user_id" uuid,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
ALTER TABLE "proxy_upgrades" ADD CONSTRAINT "proxy_upgrades_organization_id_organizations_id_fk" FOREIGN KEY ("organization_id") REFERENCES "public"."organizations"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "proxy_upgrades" ADD CONSTRAINT "proxy_upgrades_contract_id_contracts_id_fk" FOREIGN KEY ("contract_id") REFERENCES "public"."contracts"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "proxy_upgrades" ADD CONSTRAINT "proxy_upgrades_baseline_version_id_contract_versions_id_fk" FOREIGN KEY ("baseline_version_id") REFERENCES "public"."contract_versions"("id") ON DELETE set null ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "proxy_upgrades" ADD CONSTRAINT "proxy_upgrades_target_version_id_contract_versions_id_fk" FOREIGN KEY ("target_version_id") REFERENCES "public"."contract_versions"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "proxy_upgrades" ADD CONSTRAINT "proxy_upgrades_actor_user_id_users_id_fk" FOREIGN KEY ("actor_user_id") REFERENCES "public"."users"("id") ON DELETE set null ON UPDATE no action;--> statement-breakpoint
CREATE INDEX IF NOT EXISTS "idx_proxy_upgrades_org_id" ON "proxy_upgrades" USING btree ("organization_id");--> statement-breakpoint
CREATE INDEX IF NOT EXISTS "idx_proxy_upgrades_contract_id" ON "proxy_upgrades" USING btree ("contract_id");
