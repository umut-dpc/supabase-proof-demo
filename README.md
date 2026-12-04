# Supabase Launch & Recovery Proof Harness (PR-Only Demo)

**Verified Status:** `8/8` Node tests passing + `PROOF_OK=true` on real PostgreSQL 16.4 (`@electric-sql/pglite`)  
**Try the Free Zero-Upload Browser SQL Checker:** [**https://umut-dpc.github.io/supabase-proof-demo/**](https://umut-dpc.github.io/supabase-proof-demo/) *(runs 100% locally in your browser — 0 bytes uploaded)*

**Zero production database access required.**  
This open-source proof repository runs real PostgreSQL 16.4 (`@electric-sql/pglite`) with Supabase `auth.uid()`, `auth.jwt()`, and `storage.objects` shims to demonstrate **before (RED)** vs. **after (GREEN)** behavioral verification for AI-built (Lovable / Bolt / Replit / Claude Code) Supabase applications.

## Shallow Advisor vs. Real-Postgres PR Proof

| Blind Spot | Surface Dashboard / Static Advisor | This PR-Only Proof Harness |
| :--- | :--- | :--- |
| **`USING (true)` & `SECURITY DEFINER` RPCs** | Reports *"RLS enabled"* on tables while Tenant B can still read Tenant A via RPC or blanket policies. | Executes real `SET LOCAL ROLE authenticated` impersonation tests (`crossTenant=1 → 0`, `rpcLeak=1 → 0`). |
| **Payment Webhook Replay / Forgery** | Missed by SQL-only checks. | Verifies raw-body HMAC-SHA256, 300s timestamp replay guard, and `UNIQUE (event_id)` idempotency (`2 rows → 1`). |
| **Frontend Privileged Token Leaks** | Missed until a leaked key bypasses RLS in production. | Scans JS bundles/env files for exposed `service_role` keys (`3 → 0`). |
| **DB-Only Backup Blind Spot** | [Supabase backups doc](https://supabase.com/docs/guides/platform/backups) states Postgres backups exclude Storage API files. | Runs an isolated Postgres + Storage bucket restore drill verifying SHA-256 object integrity (`0/2 → 2/2`). |

## Run Locally in 1 Command

```bash
npm install
npm test
npm run proof
```

Executing `npm run proof` runs both vulnerable (`0001_vulnerable_schema.sql`) and hardened (`0002_hardened_rls.sql`) flows against real PostgreSQL and writes [`reports/PROOF-REPORT.md`](reports/PROOF-REPORT.md) with observed RED → GREEN outputs. To run the same suite in GitHub Actions, copy [`.github/ci-workflow-template.yml`](.github/ci-workflow-template.yml) into `.github/workflows/supabase-proof.yml`.

## Fixed-Scope PR-Only Audit Packages (No Live DB Access)

All work happens against a clean Git branch, SQL migrations, and synthetic fixtures—never on live customer PII—and you review and merge every pull request:

- **Quick Migration & RLS Triage (`$149` · 48h):** Line-by-line review of migrations, RPCs, views, and storage policies + exact SQL fix diffs.
- **Full 4-Pillar Launch & Recovery Proof PR (`$349` Starter Pilot · 3–4 days):** Multi-tenant RED → GREEN Postgres test suite PR + webhook/secret scan + staging Postgres + Storage SHA-256 restore drill + 1-page Verification Report.
- **Continuous PR & Recovery Guard (`$149/mo`):** Automated GitHub Actions RLS regression gate + weekly restore checksum drill.

👉 [**Request an Audit via GitHub Intake**](https://github.com/umut-dpc/supabase-proof-demo/issues/new?template=launch-proof-request.yml) *(do not post live secrets or PII in public issues)*

## Scope & Disclaimer
Built strictly on 100% synthetic test fixtures. Covers the tested migrations, webhook handlers, and recovery script only; delivered as a pull request for owner review and deployment. Not a compliance certification or permanent guarantee.
