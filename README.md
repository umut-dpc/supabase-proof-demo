# Supabase Launch & Recovery Proof Harness (PR-Only Demo)

**Verified Status:** `8/8` Node tests passing + `PROOF_OK=true` on real PostgreSQL 16.4 (`@electric-sql/pglite`)  
**Try the Free Zero-Upload Browser SQL Checker:** [**https://umut-dpc.github.io/supabase-proof-demo/**](https://umut-dpc.github.io/supabase-proof-demo/) *(runs 100% locally in your browser — 0 bytes uploaded)*

**Zero production database access required.**  
This open-source proof repository runs real PostgreSQL 16.4 (`@electric-sql/pglite`) with Supabase `auth.uid()`, `auth.jwt()`, and `storage.objects` shims to demonstrate **before (RED)** vs. **after (GREEN)** behavioral verification for AI-built (Lovable / Bolt / Replit / Claude Code) Supabase applications.

## Surface Checks vs. Real-Postgres PR Proof

| Blind Spot | Surface Dashboard / Static Advisor | This PR-Only Proof Harness |
| :--- | :--- | :--- |
| **`USING (true)` & `SECURITY DEFINER` RPCs** | Reports *"RLS enabled"* on tables while Customer B can still read Customer A via RPC or blanket policies. | Executes real `SET LOCAL ROLE authenticated` impersonation tests (`crossTenant=1 → 0`, `rpcLeak=1 → 0`). |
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

## Free Browser Check & 3 Free Case-Study Pilot Reviews (No DB Passwords)

- **Free Browser SQL Checker:** Runs 100% locally in your browser with zero uploads. It flags risky SQL patterns; it does not prove full application security on its own.
- **3 Free Case-Study Pilot Reviews (PR-Only):** For one scoped access flow on your Git branch, I run fake-data PostgreSQL isolation tests and deliver **`1` proposed fix PR + before/after test proof + a 1-page summary inside the PR** in exchange for anonymized case-study permission only.
- 👉 [**Request a Free Pilot Review via GitHub Issue**](https://github.com/umut-dpc/supabase-proof-demo/issues/new?template=launch-proof-request.yml) *(never post live secrets or PII in public issues)* or message [@UmitDopac](https://x.com/UmitDopac).

## Scope & Disclaimer
Demo metrics in `reports/PROOF-REPORT.md` run on 100% synthetic test fixtures (`@electric-sql/pglite` 16.4 with local `auth`/`storage` shims — not live hosted GoTrue or production Storage). Pilot reviews cover only the tested Git branch/migrations for owner review and merge control — no warranty, no SLA, and not a formal legal or security compliance certification.
