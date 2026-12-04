import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { analyzeSupabaseSql, renderAuditMarkdown, SAMPLES } from "../docs/sql-audit.js";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

test("Browser SQL analyzer catches all 4 issues in actual 0001_vulnerable_schema.sql", () => {
  const vulnSql = fs.readFileSync(path.join(ROOT, "supabase/migrations/0001_vulnerable_schema.sql"), "utf8");
  const result = analyzeSupabaseSql(vulnSql);
  const ids = new Set(result.findings.map((f) => f.id));

  assert.equal(result.status, "FAIL");
  assert.ok(result.score <= 30, `Expected low score <= 30, got ${result.score}`);
  assert.ok(ids.has("PERMISSIVE_TAUTOLOGY"), "Must catch USING (true)");
  assert.ok(ids.has("SECURITY_DEFINER_BYPASS"), "Must catch unguarded SECURITY DEFINER RPC");
  assert.ok(ids.has("STORAGE_BUCKET_ONLY_POLICY"), "Must catch bucket-only storage policy");
  assert.ok(ids.has("WEBHOOK_NO_IDEMPOTENCY"), "Must catch missing webhook UNIQUE index");
  assert.ok(ids.has("BACKUP_STORAGE_BLIND_SPOT"), "Must remind about Postgres DB-only Storage backup gap");
});

test("Combined 0001 + 0002 PR migrations clear vulnerable policies/RPCs and score 100/100 PASS", () => {
  const vulnSql = fs.readFileSync(path.join(ROOT, "supabase/migrations/0001_vulnerable_schema.sql"), "utf8");
  const hardenedSql = fs.readFileSync(path.join(ROOT, "supabase/migrations/0002_hardened_rls.sql"), "utf8");
  const combined = `${vulnSql}\n\n${hardenedSql}`;

  const result = analyzeSupabaseSql(combined);
  assert.equal(result.status, "PASS");
  assert.equal(result.score, 100);
  assert.equal(result.summary.criticalCount, 0);
  assert.equal(result.summary.highCount, 0);
  assert.equal(result.summary.mediumCount, 0);

  const md = renderAuditMarkdown(result);
  assert.match(md, /100\/100/);
  assert.match(md, /PASS/);
});

test("Built-in interactive SAMPLES behave cleanly (vulnerable FAIL, hardened PASS)", () => {
  const vuln = analyzeSupabaseSql(SAMPLES.vulnerable);
  assert.equal(vuln.status, "FAIL");
  assert.ok(vuln.findings.some((f) => f.id === "RLS_DISABLED"));
  assert.ok(vuln.findings.some((f) => f.id === "VIEW_MISSING_SECURITY_INVOKER"));

  const safe = analyzeSupabaseSql(SAMPLES.hardened);
  assert.equal(safe.status, "PASS");
  assert.equal(safe.score, 100);
});

test("Detects WRITE_MISSING_WITH_CHECK and EXPOSED_SECRET_PATTERN", () => {
  const sample = `
    CREATE TABLE public.items (id uuid PRIMARY KEY, user_id uuid NOT NULL);
    ALTER TABLE public.items ENABLE ROW LEVEL SECURITY;
    CREATE POLICY "items_update_missing_check"
      ON public.items FOR UPDATE TO authenticated
      USING (user_id = auth.uid());
    -- SUPABASE_SERVICE_ROLE_KEY=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.syntheticpayload.syntheticsig
  `;
  const res = analyzeSupabaseSql(sample);
  const ids = new Set(res.findings.map((f) => f.id));
  assert.ok(ids.has("WRITE_MISSING_WITH_CHECK"));
  assert.ok(ids.has("EXPOSED_SECRET_PATTERN"));
  assert.equal(res.status, "FAIL");
});
