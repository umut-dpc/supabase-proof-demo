import assert from "node:assert/strict";
import path from "node:path";
import test from "node:test";
import { asAuthenticatedUser, createDemoDatabase, ROOT_DIR, TENANTS } from "../scripts/db-helpers.mjs";
import { runRecoveryDrill } from "../scripts/recovery-drill.mjs";
import { runSecretScan } from "../scripts/scan-secrets.mjs";
import { handleVulnerableWebhook } from "../src/vulnerable/webhook.mjs";
import { handleHardenedWebhook, signWebhookPayload } from "../src/hardened/webhook.mjs";

const SECRET = "test_secret_not_real_12345";

test("Pillar 1 (RED→GREEN): Real PostgreSQL RLS + SECURITY DEFINER + Storage isolation", async () => {
  const vulnDb = await createDemoDatabase({ hardened: false });
  try {
    const leakedInvoices = await asAuthenticatedUser(vulnDb, TENANTS.userB, (tx) =>
      tx.query(`SELECT id FROM public.invoices WHERE org_id = $1`, [TENANTS.orgA.id])
    );
    assert.equal(leakedInvoices.rows.length, 1, "Vulnerable schema must reproduce USING(true) cross-tenant leak");

    const leakedRpc = await asAuthenticatedUser(vulnDb, TENANTS.userB, (tx) =>
      tx.query(`SELECT id FROM public.get_org_invoices($1)`, [TENANTS.orgA.id])
    );
    assert.equal(leakedRpc.rows.length, 1, "Vulnerable SECURITY DEFINER RPC must leak Org A rows");

    const leakedStorage = await asAuthenticatedUser(vulnDb, TENANTS.userB, (tx) =>
      tx.query(`SELECT name FROM storage.objects WHERE bucket_id = 'client-files' AND name LIKE $1`, [`${TENANTS.orgA.id}/%`])
    );
    assert.equal(leakedStorage.rows.length, 1, "Vulnerable bucket-only policy must leak Org A object paths");
  } finally {
    await vulnDb.close();
  }

  const safeDb = await createDemoDatabase({ hardened: true });
  try {
    const blockedInvoices = await asAuthenticatedUser(safeDb, TENANTS.userB, (tx) =>
      tx.query(`SELECT id FROM public.invoices WHERE org_id = $1`, [TENANTS.orgA.id])
    );
    assert.equal(blockedInvoices.rows.length, 0, "Hardened RLS must block Org B from reading Org A invoices");

    const ownInvoices = await asAuthenticatedUser(safeDb, TENANTS.userA, (tx) =>
      tx.query(`SELECT id FROM public.invoices WHERE org_id = $1`, [TENANTS.orgA.id])
    );
    assert.equal(ownInvoices.rows.length, 1, "Hardened RLS must keep Org A reading its own invoices");

    const blockedRpc = await asAuthenticatedUser(safeDb, TENANTS.userB, (tx) =>
      tx.query(`SELECT id FROM public.get_org_invoices($1)`, [TENANTS.orgA.id])
    );
    assert.equal(blockedRpc.rows.length, 0, "Hardened SECURITY INVOKER RPC must return 0 Org A rows to Org B");

    const blockedStorage = await asAuthenticatedUser(safeDb, TENANTS.userB, (tx) =>
      tx.query(`SELECT name FROM storage.objects WHERE bucket_id = 'client-files' AND name LIKE $1`, [`${TENANTS.orgA.id}/%`])
    );
    assert.equal(blockedStorage.rows.length, 0, "Hardened folder-scoped storage policy must block Org B");
  } finally {
    await safeDb.close();
  }
});

test("Pillar 2 (RED→GREEN): Payment webhook signature + replay idempotency", async () => {
  const rawBody = JSON.stringify({ eventId: "evt_test_99", orgId: TENANTS.orgA.id, plan: "team", amountCents: 5000 });
  const nowSec = Math.floor(Date.now() / 1000);

  const vulnDb = await createDemoDatabase({ hardened: false });
  try {
    await handleVulnerableWebhook({ db: vulnDb, rawBody });
    await handleVulnerableWebhook({ db: vulnDb, rawBody });
    const cnt = await vulnDb.query(`SELECT count(*)::int AS c FROM public.webhook_events WHERE event_id = 'evt_test_99'`);
    assert.equal(cnt.rows[0].c, 2, "Vulnerable handler must allow duplicate credit insertion on replay");
  } finally {
    await vulnDb.close();
  }

  const safeDb = await createDemoDatabase({ hardened: true });
  try {
    const forged = await handleHardenedWebhook({ db: safeDb, rawBody, signatureHeader: `t=${nowSec},v1=${"a".repeat(64)}`, secret: SECRET, nowSec });
    assert.equal(forged.accepted, false);

    const validSig = signWebhookPayload(rawBody, SECRET, nowSec);
    const expired = await handleHardenedWebhook({ db: safeDb, rawBody, signatureHeader: validSig, secret: SECRET, nowSec: nowSec + 1000 });
    assert.equal(expired.accepted, false);

    const first = await handleHardenedWebhook({ db: safeDb, rawBody, signatureHeader: validSig, secret: SECRET, nowSec });
    const replay = await handleHardenedWebhook({ db: safeDb, rawBody, signatureHeader: validSig, secret: SECRET, nowSec });
    assert.equal(first.reason, "credited_once");
    assert.equal(replay.reason, "duplicate_ignored");

    const cnt = await safeDb.query(`SELECT count(*)::int AS c, sum(credited_cents)::int AS s FROM public.webhook_events WHERE event_id = 'evt_test_99'`);
    assert.equal(cnt.rows[0].c, 1);
    assert.equal(cnt.rows[0].s, 5000);
  } finally {
    await safeDb.close();
  }
});

test("Pillar 3 (RED→GREEN): Frontend privileged JWT / env var secret scan", () => {
  const vuln = runSecretScan(path.join(ROOT_DIR, "frontend-demo/src/client.vulnerable.js"));
  assert.equal(vuln.passed, false);
  assert.ok(vuln.findingCount >= 3);

  const safe = runSecretScan(path.join(ROOT_DIR, "frontend-demo/src/client.hardened.js"));
  assert.equal(safe.passed, true);
  assert.equal(safe.findingCount, 0);
});

test("Pillar 4 (RED→GREEN): DB-only backup leaves orphaned storage paths vs. full DB+Storage SHA-256 restore", async () => {
  const dbOnly = await runRecoveryDrill("db-only");
  assert.equal(dbOnly.passed, false);
  assert.equal(dbOnly.dbRowsRestored, 2);
  assert.equal(dbOnly.blobsIntact, 0);
  assert.equal(dbOnly.orphanReferences, 2);

  const full = await runRecoveryDrill("full");
  assert.equal(full.passed, true);
  assert.equal(full.dbRowsRestored, 2);
  assert.equal(full.blobsIntact, 2);
  assert.equal(full.orphanReferences, 0);
  assert.equal(full.rlsLeakOnRestoredDb, 0);
});
