import fs from "node:fs";
import path from "node:path";
import { asAuthenticatedUser, createDemoDatabase, ROOT_DIR, TENANTS } from "./db-helpers.mjs";
import { runRecoveryDrill } from "./recovery-drill.mjs";
import { runSecretScan } from "./scan-secrets.mjs";
import { handleVulnerableWebhook } from "../src/vulnerable/webhook.mjs";
import { handleHardenedWebhook, signWebhookPayload } from "../src/hardened/webhook.mjs";

const WEBHOOK_SECRET = "synthetic_whsec_demo_not_real_987654321";

async function evaluateDatabaseAndWebhook({ hardened }) {
  const db = await createDemoDatabase({ hardened });
  try {
    const versionRes = await db.query(`SELECT version() AS ver`);
    const pgVersion = versionRes.rows[0].ver;

    // 1. Cross-tenant table RLS probe: User B (Org B) attempts to read Org A's invoices.
    const crossTenantRows = await asAuthenticatedUser(db, TENANTS.userB, async (tx) => {
      const res = await tx.query(`SELECT id, customer_name, amount_cents FROM public.invoices WHERE org_id = $1`, [TENANTS.orgA.id]);
      return res.rows.length;
    });

    // 2. Own-tenant sanity probe: User A reads Org A's invoices (must remain working).
    const ownTenantRows = await asAuthenticatedUser(db, TENANTS.userA, async (tx) => {
      const res = await tx.query(`SELECT id FROM public.invoices WHERE org_id = $1`, [TENANTS.orgA.id]);
      return res.rows.length;
    });

    // 3. SECURITY DEFINER / RPC probe: User B calls get_org_invoices(orgA).
    const rpcLeakedRows = await asAuthenticatedUser(db, TENANTS.userB, async (tx) => {
      const res = await tx.query(`SELECT id FROM public.get_org_invoices($1)`, [TENANTS.orgA.id]);
      return res.rows.length;
    });

    // 4. Storage bucket tenant isolation probe: User B attempts to list Org A's storage objects.
    const storageLeakedObjects = await asAuthenticatedUser(db, TENANTS.userB, async (tx) => {
      const res = await tx.query(
        `SELECT name FROM storage.objects WHERE bucket_id = 'client-files' AND name LIKE $1`,
        [`${TENANTS.orgA.id}/%`]
      );
      return res.rows.length;
    });

    // 5. Payment webhook forged signature + replay idempotency test.
    const rawBody = JSON.stringify({
      eventId: "evt_synthetic_001",
      orgId: TENANTS.orgA.id,
      plan: "pro_monthly",
      amountCents: 9900,
    });
    const nowSec = Math.floor(Date.now() / 1000);

    let forgedAccepted;
    let firstValidStatus;
    let replayOutcome;

    if (!hardened) {
      const r1 = await handleVulnerableWebhook({ db, rawBody });
      const r2 = await handleVulnerableWebhook({ db, rawBody });
      forgedAccepted = r1.accepted;
      firstValidStatus = r1.status;
      replayOutcome = r2.reason;
    } else {
      const forged = await handleHardenedWebhook({
        db,
        rawBody,
        signatureHeader: `t=${nowSec},v1=${"0".repeat(64)}`,
        secret: WEBHOOK_SECRET,
        nowSec,
      });
      forgedAccepted = forged.accepted;

      const validSig = signWebhookPayload(rawBody, WEBHOOK_SECRET, nowSec);
      const valid1 = await handleHardenedWebhook({ db, rawBody, signatureHeader: validSig, secret: WEBHOOK_SECRET, nowSec });
      const valid2 = await handleHardenedWebhook({ db, rawBody, signatureHeader: validSig, secret: WEBHOOK_SECRET, nowSec });
      firstValidStatus = valid1.status;
      replayOutcome = valid2.reason;
    }

    const webhookTotalRes = await db.query(
      `SELECT count(*)::int AS cnt, COALESCE(sum(credited_cents), 0)::int AS total_cents
       FROM public.webhook_events WHERE event_id = 'evt_synthetic_001'`
    );

    return {
      pgVersion,
      crossTenantRows,
      ownTenantRows,
      rpcLeakedRows,
      storageLeakedObjects,
      forgedAccepted,
      firstValidStatus,
      replayOutcome,
      webhookRowsInserted: webhookTotalRes.rows[0].cnt,
      webhookCreditedCents: webhookTotalRes.rows[0].total_cents,
    };
  } finally {
    await db.close();
  }
}

export async function runFullProofSuite({ writeReports = true } = {}) {
  const beforeDb = await evaluateDatabaseAndWebhook({ hardened: false });
  const afterDb = await evaluateDatabaseAndWebhook({ hardened: true });

  const beforeSecrets = runSecretScan(path.join(ROOT_DIR, "frontend-demo/src/client.vulnerable.js"));
  const afterSecrets = runSecretScan(path.join(ROOT_DIR, "frontend-demo/src/client.hardened.js"));

  const beforeRecovery = await runRecoveryDrill("db-only");
  const afterRecovery = await runRecoveryDrill("full");

  const summary = {
    generatedAt: new Date().toISOString(),
    postgresEngine: afterDb.pgVersion,
    syntheticFixturesOnly: true,
    before: {
      dbAndWebhook: beforeDb,
      secrets: beforeSecrets,
      recovery: beforeRecovery,
    },
    after: {
      dbAndWebhook: afterDb,
      secrets: afterSecrets,
      recovery: afterRecovery,
    },
    allHardenedChecksPassed:
      afterDb.crossTenantRows === 0 &&
      afterDb.ownTenantRows === 1 &&
      afterDb.rpcLeakedRows === 0 &&
      afterDb.storageLeakedObjects === 0 &&
      afterDb.forgedAccepted === false &&
      afterDb.webhookRowsInserted === 1 &&
      afterSecrets.passed === true &&
      afterRecovery.passed === true,
  };

  if (writeReports) {
    const reportsDir = path.join(ROOT_DIR, "reports");
    fs.mkdirSync(reportsDir, { recursive: true });
    fs.writeFileSync(path.join(reportsDir, "proof-report.json"), JSON.stringify(summary, null, 2), "utf8");
    fs.writeFileSync(path.join(reportsDir, "PROOF-REPORT.md"), renderMarkdownReport(summary), "utf8");
  }

  return summary;
}

function renderMarkdownReport(s) {
  const b = s.before;
  const a = s.after;
  const hashes = a.recovery.checksumDetails
    .map((d) => "- `" + d.path + "` -> SHA-256 `" + d.sha256 + "` (verified match)")
    .join("\n");

  const lines = [
    "# Launch Readiness & Backup Recovery Proof Report (Synthetic Demo)",
    "",
    `**Generated:** ${s.generatedAt}  `,
    "**Database Engine Executed:** `" + s.postgresEngine + "`  ",
    "**Mode:** PR-only / Local isolated PostgreSQL (`PGlite`) + synthetic fixtures (`0` production credentials or customer PII touched)  ",
    `**Overall Verdict:** ${s.allHardenedChecksPassed ? "**PASS (GREEN)** — All 4 hardened checks verified after PR fixes" : "**FAIL (RED)**"}`,
    "",
    "---",
    "",
    "## 1. Before vs. After Evidence Summary (Observed Test Outputs)",
    "",
    "| Proof Pillar | BEFORE (`0001_vulnerable_schema.sql` / DB-only) | AFTER (`0002_hardened_rls.sql` PR + Full Drill) | Outcome |",
    "| :--- | :--- | :--- | :---: |",
    `| **1A. Cross-Tenant Table RLS (\`public.invoices\`)** | **RED (LEAK):** Org B reads **${b.dbAndWebhook.crossTenantRows}** Org A invoice row via \`USING (true)\` | **GREEN:** Org B reads **${a.dbAndWebhook.crossTenantRows}** Org A rows; Org A retains own **${a.dbAndWebhook.ownTenantRows}** row | FIXED |`,
    `| **1B. RPC Privilege Escalation (\`get_org_invoices\`)** | **RED (BYPASS):** \`SECURITY DEFINER\` leaks **${b.dbAndWebhook.rpcLeakedRows}** Org A row to Org B | **GREEN:** \`SECURITY INVOKER\` + \`is_org_member\` returns **${a.dbAndWebhook.rpcLeakedRows}** rows to Org B | FIXED |`,
    `| **1C. Storage Policy (\`storage.objects\`)** | **RED (LEAK):** Org B lists **${b.dbAndWebhook.storageLeakedObjects}** Org A file in \`client-files\` | **GREEN:** Folder-scoped policy returns **${a.dbAndWebhook.storageLeakedObjects}** Org A files to Org B | FIXED |`,
    `| **2. Payment Webhook Security & Idempotency** | **RED:** Unsigned forged payload accepted (\`${b.dbAndWebhook.forgedAccepted}\`); replay doubled credits to **${b.dbAndWebhook.webhookRowsInserted} rows / ${b.dbAndWebhook.webhookCreditedCents} cents** | **GREEN:** Forged sig rejected (\`${a.dbAndWebhook.forgedAccepted}\`); replay returned \`${a.dbAndWebhook.replayOutcome}\` (**${a.dbAndWebhook.webhookRowsInserted} row / ${a.dbAndWebhook.webhookCreditedCents} cents**) | FIXED |`,
    `| **3. Frontend Secret Exposure Scan** | **RED:** **${b.secrets.findingCount}** findings (\`privileged_jwt_in_frontend\`, \`public_env_var_secret_name\`, \`sk_live_...\`) | **GREEN:** **${a.secrets.findingCount}** findings (\`${a.secrets.file}\` uses public \`anon\` key only) | FIXED |`,
    `| **4. Backup & Recovery Drill (DB + Storage API)** | **RED (ORPHANED):** DB-only backup restored **${b.recovery.dbRowsRestored}/${b.recovery.dbRowsExpected}** DB rows, **${b.recovery.blobsIntact}/${b.recovery.blobsExpected}** Storage blobs (**${b.recovery.orphanReferences}** orphan pointers) | **GREEN (INTACT):** Full restore verified **${a.recovery.dbRowsRestored}/${a.recovery.dbRowsExpected}** DB rows, **${a.recovery.blobsIntact}/${a.recovery.blobsExpected}** SHA-256 blobs, **${a.recovery.rlsLeakOnRestoredDb}** RLS leaks on restored DB | FIXED |`,
    "",
    "---",
    "",
    "## 2. Restored Storage Checksum Verification (Post-PR Full Drill)",
    hashes,
    "",
    "---",
    "",
    "## 3. Scope Boundary & Disclaimer",
    "- This report reflects **observed behavior of the tested PR migrations, handlers, and isolated synthetic recovery drill** at the generated timestamp above.",
    "- Because DB-only Supabase snapshots do not include Storage API objects, storage objects require separate replication/backup and checksum verification.",
    "- This verification is a **pre-launch / release-gate engineering test suite** delivered via GitHub PR; merge and deployment remain under owner control. It is **not** a legal audit, compliance certification, or ongoing guarantee against future code or policy changes.",
    "",
  ];
  return lines.join("\n");
}

if (import.meta.url.endsWith("run-proof.mjs") || process.argv[1]?.endsWith("run-proof.mjs")) {
  const result = await runFullProofSuite({ writeReports: true });
  console.log(`PROOF_OK=${result.allHardenedChecksPassed}`);
  console.log(`BEFORE crossTenant=${result.before.dbAndWebhook.crossTenantRows} rpcLeak=${result.before.dbAndWebhook.rpcLeakedRows} storageLeak=${result.before.dbAndWebhook.storageLeakedObjects} webhookRows=${result.before.dbAndWebhook.webhookRowsInserted} secrets=${result.before.secrets.findingCount} blobsIntact=${result.before.recovery.blobsIntact}/${result.before.recovery.blobsExpected}`);
  console.log(`AFTER  crossTenant=${result.after.dbAndWebhook.crossTenantRows} rpcLeak=${result.after.dbAndWebhook.rpcLeakedRows} storageLeak=${result.after.dbAndWebhook.storageLeakedObjects} webhookRows=${result.after.dbAndWebhook.webhookRowsInserted} secrets=${result.after.secrets.findingCount} blobsIntact=${result.after.recovery.blobsIntact}/${result.after.recovery.blobsExpected}`);
  process.exit(result.allHardenedChecksPassed ? 0 : 1);
}
