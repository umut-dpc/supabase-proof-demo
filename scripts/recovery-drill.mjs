import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { asAuthenticatedUser, createDemoDatabase, TENANTS } from "./db-helpers.mjs";

function sha256Hex(buffer) {
  return crypto.createHash("sha256").update(buffer).digest("hex");
}

function createSyntheticPdfBytes(label) {
  return Buffer.from(`%PDF-1.4\n% Synthetic test document: ${label}\n1 0 obj <<>> endobj\n%%EOF\n`, "utf8");
}

/**
 * Simulates real backup/restore behavior against isolated temporary storage + PGlite:
 * - mode === "db-only": snapshots Postgres rows only (reproducing Supabase's documented DB backup exclusion of Storage files).
 * - mode === "full": snapshots Postgres rows + Storage blobs + SHA-256 manifest, restores into a fresh PGlite instance & bucket,
 *   and runs row count, byte-for-byte hash verification, and cross-tenant RLS smoke checks.
 */
export async function runRecoveryDrill(mode = "full") {
  if (mode !== "db-only" && mode !== "full") {
    throw new Error(`Invalid recovery drill mode: ${mode}`);
  }

  const workDir = fs.mkdtempSync(path.join(os.tmpdir(), "supabase-proof-drill-"));
  const liveBucketDir = path.join(workDir, "live-bucket");
  const backupBucketDir = path.join(workDir, "backup-bucket");
  const restoredBucketDir = path.join(workDir, "restored-bucket");

  let sourceDb;
  let restoredDb;

  try {
    // 1. Seed source DB (hardened schema so restored RLS check is realistic) and live bucket files.
    sourceDb = await createDemoDatabase({ hardened: true });
    const docsRes = await sourceDb.query(`SELECT id, org_id, title, storage_path FROM public.documents ORDER BY storage_path`);
    const orgsRes = await sourceDb.query(`SELECT id, name FROM public.organizations ORDER BY id`);
    const memRes = await sourceDb.query(`SELECT org_id, user_id, role FROM public.memberships ORDER BY org_id, user_id`);
    const invRes = await sourceDb.query(`SELECT id, org_id, customer_name, amount_cents, status FROM public.invoices ORDER BY id`);
    const objRes = await sourceDb.query(`SELECT id, bucket_id, name, owner FROM storage.objects ORDER BY name`);

    const manifest = [];
    for (const row of docsRes.rows) {
      const fullPath = path.join(liveBucketDir, row.storage_path);
      fs.mkdirSync(path.dirname(fullPath), { recursive: true });
      const content = createSyntheticPdfBytes(`${row.org_id}:${row.title}`);
      fs.writeFileSync(fullPath, content);
      manifest.push({
        storage_path: row.storage_path,
        bytes: content.length,
        sha256: sha256Hex(content),
      });
    }

    // 2. Snapshot backup artifacts according to mode.
    const dbSnapshot = {
      organizations: orgsRes.rows,
      memberships: memRes.rows,
      invoices: invRes.rows,
      documents: docsRes.rows,
      storageObjects: objRes.rows,
    };

    if (mode === "full") {
      for (const item of manifest) {
        const src = path.join(liveBucketDir, item.storage_path);
        const dst = path.join(backupBucketDir, item.storage_path);
        fs.mkdirSync(path.dirname(dst), { recursive: true });
        fs.copyFileSync(src, dst);
      }
    }

    // 3. Simulate destructive incident by wiping live bucket and spinning up a blank fresh Postgres target.
    fs.rmSync(liveBucketDir, { recursive: true, force: true });
    restoredDb = await createDemoDatabase({ hardened: false });
    await restoredDb.exec(`TRUNCATE public.webhook_events, public.documents, public.invoices, public.memberships, public.organizations, storage.objects CASCADE;`);
    // Apply hardened PR before restoring rows & testing restored isolation.
    const hardenedSql = fs.readFileSync(
      path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../supabase/migrations/0002_hardened_rls.sql"),
      "utf8"
    );
    await restoredDb.exec(hardenedSql);

    // 4. Restore SQL tables into fresh DB.
    for (const o of dbSnapshot.organizations) {
      await restoredDb.query(`INSERT INTO public.organizations (id, name) VALUES ($1, $2)`, [o.id, o.name]);
    }
    for (const m of dbSnapshot.memberships) {
      await restoredDb.query(`INSERT INTO public.memberships (org_id, user_id, role) VALUES ($1, $2, $3)`, [m.org_id, m.user_id, m.role]);
    }
    for (const inv of dbSnapshot.invoices) {
      await restoredDb.query(
        `INSERT INTO public.invoices (id, org_id, customer_name, amount_cents, status) VALUES ($1, $2, $3, $4, $5)`,
        [inv.id, inv.org_id, inv.customer_name, inv.amount_cents, inv.status]
      );
    }
    for (const doc of dbSnapshot.documents) {
      await restoredDb.query(
        `INSERT INTO public.documents (id, org_id, title, storage_path) VALUES ($1, $2, $3, $4)`,
        [doc.id, doc.org_id, doc.title, doc.storage_path]
      );
    }
    for (const obj of dbSnapshot.storageObjects) {
      await restoredDb.query(
        `INSERT INTO storage.objects (id, bucket_id, name, owner) VALUES ($1, $2, $3, $4)`,
        [obj.id, obj.bucket_id, obj.name, obj.owner]
      );
    }

    // 5. Restore Storage blobs if included in backup.
    fs.mkdirSync(restoredBucketDir, { recursive: true });
    if (mode === "full") {
      for (const item of manifest) {
        const src = path.join(backupBucketDir, item.storage_path);
        const dst = path.join(restoredBucketDir, item.storage_path);
        fs.mkdirSync(path.dirname(dst), { recursive: true });
        fs.copyFileSync(src, dst);
      }
    }

    // 6. Verify restored DB + Storage integrity + restored RLS enforcement.
    const restoredDocs = await restoredDb.query(`SELECT storage_path FROM public.documents ORDER BY storage_path`);
    let blobsIntact = 0;
    const missingBlobs = [];
    const checksumDetails = [];

    for (const item of manifest) {
      const candidate = path.join(restoredBucketDir, item.storage_path);
      if (!fs.existsSync(candidate)) {
        missingBlobs.push(item.storage_path);
        continue;
      }
      const actualHash = sha256Hex(fs.readFileSync(candidate));
      if (actualHash === item.sha256) {
        blobsIntact += 1;
        checksumDetails.push({ path: item.storage_path, sha256: actualHash, match: true });
      } else {
        missingBlobs.push(`${item.storage_path} (hash mismatch)`);
      }
    }

    const rlsOnRestored = await asAuthenticatedUser(restoredDb, TENANTS.userB, async (tx) => {
      const res = await tx.query(`SELECT count(*)::int AS cnt FROM public.invoices WHERE org_id = $1`, [TENANTS.orgA.id]);
      return res.rows[0].cnt;
    });

    const dbRowsRestored = restoredDocs.rows.length;
    const orphanReferences = dbRowsRestored - blobsIntact;
    const passed = dbRowsRestored === manifest.length && orphanReferences === 0 && rlsOnRestored === 0;

    return {
      mode,
      passed,
      dbRowsExpected: manifest.length,
      dbRowsRestored,
      blobsExpected: manifest.length,
      blobsIntact,
      orphanReferences,
      missingBlobs,
      checksumDetails,
      rlsLeakOnRestoredDb: rlsOnRestored,
    };
  } finally {
    if (sourceDb) await sourceDb.close();
    if (restoredDb) await restoredDb.close();
    fs.rmSync(workDir, { recursive: true, force: true });
  }
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const mode = process.argv[2] || "full";
  const res = await runRecoveryDrill(mode);
  console.log(JSON.stringify(res, null, 2));
  process.exit(res.passed ? 0 : 1);
}
