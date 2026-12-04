import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { PGlite } from "@electric-sql/pglite";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const ROOT_DIR = path.resolve(__dirname, "..");

export const TENANTS = {
  orgA: { id: "11111111-1111-4111-8111-111111111111", name: "Acme SaaS Ltd" },
  orgB: { id: "22222222-2222-4222-8222-222222222222", name: "Beta Cloud Inc" },
  userA: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
  userB: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
};

function readSql(relativePath) {
  return fs.readFileSync(path.join(ROOT_DIR, relativePath), "utf8");
}

/**
 * Spins up an isolated real PostgreSQL (PGlite) database with Supabase auth/storage shims,
 * applies the vulnerable migration, optionally applies the hardened PR migration, and seeds synthetic data.
 */
export async function createDemoDatabase({ hardened = false } = {}) {
  const db = new PGlite();
  await db.waitReady;

  await db.exec(readSql("supabase/test-harness/0000_supabase_local_shim.sql"));
  await db.exec(readSql("supabase/migrations/0001_vulnerable_schema.sql"));
  if (hardened) {
    await db.exec(readSql("supabase/migrations/0002_hardened_rls.sql"));
  }

  await seedSyntheticData(db);
  return db;
}

/** Inserts strictly synthetic multi-tenant fixtures (2 orgs, 2 users, 2 invoices, 2 storage objects). */
export async function seedSyntheticData(db) {
  await db.query(
    `INSERT INTO public.organizations (id, name) VALUES ($1, $2), ($3, $4)`,
    [TENANTS.orgA.id, TENANTS.orgA.name, TENANTS.orgB.id, TENANTS.orgB.name]
  );

  await db.query(
    `INSERT INTO public.memberships (org_id, user_id, role) VALUES ($1, $2, 'owner'), ($3, $4, 'owner')`,
    [TENANTS.orgA.id, TENANTS.userA, TENANTS.orgB.id, TENANTS.userB]
  );

  await db.query(
    `INSERT INTO public.invoices (id, org_id, customer_name, amount_cents, status)
     VALUES ($1, $2, 'Acme Enterprise Plan', 120000, 'paid'),
            ($3, $4, 'Beta Annual Seat', 45000, 'paid')`,
    [
      "33333333-3333-4333-8333-333333333333",
      TENANTS.orgA.id,
      "44444444-4444-4444-8444-444444444444",
      TENANTS.orgB.id,
    ]
  );

  const pathA = `${TENANTS.orgA.id}/contract-q4.pdf`;
  const pathB = `${TENANTS.orgB.id}/onboarding.pdf`;

  await db.query(
    `INSERT INTO public.documents (id, org_id, title, storage_path)
     VALUES ($1, $2, 'Acme Signed MSA (Synthetic)', $3),
            ($4, $5, 'Beta Onboarding PDF (Synthetic)', $6)`,
    [
      "55555555-5555-4555-8555-555555555555",
      TENANTS.orgA.id,
      pathA,
      "66666666-6666-4666-8666-666666666666",
      TENANTS.orgB.id,
      pathB,
    ]
  );

  await db.query(
    `INSERT INTO storage.objects (bucket_id, name, owner)
     VALUES ('client-files', $1, $2), ('client-files', $3, $4)`,
    [pathA, TENANTS.userA, pathB, TENANTS.userB]
  );
}

/**
 * Executes a callback under the non-superuser Postgres `authenticated` role with JWT claims
 * scoped to `userId` inside a single transaction so RLS policies are genuinely enforced.
 */
export async function asAuthenticatedUser(db, userId, fn) {
  const claims = JSON.stringify({ sub: userId, role: "authenticated" });
  return db.transaction(async (tx) => {
    await tx.query(`SELECT set_config('request.jwt.claim.sub', $1, true)`, [userId]);
    await tx.query(`SELECT set_config('request.jwt.claims', $1, true)`, [claims]);
    await tx.exec(`SET LOCAL ROLE authenticated;`);
    return fn(tx);
  });
}
