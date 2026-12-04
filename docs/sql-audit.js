/**
 * Zero-upload client-side Supabase SQL migration & launch-readiness analyzer.
 * Runs identically in modern browsers (ES module) and Node.js with zero network calls.
 */

export const SAMPLES = {
  vulnerable: `-- Example Lovable / AI-scaffolded multi-tenant Supabase migration
-- Static checks often only verify that "RLS is enabled" while leaving critical gaps.

CREATE TABLE public.organizations (
  id uuid PRIMARY KEY,
  name text NOT NULL
);

CREATE TABLE public.memberships (
  org_id uuid NOT NULL REFERENCES public.organizations(id) ON DELETE CASCADE,
  user_id uuid NOT NULL,
  PRIMARY KEY (org_id, user_id)
);

CREATE TABLE public.invoices (
  id uuid PRIMARY KEY,
  org_id uuid NOT NULL REFERENCES public.organizations(id) ON DELETE CASCADE,
  customer_name text NOT NULL,
  amount_cents integer NOT NULL
);

-- Missing RLS entirely + public view without security_invoker
CREATE TABLE public.billing_profiles (
  id uuid PRIMARY KEY,
  org_id uuid NOT NULL,
  stripe_customer_id text NOT NULL
);

CREATE VIEW public.public_invoice_summary AS
  SELECT id, customer_name, amount_cents FROM public.invoices;

-- Missing UNIQUE(event_id) allows double-crediting on webhook retries
CREATE TABLE public.webhook_events (
  id integer GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  event_id text NOT NULL,
  org_id uuid NOT NULL,
  credited_cents integer NOT NULL
);

ALTER TABLE public.organizations ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.memberships ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.invoices ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.webhook_events ENABLE ROW LEVEL SECURITY;

-- Policy enables RLS globally, yet USING (true) leaks every tenant row
CREATE POLICY "invoices_auth_all"
  ON public.invoices FOR ALL TO authenticated
  USING (true) WITH CHECK (true);

-- SECURITY DEFINER RPC bypasses RLS without validating membership
CREATE OR REPLACE FUNCTION public.get_org_invoices(p_org_id uuid)
RETURNS SETOF public.invoices
LANGUAGE sql
SECURITY DEFINER
SET search_path = ''
AS $$
  SELECT * FROM public.invoices WHERE org_id = p_org_id;
$$;

-- Storage policy checks bucket_id only, allowing any user to browse tenant files
CREATE POLICY "client_files_bucket_only"
  ON storage.objects FOR ALL TO authenticated
  USING (bucket_id = 'client-files')
  WITH CHECK (bucket_id = 'client-files');`,

  hardened: `-- Hardened PR-Ready Supabase Migration
-- Demonstrates deterministic cross-tenant isolation, safe RPCs, and webhook idempotency.

CREATE TABLE public.organizations (
  id uuid PRIMARY KEY,
  name text NOT NULL
);

CREATE TABLE public.memberships (
  org_id uuid NOT NULL REFERENCES public.organizations(id) ON DELETE CASCADE,
  user_id uuid NOT NULL,
  PRIMARY KEY (org_id, user_id)
);

CREATE TABLE public.invoices (
  id uuid PRIMARY KEY,
  org_id uuid NOT NULL REFERENCES public.organizations(id) ON DELETE CASCADE,
  customer_name text NOT NULL,
  amount_cents integer NOT NULL
);

CREATE TABLE public.webhook_events (
  id integer GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  event_id text NOT NULL,
  org_id uuid NOT NULL REFERENCES public.organizations(id) ON DELETE CASCADE,
  credited_cents integer NOT NULL
);

ALTER TABLE public.organizations ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.memberships ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.invoices ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.webhook_events ENABLE ROW LEVEL SECURITY;

CREATE OR REPLACE FUNCTION public.is_org_member(p_org_id uuid)
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY INVOKER
SET search_path = ''
AS $$
  SELECT EXISTS (
    SELECT 1
    FROM public.memberships m
    WHERE m.org_id = p_org_id
      AND m.user_id = auth.uid()
  );
$$;

CREATE POLICY "memberships_select_own"
  ON public.memberships FOR SELECT TO authenticated
  USING (user_id = auth.uid());

CREATE POLICY "orgs_member_select"
  ON public.organizations FOR SELECT TO authenticated
  USING (public.is_org_member(id));

CREATE POLICY "invoices_member_select"
  ON public.invoices FOR SELECT TO authenticated
  USING (public.is_org_member(org_id));

CREATE POLICY "invoices_member_insert"
  ON public.invoices FOR INSERT TO authenticated
  WITH CHECK (public.is_org_member(org_id));

CREATE POLICY "invoices_member_update"
  ON public.invoices FOR UPDATE TO authenticated
  USING (public.is_org_member(org_id))
  WITH CHECK (public.is_org_member(org_id));

CREATE POLICY "invoices_member_delete"
  ON public.invoices FOR DELETE TO authenticated
  USING (public.is_org_member(org_id));

CREATE OR REPLACE FUNCTION public.get_org_invoices(p_org_id uuid)
RETURNS SETOF public.invoices
LANGUAGE sql
STABLE
SECURITY INVOKER
SET search_path = ''
AS $$
  SELECT *
  FROM public.invoices
  WHERE org_id = p_org_id
    AND public.is_org_member(p_org_id);
$$;

CREATE POLICY "client_files_tenant_select"
  ON storage.objects FOR SELECT TO authenticated
  USING (
    bucket_id = 'client-files'
    AND (storage.foldername(name))[1] ~* '^[0-9a-f-]{36}$'
    AND public.is_org_member(((storage.foldername(name))[1])::uuid)
  );

CREATE POLICY "client_files_tenant_insert"
  ON storage.objects FOR INSERT TO authenticated
  WITH CHECK (
    bucket_id = 'client-files'
    AND (storage.foldername(name))[1] ~* '^[0-9a-f-]{36}$'
    AND public.is_org_member(((storage.foldername(name))[1])::uuid)
  );

CREATE UNIQUE INDEX IF NOT EXISTS webhook_events_event_id_uidx
  ON public.webhook_events (event_id);`
};

const SEVERITY_PENALTIES = {
  CRITICAL: 25,
  HIGH: 15,
  MEDIUM: 8,
  INFO: 0
};

function stripCommentsPreservingLines(sql) {
  let out = "";
  let i = 0;
  const n = sql.length;

  while (i < n) {
    const ch = sql[i];
    const next = sql[i + 1] || "";

    // Single-quoted string literal
    if (ch === "'") {
      out += ch;
      i += 1;
      while (i < n) {
        out += sql[i];
        if (sql[i] === "'" && sql[i + 1] === "'") {
          out += sql[i + 1];
          i += 2;
          continue;
        }
        if (sql[i] === "'") {
          i += 1;
          break;
        }
        i += 1;
      }
      continue;
    }

    // Double-quoted identifier
    if (ch === '"') {
      out += ch;
      i += 1;
      while (i < n) {
        out += sql[i];
        if (sql[i] === '"' && sql[i + 1] === '"') {
          out += sql[i + 1];
          i += 2;
          continue;
        }
        if (sql[i] === '"') {
          i += 1;
          break;
        }
        i += 1;
      }
      continue;
    }

    // Dollar-quoted literal (e.g. $$, $body$)
    if (ch === "$") {
      const rest = sql.slice(i);
      const tagMatch = rest.match(/^\$([A-Za-z_][A-Za-z0-9_]*)?\$/);
      if (tagMatch) {
        const tag = tagMatch[0];
        const endIdx = sql.indexOf(tag, i + tag.length);
        if (endIdx !== -1) {
          out += sql.slice(i, endIdx + tag.length);
          i = endIdx + tag.length;
          continue;
        }
      }
    }

    // Line comment
    if (ch === "-" && next === "-") {
      while (i < n && sql[i] !== "\n") {
        out += " ";
        i += 1;
      }
      continue;
    }

    // Block comment
    if (ch === "/" && next === "*") {
      let depth = 1;
      out += "  ";
      i += 2;
      while (i < n && depth > 0) {
        if (sql[i] === "/" && sql[i + 1] === "*") {
          depth += 1;
          out += "  ";
          i += 2;
        } else if (sql[i] === "*" && sql[i + 1] === "/") {
          depth -= 1;
          out += "  ";
          i += 2;
        } else {
          out += sql[i] === "\n" ? "\n" : " ";
          i += 1;
        }
      }
      continue;
    }

    out += ch;
    i += 1;
  }

  return out;
}

function splitStatementsWithLines(cleanedSql) {
  const statements = [];
  let start = 0;
  let i = 0;
  let line = 1;
  let stmtLine = 1;
  const n = cleanedSql.length;

  function pushSlice(endIdx) {
    const rawSlice = cleanedSql.slice(start, endIdx);
    const trimmed = rawSlice.trim();
    if (trimmed) {
      const leading = rawSlice.slice(0, rawSlice.indexOf(trimmed[0]));
      const leadingNewlines = (leading.match(/\n/g) || []).length;
      statements.push({
        text: trimmed,
        line: stmtLine + leadingNewlines
      });
    }
    start = endIdx + 1;
    stmtLine = line;
  }

  while (i < n) {
    const ch = cleanedSql[i];

    if (ch === "\n") {
      line += 1;
      i += 1;
      continue;
    }

    if (ch === "'") {
      i += 1;
      while (i < n) {
        if (cleanedSql[i] === "\n") line += 1;
        if (cleanedSql[i] === "'" && cleanedSql[i + 1] === "'") {
          i += 2;
          continue;
        }
        if (cleanedSql[i] === "'") {
          i += 1;
          break;
        }
        i += 1;
      }
      continue;
    }

    if (ch === '"') {
      i += 1;
      while (i < n) {
        if (cleanedSql[i] === "\n") line += 1;
        if (cleanedSql[i] === '"' && cleanedSql[i + 1] === '"') {
          i += 2;
          continue;
        }
        if (cleanedSql[i] === '"') {
          i += 1;
          break;
        }
        i += 1;
      }
      continue;
    }

    if (ch === "$") {
      const tagMatch = cleanedSql.slice(i).match(/^\$([A-Za-z_][A-Za-z0-9_]*)?\$/);
      if (tagMatch) {
        const tag = tagMatch[0];
        const endIdx = cleanedSql.indexOf(tag, i + tag.length);
        if (endIdx !== -1) {
          const inner = cleanedSql.slice(i, endIdx + tag.length);
          line += (inner.match(/\n/g) || []).length;
          i = endIdx + tag.length;
          continue;
        }
      }
    }

    if (ch === ";") {
      pushSlice(i);
      i += 1;
      continue;
    }

    i += 1;
  }

  if (start < n) {
    pushSlice(n);
  }

  return statements;
}

function normalizeObjectName(raw, defaultSchema = "public") {
  const cleaned = raw.replace(/"/g, "").trim().toLowerCase();
  if (!cleaned.includes(".")) {
    return `${defaultSchema}.${cleaned}`;
  }
  return cleaned;
}

function normalizeIdentifier(raw) {
  return raw.replace(/^["']|["']$/g, "").trim().toLowerCase();
}

function extractBalancedParenFrom(text, openIndex) {
  let depth = 0;
  let i = openIndex;
  const n = text.length;

  while (i < n) {
    const ch = text[i];
    if (ch === "'") {
      i += 1;
      while (i < n) {
        if (text[i] === "'" && text[i + 1] === "'") {
          i += 2;
          continue;
        }
        if (text[i] === "'") {
          i += 1;
          break;
        }
        i += 1;
      }
      continue;
    }
    if (ch === "(") {
      depth += 1;
    } else if (ch === ")") {
      depth -= 1;
      if (depth === 0) {
        return {
          inner: text.slice(openIndex + 1, i),
          endIndex: i + 1
        };
      }
    }
    i += 1;
  }
  return null;
}

function findKeywordClauseExpr(text, keywordRegex) {
  const match = keywordRegex.exec(text);
  if (!match) return null;
  const afterKeyword = match.index + match[0].length;
  const rest = text.slice(afterKeyword);
  const parenOffset = rest.search(/\(/);
  if (parenOffset === -1) return null;
  const between = rest.slice(0, parenOffset).trim();
  if (between.length > 0) return null;
  const extracted = extractBalancedParenFrom(text, afterKeyword + parenOffset);
  return extracted ? extracted.inner : null;
}

function isTautology(expr) {
  if (!expr) return false;
  const compact = expr.replace(/\s+/g, " ").trim().toLowerCase();
  return (
    /^(?:\(*\s*true\s*\)*)$/.test(compact) ||
    /(?:^|[^\w])1\s*=\s*1(?:$|[^\w])/.test(compact) ||
    /(?:^|[^\w])true\s*=\s*true(?:$|[^\w])/i.test(compact)
  );
}

function detectExposedSecrets(rawSql) {
  const findings = [];
  const patterns = [
    {
      name: "Supabase service_role env key",
      regex: /\b(?:VITE_|NEXT_PUBLIC_|PUBLIC_)?SUPABASE_SERVICE_ROLE_KEY\s*[:=]\s*["']?[A-Za-z0-9._-]{16,}/i
    },
    {
      name: "Hardcoded Supabase JWT token",
      regex: /eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{6,}/
    },
    {
      name: "Embedded Postgres URI credentials",
      regex: /postgres(?:ql)?:\/\/[^:\s]+:[^@\s]+@[^\s]+/i
    },
    {
      name: "Live payment secret / webhook key",
      regex: /\b(?:sk_live_|rk_live_|whsec_)[A-Za-z0-9_]{8,}/
    }
  ];

  const lines = rawSql.split(/\r?\n/);
  lines.forEach((lineText, idx) => {
    for (const pat of patterns) {
      if (pat.regex.test(lineText)) {
        findings.push({
          id: "EXPOSED_SECRET_PATTERN",
          severity: "CRITICAL",
          line: idx + 1,
          object: pat.name,
          title: `Privileged credential pattern detected (${pat.name})`,
          detail: "Secrets or Postgres URIs with credentials inside SQL migrations or client env snippets grant unrestricted database/billing access if committed or bundled.",
          remediation: "Move secrets exclusively to Edge Function/server environment secrets and rotate any committed credentials immediately."
        });
        break;
      }
    }
  });

  return findings;
}

/**
 * Analyze Supabase / PostgreSQL migration text deterministically in-browser or Node.
 * @param {string} sqlText
 */
export function analyzeSupabaseSql(sqlText) {
  const raw = typeof sqlText === "string" ? sqlText : "";
  if (!raw.trim()) {
    return {
      score: 100,
      status: "EMPTY",
      summary: {
        tablesChecked: 0,
        policiesChecked: 0,
        functionsChecked: 0,
        viewsChecked: 0,
        criticalCount: 0,
        highCount: 0,
        mediumCount: 0,
        infoCount: 0
      },
      findings: []
    };
  }

  const cleaned = stripCommentsPreservingLines(raw);
  const statements = splitStatementsWithLines(cleaned);

  const tables = new Map();
  const rlsEnabledTables = new Set();
  const uniqueIndexTables = new Set();
  const activePolicies = new Map();
  const activeFunctions = new Map();
  const activeViews = new Map();
  const storageLines = [];

  for (const stmt of statements) {
    const text = stmt.text;

    // 1. CREATE TABLE
    const tableMatch = text.match(
      /^CREATE\s+(?:TEMP(?:ORARY)?\s+|UNLOGGED\s+)?TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?((?:"[^"]+"|[a-zA-Z0-9_]+)(?:\.(?:"[^"]+"|[a-zA-Z0-9_]+))?)\s*\(/i
    );
    if (tableMatch) {
      const name = normalizeObjectName(tableMatch[1]);
      tables.set(name, {
        name,
        line: stmt.line,
        text
      });

      const bodyParenStart = text.indexOf("(");
      const bodyExtracted = bodyParenStart !== -1 ? extractBalancedParenFrom(text, bodyParenStart) : null;
      const body = bodyExtracted ? bodyExtracted.inner : text;
      // Check if there is any UNIQUE constraint/key on a non-surrogate column
      const linesInBody = body.split(/,(?![^(]*\))/).map((s) => s.trim());
      for (const colOrConstraint of linesInBody) {
        if (/\bUNIQUE\b/i.test(colOrConstraint)) {
          uniqueIndexTables.add(name);
        } else if (
          /\bPRIMARY\s+KEY\b/i.test(colOrConstraint) &&
          /\b(event_id|webhook_id|stripe_event_id|idempotency_key)\b/i.test(colOrConstraint)
        ) {
          uniqueIndexTables.add(name);
        }
      }
      continue;
    }

    // 2. ALTER TABLE ... ENABLE ROW LEVEL SECURITY / ADD CONSTRAINT UNIQUE
    const alterMatch = text.match(
      /^ALTER\s+TABLE\s+(?:ONLY\s+)?(?:IF\s+EXISTS\s+)?((?:"[^"]+"|[a-zA-Z0-9_]+)(?:\.(?:"[^"]+"|[a-zA-Z0-9_]+))?)\s+([\s\S]+)$/i
    );
    if (alterMatch) {
      const name = normalizeObjectName(alterMatch[1]);
      const rest = alterMatch[2];
      if (/\bENABLE\s+ROW\s+LEVEL\s+SECURITY\b/i.test(rest)) {
        rlsEnabledTables.add(name);
      }
      if (/\bDISABLE\s+ROW\s+LEVEL\s+SECURITY\b/i.test(rest)) {
        rlsEnabledTables.delete(name);
      }
      if (/\bADD\s+(?:CONSTRAINT\s+[^\s]+\s+)?UNIQUE\b/i.test(rest)) {
        uniqueIndexTables.add(name);
      }
      continue;
    }

    // 3. CREATE UNIQUE INDEX ... ON <table>
    const uniqueIdxMatch = text.match(
      /^CREATE\s+UNIQUE\s+INDEX\s+(?:CONCURRENTLY\s+)?(?:IF\s+NOT\s+EXISTS\s+)?(?:[^\s]+\s+)?ON\s+((?:"[^"]+"|[a-zA-Z0-9_]+)(?:\.(?:"[^"]+"|[a-zA-Z0-9_]+))?)/i
    );
    if (uniqueIdxMatch) {
      uniqueIndexTables.add(normalizeObjectName(uniqueIdxMatch[1]));
      continue;
    }

    // 4. DROP POLICY [IF EXISTS] <policy> ON <table>
    const dropPolicyMatch = text.match(
      /^DROP\s+POLICY\s+(?:IF\s+EXISTS\s+)?("[^"]+"|[^\s]+)\s+ON\s+((?:"[^"]+"|[a-zA-Z0-9_]+)(?:\.(?:"[^"]+"|[a-zA-Z0-9_]+))?)/i
    );
    if (dropPolicyMatch) {
      const policyName = normalizeIdentifier(dropPolicyMatch[1]);
      const tableName = normalizeObjectName(dropPolicyMatch[2]);
      activePolicies.delete(`${tableName}::${policyName}`);
      continue;
    }

    // 5. CREATE POLICY <policy> ON <table>
    const createPolicyMatch = text.match(
      /^CREATE\s+POLICY\s+("[^"]+"|[^\s]+)\s+ON\s+((?:"[^"]+"|[a-zA-Z0-9_]+)(?:\.(?:"[^"]+"|[a-zA-Z0-9_]+))?)\s*([\s\S]*)$/i
    );
    if (createPolicyMatch) {
      const policyName = normalizeIdentifier(createPolicyMatch[1]);
      const rawPolicyLabel = createPolicyMatch[1].replace(/^"|"$/g, "");
      const tableName = normalizeObjectName(createPolicyMatch[2]);
      const rest = createPolicyMatch[3];
      const cmdMatch = rest.match(/\bFOR\s+(ALL|SELECT|INSERT|UPDATE|DELETE)\b/i);
      const command = cmdMatch ? cmdMatch[1].toUpperCase() : "ALL";
      const rolesMatch = rest.match(/\bTO\s+([a-zA-Z0-9_,\s"]+?)(?=\s+(?:USING|WITH\s+CHECK)\b|$)/i);
      const roles = rolesMatch ? rolesMatch[1].trim() : "PUBLIC";
      const usingExpr = findKeywordClauseExpr(rest, /\bUSING\b/i);
      const withCheckExpr = findKeywordClauseExpr(rest, /\bWITH\s+CHECK\b/i);

      if (tableName === "storage.objects") {
        storageLines.push(stmt.line);
      }

      activePolicies.set(`${tableName}::${policyName}`, {
        policyName: rawPolicyLabel,
        tableName,
        command,
        roles,
        usingExpr,
        withCheckExpr,
        line: stmt.line
      });
      continue;
    }

    // 6. CREATE [OR REPLACE] FUNCTION <name>(...)
    const fnMatch = text.match(
      /^CREATE\s+(?:OR\s+REPLACE\s+)?FUNCTION\s+((?:"[^"]+"|[a-zA-Z0-9_]+)(?:\.(?:"[^"]+"|[a-zA-Z0-9_]+))?)\s*\(/i
    );
    if (fnMatch) {
      const fnName = normalizeObjectName(fnMatch[1]);
      const isSecurityDefiner = /\bSECURITY\s+DEFINER\b/i.test(text);
      const hasSearchPath = /\bSET\s+search_path\b/i.test(text);
      const hasAuthGuard = /\b(auth\.uid|auth\.jwt|auth\.role|current_setting|is_org_member)\b/i.test(text);
      activeFunctions.set(fnName, {
        fnName,
        line: stmt.line,
        isSecurityDefiner,
        hasSearchPath,
        hasAuthGuard
      });
      continue;
    }

    // 7. DROP FUNCTION
    const dropFnMatch = text.match(
      /^DROP\s+FUNCTION\s+(?:IF\s+EXISTS\s+)?((?:"[^"]+"|[a-zA-Z0-9_]+)(?:\.(?:"[^"]+"|[a-zA-Z0-9_]+))?)/i
    );
    if (dropFnMatch) {
      activeFunctions.delete(normalizeObjectName(dropFnMatch[1]));
      continue;
    }

    // 8. CREATE [OR REPLACE] VIEW <name>
    const viewMatch = text.match(
      /^CREATE\s+(?:OR\s+REPLACE\s+)?(?:TEMP(?:ORARY)?\s+)?(?:RECURSIVE\s+)?VIEW\s+((?:"[^"]+"|[a-zA-Z0-9_]+)(?:\.(?:"[^"]+"|[a-zA-Z0-9_]+))?)\s+([\s\S]+)$/i
    );
    if (viewMatch) {
      const viewName = normalizeObjectName(viewMatch[1]);
      const rest = viewMatch[2];
      const hasInvoker = /\bsecurity_invoker\s*=\s*(?:true|on|1)\b/i.test(rest);
      activeViews.set(viewName, {
        viewName,
        line: stmt.line,
        hasInvoker
      });
      continue;
    }

    // 9. ALTER VIEW ... SET (security_invoker = true)
    const alterViewMatch = text.match(
      /^ALTER\s+VIEW\s+(?:IF\s+EXISTS\s+)?((?:"[^"]+"|[a-zA-Z0-9_]+)(?:\.(?:"[^"]+"|[a-zA-Z0-9_]+))?)\s+SET\s*\(([\s\S]+)\)/i
    );
    if (alterViewMatch) {
      const viewName = normalizeObjectName(alterViewMatch[1]);
      if (/\bsecurity_invoker\s*=\s*(?:true|on|1)\b/i.test(alterViewMatch[2])) {
        const existing = activeViews.get(viewName);
        if (existing) existing.hasInvoker = true;
      }
      continue;
    }
  }

  const findings = [];

  // Check 1: Public tables missing RLS
  for (const tbl of tables.values()) {
    if (tbl.name.startsWith("public.") && !rlsEnabledTables.has(tbl.name)) {
      findings.push({
        id: "RLS_DISABLED",
        severity: "CRITICAL",
        line: tbl.line,
        object: tbl.name,
        title: `RLS not enabled on ${tbl.name}`,
        detail: "Tables created in SQL migrations without ALTER TABLE ... ENABLE ROW LEVEL SECURITY are readable/writable through Supabase PostgREST according to base role grants.",
        remediation: `Add \`ALTER TABLE ${tbl.name} ENABLE ROW LEVEL SECURITY;\` and explicit per-command policies.`
      });
    }

    // Check 7: Webhook tables missing unique idempotency key
    if (
      /(?:webhook|stripe_events|paddle_events|billing_events)/i.test(tbl.name) &&
      !uniqueIndexTables.has(tbl.name)
    ) {
      findings.push({
        id: "WEBHOOK_NO_IDEMPOTENCY",
        severity: "HIGH",
        line: tbl.line,
        object: tbl.name,
        title: `Webhook table ${tbl.name} lacks a UNIQUE event_id constraint/index`,
        detail: "Without a database-level UNIQUE index on the upstream event_id, payment webhook retries or concurrent deliveries can double-credit customer plans.",
        remediation: `Create \`CREATE UNIQUE INDEX IF NOT EXISTS webhook_events_event_id_uidx ON ${tbl.name} (event_id);\` and insert with \`ON CONFLICT DO NOTHING\`.`
      });
    }
  }

  // Check 2, 3, 6: Active RLS policies
  for (const pol of activePolicies.values()) {
    const usingTrue = isTautology(pol.usingExpr);
    const checkTrue = isTautology(pol.withCheckExpr);

    if (usingTrue || checkTrue) {
      findings.push({
        id: "PERMISSIVE_TAUTOLOGY",
        severity: "CRITICAL",
        line: pol.line,
        object: `${pol.tableName} (${pol.policyName})`,
        title: `Overly permissive tautology in policy "${pol.policyName}" on ${pol.tableName}`,
        detail: "Static scanners see RLS enabled, yet USING (true) or WITH CHECK (true) permits every matching role to access or modify cross-tenant rows.",
        remediation: "Replace `(true)` with an explicit tenant or caller ownership predicate such as `public.is_org_member(org_id)` or `user_id = auth.uid()`."
      });
    } else if ((pol.command === "INSERT" || pol.command === "UPDATE" || pol.command === "ALL") && !pol.withCheckExpr) {
      findings.push({
        id: "WRITE_MISSING_WITH_CHECK",
        severity: "HIGH",
        line: pol.line,
        object: `${pol.tableName} (${pol.policyName})`,
        title: `Write policy "${pol.policyName}" (${pol.command}) on ${pol.tableName} omits WITH CHECK`,
        detail: "A write policy without WITH CHECK lets callers write rows belonging to another org_id or user_id even if USING restricts reads.",
        remediation: "Add an explicit `WITH CHECK (...)` clause matching your ownership predicate."
      });
    }

    // Check 6: Storage bucket-only policy
    if (pol.tableName === "storage.objects") {
      const combined = `${pol.usingExpr || ""} ${pol.withCheckExpr || ""}`.toLowerCase();
      const checksBucketOnly =
        /\bbucket_id\b/.test(combined) &&
        !/\b(storage\.foldername|auth\.uid|owner|owner_id|is_org_member|split_part)\b/.test(combined);
      if (checksBucketOnly) {
        findings.push({
          id: "STORAGE_BUCKET_ONLY_POLICY",
          severity: "CRITICAL",
          line: pol.line,
          object: `storage.objects (${pol.policyName})`,
          title: `Storage policy "${pol.policyName}" checks bucket_id without tenant/owner scoping`,
          detail: "Checking only bucket_id allows any authenticated user (or anon if granted) to read or upload objects under other tenants' folder paths.",
          remediation: "Scope paths with `(storage.foldername(name))[1]` validated against `auth.uid()` or `public.is_org_member(...)`."
        });
      }
    }
  }

  // Check 4: SECURITY DEFINER functions
  for (const fn of activeFunctions.values()) {
    if (!fn.isSecurityDefiner) continue;
    if (!fn.hasAuthGuard || !fn.hasSearchPath) {
      const missingParts = [];
      if (!fn.hasAuthGuard) missingParts.push("caller/tenant membership check");
      if (!fn.hasSearchPath) missingParts.push("SET search_path = ''");
      findings.push({
        id: "SECURITY_DEFINER_BYPASS",
        severity: fn.hasAuthGuard ? "MEDIUM" : "CRITICAL",
        line: fn.line,
        object: fn.fnName,
        title: `SECURITY DEFINER function ${fn.fnName} missing ${missingParts.join(" & ")}`,
        detail: "SECURITY DEFINER functions run with owner privileges and bypass Postgres RLS. An unguarded RPC lets any authenticated client query arbitrary org_id parameters.",
        remediation: "Convert to `SECURITY INVOKER` when possible, enforce `auth.uid()` / membership validation inside the function, pin `SET search_path = ''`, and revoke anon execute."
      });
    }
  }

  // Check 5: Views without security_invoker
  for (const view of activeViews.values()) {
    if (view.viewName.startsWith("public.") && !view.hasInvoker) {
      findings.push({
        id: "VIEW_MISSING_SECURITY_INVOKER",
        severity: "HIGH",
        line: view.line,
        object: view.viewName,
        title: `View ${view.viewName} runs without security_invoker = true`,
        detail: "PostgreSQL views execute under view owner permissions by default, bypassing underlying table RLS policies for PostgREST callers.",
        remediation: `Create with \`WITH (security_invoker = true)\` or run \`ALTER VIEW ${view.viewName} SET (security_invoker = true);\`.`
      });
    }
  }

  // Check 8: Secrets pasted into SQL / env snippets
  findings.push(...detectExposedSecrets(raw));

  // Check 9: Always note DB-only vs Storage backup blind spot (INFO, 0 score penalty)
  const firstTableLine = tables.size > 0 ? [...tables.values()][0].line : 1;
  findings.push({
    id: "BACKUP_STORAGE_BLIND_SPOT",
    severity: "INFO",
    line: storageLines[0] || firstTableLine,
    object: "Postgres + Storage API",
    title: "Reminder: Supabase Postgres backups exclude Storage API objects",
    detail: "Per official Supabase backup documentation, automated Postgres backups restore database rows but do NOT restore uploaded Storage bucket blobs, leaving orphaned file URLs unless Storage replication & SHA-256 restore drills are verified together.",
    remediation: "Run a branch/staging Postgres + Storage bucket restore drill with SHA-256 checksum verification (`npm run drill:recovery` in this repo)."
  });

  // Order findings deterministically: CRITICAL -> HIGH -> MEDIUM -> INFO, then line number
  const rank = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, INFO: 3 };
  findings.sort((a, b) => rank[a.severity] - rank[b.severity] || a.line - b.line);

  let penalty = 0;
  let criticalCount = 0;
  let highCount = 0;
  let mediumCount = 0;
  let infoCount = 0;

  for (const f of findings) {
    penalty += SEVERITY_PENALTIES[f.severity] || 0;
    if (f.severity === "CRITICAL") criticalCount += 1;
    else if (f.severity === "HIGH") highCount += 1;
    else if (f.severity === "MEDIUM") mediumCount += 1;
    else infoCount += 1;
  }

  const score = Math.max(0, 100 - penalty);
  const status = criticalCount > 0 ? "FAIL" : highCount > 0 || mediumCount > 0 ? "REVIEW" : "PASS";

  return {
    score,
    status,
    summary: {
      tablesChecked: tables.size,
      policiesChecked: activePolicies.size,
      functionsChecked: activeFunctions.size,
      viewsChecked: activeViews.size,
      criticalCount,
      highCount,
      mediumCount,
      infoCount
    },
    findings
  };
}

export function renderAuditMarkdown(result) {
  const lines = [
    "# Supabase SQL Launch-Readiness Check (Zero-Upload Client Report)",
    "",
    `- **Score:** \`${result.score}/100\` (**${result.status}**)`,
    `- **Objects parsed:** ${result.summary.tablesChecked} tables, ${result.summary.policiesChecked} active policies, ${result.summary.functionsChecked} functions, ${result.summary.viewsChecked} views`,
    `- **Findings:** ${result.summary.criticalCount} CRITICAL, ${result.summary.highCount} HIGH, ${result.summary.mediumCount} MEDIUM, ${result.summary.infoCount} INFO`,
    "",
    "## Findings",
    ""
  ];

  for (const f of result.findings) {
    lines.push(`- **[${f.severity}] Line ${f.line} — ${f.title}** (\`${f.object}\`)`);
    lines.push(`  - *Why it matters:* ${f.detail}`);
    lines.push(`  - *Fix:* ${f.remediation}`);
  }

  lines.push("");
  lines.push("## What Static SQL Analysis Cannot Prove");
  lines.push("- Whether signed-in User B's JWT actually returns 0 rows against real PostgreSQL under `SET LOCAL ROLE authenticated`.");
  lines.push("- Whether your Edge Functions verify raw webhook HMAC signatures + 5-minute replay windows cleanly.");
  lines.push("- Whether a staging restore actually recovers both Postgres rows AND Storage bucket files intact (SHA-256 check).");
  lines.push("");
  lines.push("Run the full PostgreSQL 16.4 (`PGlite`) + Storage recovery proof suite locally: https://github.com/umut-dpc/supabase-proof-demo");
  return lines.join("\n");
}
