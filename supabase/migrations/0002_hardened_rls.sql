-- AFTER PR: Hardened multi-tenant isolation, safe RPC, scoped storage policy, and idempotent webhook index.

DROP POLICY IF EXISTS "orgs_auth_read" ON public.organizations;
DROP POLICY IF EXISTS "memberships_auth_all" ON public.memberships;
DROP POLICY IF EXISTS "invoices_auth_all" ON public.invoices;
DROP POLICY IF EXISTS "documents_auth_all" ON public.documents;
DROP POLICY IF EXISTS "client_files_bucket_only" ON storage.objects;

-- Helper evaluated under caller identity (SECURITY INVOKER) against caller's own membership rows.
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

REVOKE ALL ON FUNCTION public.is_org_member(uuid) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.is_org_member(uuid) TO authenticated;

-- Users can see only their own memberships; client roles cannot self-assign into arbitrary orgs.
CREATE POLICY "memberships_select_own"
  ON public.memberships FOR SELECT TO authenticated
  USING (user_id = auth.uid());

CREATE POLICY "orgs_member_select"
  ON public.organizations FOR SELECT TO authenticated
  USING (public.is_org_member(id));

-- Explicit per-command tenant policies for invoices.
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

-- Explicit per-command tenant policies for documents.
CREATE POLICY "documents_member_select"
  ON public.documents FOR SELECT TO authenticated
  USING (public.is_org_member(org_id));

CREATE POLICY "documents_member_insert"
  ON public.documents FOR INSERT TO authenticated
  WITH CHECK (public.is_org_member(org_id));

CREATE POLICY "documents_member_update"
  ON public.documents FOR UPDATE TO authenticated
  USING (public.is_org_member(org_id))
  WITH CHECK (public.is_org_member(org_id));

CREATE POLICY "documents_member_delete"
  ON public.documents FOR DELETE TO authenticated
  USING (public.is_org_member(org_id));

-- Fix #2: Convert RPC to SECURITY INVOKER with caller membership check + revoke anon access.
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

REVOKE ALL ON FUNCTION public.get_org_invoices(uuid) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.get_org_invoices(uuid) TO authenticated;

-- Fix #3: Storage objects scoped to caller's verified org_id top-level folder (<org_id>/<file>).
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

CREATE POLICY "client_files_tenant_delete"
  ON storage.objects FOR DELETE TO authenticated
  USING (
    bucket_id = 'client-files'
    AND (storage.foldername(name))[1] ~* '^[0-9a-f-]{36}$'
    AND public.is_org_member(((storage.foldername(name))[1])::uuid)
  );

-- Fix #4: Atomic idempotency key for payment webhooks.
CREATE UNIQUE INDEX IF NOT EXISTS webhook_events_event_id_uidx
  ON public.webhook_events (event_id);
