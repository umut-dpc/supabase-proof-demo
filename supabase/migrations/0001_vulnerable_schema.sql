-- BEFORE state: Realistic Lovable/AI-scaffolded multi-tenant schema.
-- Shallow static checks report "RLS enabled", while 4 critical vulnerabilities leak cross-tenant data.

CREATE TABLE public.organizations (
  id uuid PRIMARY KEY,
  name text NOT NULL
);

CREATE TABLE public.memberships (
  org_id uuid NOT NULL REFERENCES public.organizations(id) ON DELETE CASCADE,
  user_id uuid NOT NULL,
  role text NOT NULL DEFAULT 'member',
  PRIMARY KEY (org_id, user_id)
);

CREATE TABLE public.invoices (
  id uuid PRIMARY KEY,
  org_id uuid NOT NULL REFERENCES public.organizations(id) ON DELETE CASCADE,
  customer_name text NOT NULL,
  amount_cents integer NOT NULL,
  status text NOT NULL DEFAULT 'paid'
);

CREATE TABLE public.documents (
  id uuid PRIMARY KEY,
  org_id uuid NOT NULL REFERENCES public.organizations(id) ON DELETE CASCADE,
  title text NOT NULL,
  storage_path text NOT NULL
);

-- BUG #4: No UNIQUE constraint on event_id allows webhook replay double-crediting.
CREATE TABLE public.webhook_events (
  id integer GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  event_id text NOT NULL,
  org_id uuid NOT NULL REFERENCES public.organizations(id) ON DELETE CASCADE,
  plan text NOT NULL,
  credited_cents integer NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);

ALTER TABLE public.organizations ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.memberships ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.invoices ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.documents ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.webhook_events ENABLE ROW LEVEL SECURITY;

GRANT SELECT ON public.organizations TO authenticated;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.memberships, public.invoices, public.documents TO authenticated;

CREATE POLICY "orgs_auth_read"
  ON public.organizations FOR SELECT TO authenticated
  USING (true);

-- BUG #1: Classic USING (true) policy leaks every tenant's rows to any signed-in user.
CREATE POLICY "memberships_auth_all"
  ON public.memberships FOR ALL TO authenticated
  USING (true) WITH CHECK (true);

CREATE POLICY "invoices_auth_all"
  ON public.invoices FOR ALL TO authenticated
  USING (true) WITH CHECK (true);

CREATE POLICY "documents_auth_all"
  ON public.documents FOR ALL TO authenticated
  USING (true) WITH CHECK (true);

-- BUG #2: SECURITY DEFINER RPC bypasses RLS without validating caller org membership.
CREATE OR REPLACE FUNCTION public.get_org_invoices(p_org_id uuid)
RETURNS SETOF public.invoices
LANGUAGE sql
SECURITY DEFINER
SET search_path = ''
AS $$
  SELECT * FROM public.invoices WHERE org_id = p_org_id;
$$;

-- BUG #3: Storage policy checks only bucket_id, not the tenant folder owner.
CREATE POLICY "client_files_bucket_only"
  ON storage.objects FOR ALL TO authenticated
  USING (bucket_id = 'client-files')
  WITH CHECK (bucket_id = 'client-files');
