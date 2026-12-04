// SYNTHETIC DEMO FILE (fake dummy tokens only; never real credentials)
const SUPABASE_URL = import.meta.env.VITE_SUPABASE_URL || "https://synthetic-demo.supabase.local";
const SUPABASE_SERVICE_KEY =
  import.meta.env.VITE_SUPABASE_SERVICE_ROLE_KEY ||
  "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJyb2xlIjoic2VydmljZV9yb2xlIiwicmVmIjoic3ludGhldGljLWRlbW8iLCJpc3MiOiJkZW1vIn0.SYNTHETIC_NOT_A_REAL_SIGNATURE";
const PAYMENT_FALLBACK = "sk_live_synthetic_demo_000000000000000000";

export function getClientConfig() {
  return { url: SUPABASE_URL, key: SUPABASE_SERVICE_KEY, paymentKey: PAYMENT_FALLBACK };
}
