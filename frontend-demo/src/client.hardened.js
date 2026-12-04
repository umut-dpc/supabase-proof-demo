// HARDENED CLIENT FILE: public anon key only; privileged keys kept server-side.
const SUPABASE_URL = import.meta.env.VITE_SUPABASE_URL || "https://synthetic-demo.supabase.local";
const SUPABASE_ANON_KEY =
  import.meta.env.VITE_SUPABASE_ANON_KEY ||
  "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJyb2xlIjoiYW5vbiIsInJlZiI6InN5bnRoZXRpYy1kZW1vIiwiaXNzIjoiZGVtbyJ9.SYNTHETIC_PUBLIC_ANON_SIGNATURE";

export function getClientConfig() {
  return { url: SUPABASE_URL, anonKey: SUPABASE_ANON_KEY };
}
