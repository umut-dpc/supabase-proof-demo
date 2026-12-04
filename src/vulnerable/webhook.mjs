/**
 * BEFORE state: Naive vibe-coded webhook handler.
 * Accepts unsigned payloads and blindly inserts duplicate billing credits on replay.
 */
export async function handleVulnerableWebhook({ db, rawBody }) {
  const payload = JSON.parse(rawBody);
  await db.query(
    `INSERT INTO public.webhook_events (event_id, org_id, plan, credited_cents)
     VALUES ($1, $2, $3, $4)`,
    [payload.eventId, payload.orgId, payload.plan, payload.amountCents]
  );
  return { accepted: true, status: 200, reason: "blindly_inserted" };
}
