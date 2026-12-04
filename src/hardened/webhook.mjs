import crypto from "node:crypto";

const DEFAULT_MAX_AGE_SECONDS = 300;

/** Compute deterministic HMAC-SHA256 webhook signature over `${timestamp}.${rawBody}`. */
export function signWebhookPayload(rawBody, secret, timestampSec) {
  const signedContent = `${timestampSec}.${rawBody}`;
  const digest = crypto.createHmac("sha256", secret).update(signedContent, "utf8").digest("hex");
  return `t=${timestampSec},v1=${digest}`;
}

function parseSignatureHeader(headerValue) {
  if (typeof headerValue !== "string") return null;
  const parts = Object.fromEntries(
    headerValue
      .split(",")
      .map((pair) => pair.trim().split("="))
      .filter(([k, v]) => k && v)
  );
  const timestampSec = Number(parts.t);
  if (!Number.isFinite(timestampSec) || typeof parts.v1 !== "string" || !/^[0-9a-f]{64}$/i.test(parts.v1)) {
    return null;
  }
  return { timestampSec, v1: parts.v1.toLowerCase() };
}

/**
 * AFTER PR: Verifies raw-body HMAC-SHA256 with timingSafeEqual, enforces replay window,
 * and records event_id idempotently in Postgres using ON CONFLICT (event_id) DO NOTHING.
 */
export async function handleHardenedWebhook({
  db,
  rawBody,
  signatureHeader,
  secret,
  nowSec = Math.floor(Date.now() / 1000),
  maxAgeSec = DEFAULT_MAX_AGE_SECONDS,
}) {
  const parsed = parseSignatureHeader(signatureHeader);
  if (!parsed) {
    return { accepted: false, status: 400, reason: "malformed_signature_header" };
  }

  if (Math.abs(nowSec - parsed.timestampSec) > maxAgeSec) {
    return { accepted: false, status: 401, reason: "expired_timestamp" };
  }

  const expectedHex = crypto
    .createHmac("sha256", secret)
    .update(`${parsed.timestampSec}.${rawBody}`, "utf8")
    .digest("hex");

  const expectedBuf = Buffer.from(expectedHex, "hex");
  const actualBuf = Buffer.from(parsed.v1, "hex");
  if (expectedBuf.length !== actualBuf.length || !crypto.timingSafeEqual(expectedBuf, actualBuf)) {
    return { accepted: false, status: 401, reason: "invalid_signature" };
  }

  const payload = JSON.parse(rawBody);
  const res = await db.query(
    `INSERT INTO public.webhook_events (event_id, org_id, plan, credited_cents)
     VALUES ($1, $2, $3, $4)
     ON CONFLICT (event_id) DO NOTHING
     RETURNING id`,
    [payload.eventId, payload.orgId, payload.plan, payload.amountCents]
  );

  if (res.rows.length === 0) {
    return { accepted: true, status: 200, reason: "duplicate_ignored" };
  }
  return { accepted: true, status: 201, reason: "credited_once" };
}
