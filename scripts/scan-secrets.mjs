import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const JWT_RE = /\b(eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]+)\b/g;
const ENV_EXPOSURE_RE = /\b(?:VITE|NEXT_PUBLIC|REACT_APP|PUBLIC)_[A-Z0-9_]*(?:SERVICE_ROLE|SECRET|PRIVATE)[A-Z0-9_]*\b/g;
const SECRET_PREFIX_RE = /\b(?:sb_secret_[A-Za-z0-9_-]{12,}|sk_live_[A-Za-z0-9_-]{12,})\b/g;

function decodeJwtPayloadSafe(token) {
  try {
    const [, payloadB64] = token.split(".");
    const json = Buffer.from(payloadB64, "base64url").toString("utf8");
    return JSON.parse(json);
  } catch {
    return null;
  }
}

/**
 * Scans a client-side JS/TS source file for privileged Supabase/payment tokens
 * or dangerous public-prefix env var exposure (`VITE_*`, `NEXT_PUBLIC_*`).
 */
export function runSecretScan(filePath) {
  const absolutePath = path.resolve(filePath);
  const text = fs.readFileSync(absolutePath, "utf8");
  const findings = [];

  for (const match of text.matchAll(JWT_RE)) {
    const payload = decodeJwtPayloadSafe(match[1]);
    if (payload && payload.role && payload.role !== "anon") {
      findings.push({
        type: "privileged_jwt_in_frontend",
        role: payload.role,
        snippet: `${match[1].slice(0, 24)}...`,
      });
    }
  }

  for (const match of text.matchAll(ENV_EXPOSURE_RE)) {
    findings.push({
      type: "public_env_var_secret_name",
      variable: match[0],
    });
  }

  for (const match of text.matchAll(SECRET_PREFIX_RE)) {
    findings.push({
      type: "hardcoded_secret_prefix",
      prefix: `${match[0].slice(0, 14)}...`,
    });
  }

  return {
    file: path.basename(absolutePath),
    findingCount: findings.length,
    passed: findings.length === 0,
    findings,
  };
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const target = process.argv[2] || path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../frontend-demo/src/client.vulnerable.js");
  const result = runSecretScan(target);
  console.log(JSON.stringify(result, null, 2));
  process.exit(result.passed ? 0 : 1);
}
