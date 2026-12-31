import { randomBytes, createHash } from "node:crypto";
import { createRemoteJWKSet, jwtVerify } from "jose";

const CANONICAL_ORIGIN = "https://cloud.ethandigitalacademy.org";
const KNOWN_ORIGINS = ["https://cloud.ethandigitalacademy.org", "https://cloud.ethandigitals.org"];
const ALLOWED_ORIGINS = [...new Set([...KNOWN_ORIGINS, ...(process.env.ETHAN_CLOUD_ALLOWED_ORIGINS || "").split(",").map(x => x.trim()).filter(Boolean)])];
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const jwks = process.env.NEON_AUTH_JWKS_URL ? createRemoteJWKSet(new URL(process.env.NEON_AUTH_JWKS_URL)) : null;

function send(res, status, body) {
  res.setHeader("Cache-Control", "no-store, max-age=0");
  return res.status(status).json(body);
}
function cors(req, res) {
  const origin = req.headers.origin || "";
  res.setHeader("Vary", "Origin");
  res.setHeader("Access-Control-Allow-Methods", "POST, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Authorization, Content-Type");
  if (origin && !ALLOWED_ORIGINS.includes(origin)) return false;
  if (origin) res.setHeader("Access-Control-Allow-Origin", origin);
  return true;
}
async function bodyOf(req) {
  if (req.body && typeof req.body === "object" && !Buffer.isBuffer(req.body)) return req.body;
  if (Buffer.isBuffer(req.body)) return JSON.parse(req.body.toString("utf8"));
  if (typeof req.body === "string" && req.body) return JSON.parse(req.body);
  return {};
}
async function session(req) {
  if (!jwks) throw Object.assign(new Error("Invitation service is not configured."), { statusCode: 503 });
  const match = /^Bearer\s+(.+)$/i.exec(String(req.headers.authorization || ""));
  if (!match) throw Object.assign(new Error("Sign in to Ethan Cloud first."), { statusCode: 401 });
  const { payload } = await jwtVerify(match[1], jwks);
  const userId = String(payload.sub || "");
  if (!UUID_RE.test(userId) || payload.role !== "authenticated") {
    throw Object.assign(new Error("Your Ethan Cloud session is not valid. Sign in again."), { statusCode: 401 });
  }
  return match[1];
}
function dataApiUrl() {
  const parsed = new URL(process.env.NEON_AUTH_JWKS_URL);
  if (!parsed.hostname.includes(".neonauth.")) throw new Error("Neon Data API URL could not be derived.");
  parsed.hostname = parsed.hostname.replace(".neonauth.", ".apirest.");
  parsed.pathname = parsed.pathname.replace(/\/auth\/\.well-known\/jwks\.json$/, "/rest/v1");
  return parsed.toString().replace(/\/$/, "");
}

export default async function handler(req, res) {
  if (!cors(req, res)) return send(res, 403, { error: "Origin not allowed." });
  if (req.method === "OPTIONS") return res.status(204).end();
  if (req.method !== "POST") return send(res, 405, { error: "Method not allowed." });
  try {
    const token = await session(req);
    const body = await bodyOf(req);
    const folderId = String(body.folderId || "");
    const email = String(body.email || "").trim().toLowerCase();
    const role = String(body.role || "viewer").toLowerCase();
    if (!UUID_RE.test(folderId)) return send(res, 400, { error: "Choose a valid folder." });
    if (email.length > 254 || !EMAIL_RE.test(email)) return send(res, 400, { error: "Enter a valid email address." });
    if (!["viewer", "editor"].includes(role)) return send(res, 400, { error: "Choose viewer or editor access." });

    const rawToken = randomBytes(32).toString("base64url");
    const tokenHash = createHash("sha256").update(rawToken).digest("hex");
    const response = await fetch(dataApiUrl() + "/rpc/create_cloud_folder_invitation", {
      method: "POST",
      headers: { Authorization: "Bearer " + token, "Content-Type": "application/json" },
      body: JSON.stringify({ p_folder_id: folderId, p_email: email, p_role: role, p_token_hash: tokenHash }),
      cache: "no-store"
    });
    const result = await response.json().catch(() => null);
    if (!response.ok) {
      const message = result && (result.message || result.details || result.hint);
      return send(res, response.status >= 500 ? 400 : response.status, { error: message || "The invitation could not be created." });
    }
    const origin = ALLOWED_ORIGINS.includes(req.headers.origin) ? req.headers.origin : CANONICAL_ORIGIN;
    return send(res, 200, {
      invitation: result,
      inviteUrl: origin + "/?invite=" + encodeURIComponent(rawToken),
      expiresInDays: 7
    });
  } catch (error) {
    const status = Number(error.statusCode) || (error.code === "ERR_JWT_EXPIRED" ? 401 : 500);
    return send(res, status, { error: status >= 500 ? "The invitation service could not complete this request. Please retry." : error.message });
  }
}
