"use strict";

const crypto = require("node:crypto");

const ALLOWED_ORIGINS = [
  "https://ai-hub-21af9.web.app",
  "https://ai-hub-21af9.firebaseapp.com"
];

const ALLOWED_HOSTS = [
  "api.anthropic.com",
  "api.openai.com",
  "generativelanguage.googleapis.com",
  "api.perplexity.ai",
  "api.moonshot.ai",
  "api.moonshot.cn",
  "api.kimi.ai",
  "api.kimi.com",
  "api.deepseek.com",
  "public-api.gamma.app",
  "api.z.ai"
];

const ALLOWED_UPSTREAM_HEADERS = new Set([
  "accept",
  "authorization",
  "content-type",
  "anthropic-version",
  "anthropic-dangerous-direct-browser-access",
  "openai-beta",
  "x-api-key",
  "x-goog-api-key"
]);

const ALLOWED_UPSTREAM_METHODS = new Set(["GET", "POST", "HEAD"]);
const MAX_PROXY_BODY_BYTES = 1_000_000;
const MAX_HEALTH_RECORDS = 5_000;

function applyCors(req, res) {
  const origin = String(req.get?.("Origin") || "");
  const allowed = !origin || ALLOWED_ORIGINS.includes(origin);

  if (origin && allowed) {
    res.set("Access-Control-Allow-Origin", origin);
    res.set("Vary", "Origin");
  }
  res.set("Access-Control-Allow-Methods", "POST, OPTIONS");
  res.set(
    "Access-Control-Allow-Headers",
    "Content-Type, Authorization, X-Firebase-AppCheck"
  );
  res.set("Access-Control-Max-Age", "3600");
  return allowed;
}

function extractBearerToken(header) {
  const match = /^Bearer\s+(.+)$/i.exec(String(header || "").trim());
  return match ? match[1].trim() : null;
}

function sanitizeUpstreamHeaders(headers) {
  if (!headers || typeof headers !== "object" || Array.isArray(headers)) return {};
  const result = {};
  for (const [name, value] of Object.entries(headers)) {
    const normalized = String(name).toLowerCase();
    if (!ALLOWED_UPSTREAM_HEADERS.has(normalized)) continue;
    if (typeof value !== "string") continue;
    if (value.length > 8_192) continue;
    result[normalized] = value;
  }
  return result;
}

function validateProxyTarget(rawUrl) {
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error("Invalid proxy URL");
  }
  if (parsed.protocol !== "https:") throw new Error("Proxy target must use HTTPS");
  if (parsed.username || parsed.password) throw new Error("Credentials in proxy URL are not allowed");
  if (!ALLOWED_HOSTS.includes(parsed.hostname)) {
    throw new Error(`Host not allowed: ${parsed.hostname}`);
  }
  return parsed;
}

function validateUpstreamMethod(method) {
  const normalized = String(method || "POST").toUpperCase();
  if (!ALLOWED_UPSTREAM_METHODS.has(normalized)) {
    throw new Error(`Upstream method not allowed: ${normalized}`);
  }
  return normalized;
}

function bodyByteLength(body) {
  if (body === undefined || body === null) return 0;
  const serialized = typeof body === "string" ? body : JSON.stringify(body);
  return Buffer.byteLength(serialized, "utf8");
}

function validateProxyPayload(payload) {
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
    throw new Error("Proxy request body must be an object");
  }
  if (!payload.url || typeof payload.url !== "string") {
    throw new Error("Missing url");
  }
  const url = validateProxyTarget(payload.url);
  const method = validateUpstreamMethod(payload.method);
  const size = bodyByteLength(payload.body);
  if (size > MAX_PROXY_BODY_BYTES) {
    throw new Error(`Proxy body too large: ${size} bytes`);
  }
  return {
    url,
    method,
    headers: sanitizeUpstreamHeaders(payload.headers),
    body: payload.body,
    size
  };
}

async function verifyFirebaseRequest(req, auth) {
  const token = extractBearerToken(req.get?.("Authorization"));
  if (!token) throw new Error("Authentication required");
  try {
    const decoded = await auth.verifyIdToken(token);
    if (!decoded || !decoded.uid) throw new Error("Missing uid");
    return decoded;
  } catch {
    throw new Error("Invalid authentication token");
  }
}

async function verifyAppCheckRequest(req, appCheck, enforce) {
  const token = String(req.get?.("X-Firebase-AppCheck") || "").trim();
  if (!token) {
    if (enforce) throw new Error("App Check required");
    return { valid: false, enforced: false, reason: "missing" };
  }
  try {
    const decoded = await appCheck.verifyToken(token);
    return { valid: true, enforced: Boolean(enforce), decoded };
  } catch {
    if (enforce) throw new Error("Invalid App Check token");
    return { valid: false, enforced: false, reason: "invalid" };
  }
}

function safeRateLimitId(value) {
  return String(value).replace(/[^a-zA-Z0-9_.-]/g, "_").slice(0, 180);
}

async function checkRateLimit({ store, key, limit, windowMs, now = Date.now() }) {
  const bucketStart = Math.floor(now / windowMs) * windowMs;
  const retryAfterSeconds = Math.max(1, Math.ceil((bucketStart + windowMs - now) / 1000));

  if (store instanceof Map) {
    const storageKey = `${key}:${bucketStart}`;
    const current = store.get(storageKey) || 0;
    if (current >= limit) return { allowed: false, count: current, retryAfterSeconds };
    store.set(storageKey, current + 1);
    return { allowed: true, count: current + 1, remaining: limit - current - 1, retryAfterSeconds };
  }

  if (!store || typeof store.runTransaction !== "function" || typeof store.collection !== "function") {
    throw new Error("Unsupported rate limit store");
  }

  const docId = safeRateLimitId(`${key}_${bucketStart}`);
  const ref = store.collection("_serverRateLimits").doc(docId);
  return store.runTransaction(async tx => {
    const snapshot = await tx.get(ref);
    const current = snapshot.exists ? Number(snapshot.data().count || 0) : 0;
    if (current >= limit) return { allowed: false, count: current, retryAfterSeconds };
    tx.set(ref, {
      key,
      count: current + 1,
      bucketStart,
      expiresAt: new Date(bucketStart + windowMs * 2)
    }, { merge: true });
    return { allowed: true, count: current + 1, remaining: limit - current - 1, retryAfterSeconds };
  });
}

function constantTimeEqual(left, right) {
  const a = Buffer.from(String(left || ""));
  const b = Buffer.from(String(right || ""));
  if (!a.length || a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

function verifyWebhookSecret(req, expected) {
  const provided = String(req.get?.("X-Webhook-Secret") || "");
  return constantTimeEqual(provided, expected);
}

async function claimWebhookRequest({ store, requestId, timestamp, now = Date.now(), maxSkewMs = 300_000 }) {
  const normalizedId = String(requestId || "").trim();
  if (!/^[a-zA-Z0-9._:-]{8,160}$/.test(normalizedId)) {
    throw new Error("Invalid webhook request id");
  }
  const parsedTimestamp = typeof timestamp === "number" ? timestamp : Date.parse(String(timestamp || ""));
  if (!Number.isFinite(parsedTimestamp) || Math.abs(now - parsedTimestamp) > maxSkewMs) {
    throw new Error("Invalid or stale webhook timestamp");
  }

  if (store instanceof Map) {
    if (store.has(normalizedId)) return { accepted: false, reason: "duplicate" };
    store.set(normalizedId, parsedTimestamp);
    return { accepted: true };
  }

  if (!store || typeof store.runTransaction !== "function" || typeof store.collection !== "function") {
    throw new Error("Unsupported replay protection store");
  }
  const ref = store.collection("_webhookReceipts").doc(safeRateLimitId(normalizedId));
  return store.runTransaction(async tx => {
    const snapshot = await tx.get(ref);
    if (snapshot.exists) return { accepted: false, reason: "duplicate" };
    tx.create(ref, {
      requestId: normalizedId,
      timestamp: parsedTimestamp,
      expiresAt: new Date(now + 24 * 60 * 60 * 1000)
    });
    return { accepted: true };
  });
}

async function processHealthWebhook({
  store,
  healthRef,
  requestId,
  timestamp,
  incoming,
  now = Date.now(),
  maxSkewMs = 300_000
}) {
  const normalizedId = String(requestId || "").trim();
  if (!/^[a-zA-Z0-9._:-]{8,160}$/.test(normalizedId)) {
    throw new Error("Invalid webhook request id");
  }
  const parsedTimestamp = typeof timestamp === "number" ? timestamp : Date.parse(String(timestamp || ""));
  if (!Number.isFinite(parsedTimestamp) || Math.abs(now - parsedTimestamp) > maxSkewMs) {
    throw new Error("Invalid or stale webhook timestamp");
  }
  if (!store || typeof store.runTransaction !== "function" || typeof store.collection !== "function") {
    throw new Error("Unsupported webhook store");
  }
  if (!healthRef) throw new Error("Missing health document reference");

  const receiptRef = store.collection("_webhookReceipts").doc(safeRateLimitId(normalizedId));
  return store.runTransaction(async transaction => {
    const receiptSnapshot = await transaction.get(receiptRef);
    if (receiptSnapshot.exists) return { completed: true, duplicate: true };

    const healthSnapshot = await transaction.get(healthRef);
    const merged = mergeHealthDocument(
      healthSnapshot.exists ? healthSnapshot.data() : {},
      incoming,
      now
    );
    transaction.create(receiptRef, {
      requestId: normalizedId,
      timestamp: parsedTimestamp,
      expiresAt: new Date(now + 24 * 60 * 60 * 1000)
    });
    transaction.set(healthRef, merged);
    return { completed: true, duplicate: false };
  });
}

function isIsoDate(value) {
  if (typeof value !== "string" || value.length > 64) return false;
  const match = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.\d{1,9})?(Z|[+-]\d{2}:\d{2})$/.exec(value);
  if (!match) return false;

  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  const hour = Number(match[4]);
  const minute = Number(match[5]);
  const second = Number(match[6]);
  if (month < 1 || month > 12 || hour > 23 || minute > 59 || second > 59) return false;

  const leapYear = year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0);
  const daysInMonth = [31, leapYear ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
  if (day < 1 || day > daysInMonth[month - 1]) return false;

  const zone = match[7];
  if (zone !== "Z") {
    const offsetHour = Number(zone.slice(1, 3));
    const offsetMinute = Number(zone.slice(4, 6));
    if (offsetHour > 14 || offsetMinute > 59 || (offsetHour === 14 && offsetMinute !== 0)) return false;
  }
  return true;
}

function validateHealthPayload(payload) {
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
    return { valid: false, error: "Payload must be an object" };
  }
  const allowed = new Set(["steps", "heart_rate"]);
  if (Object.keys(payload).some(key => !allowed.has(key))) {
    return { valid: false, error: "Unknown health payload field" };
  }
  const steps = payload.steps || [];
  const heartRate = payload.heart_rate || [];
  if (!Array.isArray(steps) || !Array.isArray(heartRate)) {
    return { valid: false, error: "Health data must be arrays" };
  }
  if (steps.length + heartRate.length > MAX_HEALTH_RECORDS) {
    return { valid: false, error: "Too many health records" };
  }
  for (const item of steps) {
    if (!item || typeof item !== "object" || typeof item.count !== "number" || item.count < 0 || item.count > 1_000_000) {
      return { valid: false, error: "Invalid steps record" };
    }
    if (!item.start_time && !item.end_time) {
      return { valid: false, error: "Steps record requires a timestamp" };
    }
    if (item.start_time && !isIsoDate(item.start_time)) return { valid: false, error: "Invalid steps start_time" };
    if (item.end_time && !isIsoDate(item.end_time)) return { valid: false, error: "Invalid steps end_time" };
  }
  for (const item of heartRate) {
    if (!item || typeof item !== "object" || typeof item.bpm !== "number" || item.bpm < 20 || item.bpm > 300) {
      return { valid: false, error: "Invalid heart rate record" };
    }
    if (!isIsoDate(item.time)) return { valid: false, error: "Invalid heart rate time" };
  }
  return { valid: true };
}

function mergeByDate(existing, incoming) {
  const replacementDates = new Set((incoming || []).map(item => item.date));
  return (existing || [])
    .filter(item => !replacementDates.has(item.date))
    .concat(incoming || [])
    .sort((a, b) => String(a.date).localeCompare(String(b.date)));
}

function parseStoredJson(value, label) {
  if (value === undefined || value === null || value === "") return null;
  if (typeof value !== "string") throw new Error(`Invalid stored ${label}`);
  try {
    return JSON.parse(value);
  } catch {
    throw new Error(`Invalid stored ${label}`);
  }
}

function mergeHealthDocument(existingDocument, incoming, now = Date.now()) {
  const existing = existingDocument && typeof existingDocument === "object"
    ? existingDocument
    : {};

  // The browser stores one JSON envelope in `data`. Read legacy top-level
  // fields only as a migration fallback, but always write the browser schema.
  const envelope = existing.data !== undefined
    ? parseStoredJson(existing.data, "wearable document")
    : existing;
  if (!envelope || typeof envelope !== "object" || Array.isArray(envelope)) {
    throw new Error("Invalid stored wearable document");
  }

  const profiles = parseStoredJson(envelope.__profiles, "health profiles") || {
    me: { name: "Я", icon: "👤", age: 35, gender: "m", color: "#6366f1" }
  };
  const allData = parseStoredJson(envelope.__allData, "wearable data") || {
    me: { biomarkers: {}, wearable: {}, diary: {}, lastUpdated: null }
  };
  if (!profiles || typeof profiles !== "object" || Array.isArray(profiles) ||
      !allData || typeof allData !== "object" || Array.isArray(allData)) {
    throw new Error("Invalid stored wearable data");
  }

  if (!allData.me || typeof allData.me !== "object") {
    allData.me = { biomarkers: {}, wearable: {}, diary: {}, lastUpdated: null };
  }
  if (!allData.me.wearable || typeof allData.me.wearable !== "object") {
    allData.me.wearable = {};
  }
  allData.me.wearable.steps = mergeByDate(allData.me.wearable.steps, incoming.steps);
  allData.me.wearable.heartRate = mergeByDate(allData.me.wearable.heartRate, incoming.heartRate);
  allData.me.lastUpdated = now;

  return {
    data: JSON.stringify({
      __profiles: JSON.stringify(profiles),
      __allData: JSON.stringify(allData)
    }),
    ts: now
  };
}

module.exports = {
  ALLOWED_ORIGINS,
  ALLOWED_HOSTS,
  MAX_PROXY_BODY_BYTES,
  applyCors,
  extractBearerToken,
  sanitizeUpstreamHeaders,
  validateProxyTarget,
  validateUpstreamMethod,
  validateProxyPayload,
  verifyFirebaseRequest,
  verifyAppCheckRequest,
  checkRateLimit,
  verifyWebhookSecret,
  claimWebhookRequest,
  processHealthWebhook,
  validateHealthPayload,
  mergeHealthDocument
};
