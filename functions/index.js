// functions/index.js
// Security-hardened HTTP functions for AI Hub.

"use strict";

const { onRequest } = require("firebase-functions/v2/https");
const { defineSecret, defineString } = require("firebase-functions/params");
const { initializeApp, getApps } = require("firebase-admin/app");
const { getFirestore } = require("firebase-admin/firestore");
const { getAuth } = require("firebase-admin/auth");
const { getAppCheck } = require("firebase-admin/app-check");
const {
  applyCors,
  validateProxyPayload,
  verifyFirebaseRequest,
  verifyAppCheckRequest,
  checkRateLimit,
  verifyWebhookSecret,
  processHealthWebhook,
  validateHealthPayload
} = require("./security");

if (!getApps().length) initializeApp();
const db = getFirestore();

const samsungWebhookSecret = defineSecret("SAMSUNG_WEBHOOK_SECRET");
const samsungTargetUid = defineString("SAMSUNG_TARGET_UID", { default: "" });
const enforceAppCheck = defineString("ENFORCE_APP_CHECK", { default: "false" });

const MAX_UPSTREAM_RESPONSE_BYTES = 10 * 1024 * 1024;

function paramIsTrue(param) {
  return String(param.value() || "").toLowerCase() === "true";
}

function sendJsonOrText(res, status, text) {
  res.status(status);
  try {
    res.json(JSON.parse(text));
  } catch {
    res.send(text);
  }
}

function sendRateLimit(res, result) {
  res.set("Retry-After", String(result.retryAfterSeconds));
  res.status(429).json({
    error: "Rate limit exceeded",
    retryAfterSeconds: result.retryAfterSeconds
  });
}

async function enforceLimit(res, key, limit, windowMs) {
  const result = await checkRateLimit({ store: db, key, limit, windowMs });
  if (!result.allowed) {
    sendRateLimit(res, result);
    return false;
  }
  return true;
}

// ════════════════════════════════════════════════════════════════
// 1) AUTHENTICATED OUTBOUND PROXY
// ════════════════════════════════════════════════════════════════

exports.proxy = onRequest(
  {
    cors: false,
    region: "us-central1",
    invoker: "public",
    timeoutSeconds: 180,
    memory: "512MiB",
    concurrency: 1,
    cpu: 1
  },
  async (req, res) => {
    const corsAllowed = applyCors(req, res);
    if (!corsAllowed) {
      res.status(403).json({ error: "Origin not allowed" });
      return;
    }

    if (req.method === "OPTIONS") {
      res.status(204).send("");
      return;
    }
    if (req.method !== "POST") {
      res.status(405).json({ error: "Method not allowed" });
      return;
    }

    let user;
    try {
      user = await verifyFirebaseRequest(req, getAuth());
    } catch (error) {
      res.status(401).json({ error: error.message });
      return;
    }

    try {
      const appCheckResult = await verifyAppCheckRequest(
        req,
        getAppCheck(),
        paramIsTrue(enforceAppCheck)
      );
      if (!appCheckResult.valid) {
        console.warn("proxy App Check monitor warning", {
          uid: user.uid,
          reason: appCheckResult.reason
        });
      }
    } catch (error) {
      res.status(401).json({ error: error.message });
      return;
    }

    try {
      const minuteAllowed = await enforceLimit(res, `proxy-minute:${user.uid}`, 20, 60_000);
      if (!minuteAllowed) return;
      const dailyAllowed = await enforceLimit(res, `proxy-day:${user.uid}`, 300, 24 * 60 * 60 * 1000);
      if (!dailyAllowed) return;

      // Whisper uses a separate, tighter limit because requests are large and billable.
      if (req.body && req.body.audioBase64) {
        const audioAllowed = await enforceLimit(res, `whisper-minute:${user.uid}`, 5, 60_000);
        if (!audioAllowed) return;

        const { audioBase64, filename, mimeType, apiKey, model } = req.body;
        if (typeof audioBase64 !== "string" || typeof apiKey !== "string" || !apiKey) {
          res.status(400).json({ error: { message: "Missing audioBase64 or apiKey" } });
          return;
        }
        if (audioBase64.length > 34 * 1024 * 1024) {
          res.status(413).json({ error: { message: "Encoded audio too large" } });
          return;
        }
        const buf = Buffer.from(audioBase64, "base64");
        if (!buf.length) {
          res.status(400).json({ error: { message: "Empty audio" } });
          return;
        }
        if (buf.length > 24 * 1024 * 1024) {
          res.status(413).json({ error: { message: "Audio too large (max 24MB)" } });
          return;
        }

        const form = new FormData();
        form.append("file", new Blob([buf], { type: mimeType || "audio/webm" }), filename || "voice.webm");
        form.append("model", model || "whisper-1");
        const whisperResp = await fetch("https://api.openai.com/v1/audio/transcriptions", {
          method: "POST",
          headers: { Authorization: `Bearer ${apiKey}` },
          body: form,
          redirect: "error",
          signal: AbortSignal.timeout(170_000)
        });
        const whisperText = await whisperResp.text();
        sendJsonOrText(res, whisperResp.status, whisperText);
        return;
      }

      const validated = validateProxyPayload(req.body || {});
      const fetchOptions = {
        method: validated.method,
        headers: {
          "content-type": "application/json",
          ...validated.headers
        },
        redirect: "manual",
        signal: AbortSignal.timeout(170_000)
      };
      if (validated.body !== undefined && validated.method !== "GET" && validated.method !== "HEAD") {
        fetchOptions.body = typeof validated.body === "string"
          ? validated.body
          : JSON.stringify(validated.body);
      }

      const upstream = await fetch(validated.url, fetchOptions);
      const declaredLength = Number(upstream.headers.get("content-length") || 0);
      if (declaredLength > MAX_UPSTREAM_RESPONSE_BYTES) {
        res.status(502).json({ error: "Upstream response too large" });
        return;
      }
      const responseBuffer = Buffer.from(await upstream.arrayBuffer());
      if (responseBuffer.length > MAX_UPSTREAM_RESPONSE_BYTES) {
        res.status(502).json({ error: "Upstream response too large" });
        return;
      }
      sendJsonOrText(res, upstream.status, responseBuffer.toString("utf8"));
    } catch (error) {
      console.error("proxy error", { uid: user.uid, message: error.message });
      const clientError = /Missing url|Invalid proxy|must use HTTPS|not allowed|too large|must be an object/.test(error.message);
      const timeout = error.name === "TimeoutError" || error.name === "AbortError";
      res.status(clientError ? 400 : timeout ? 504 : 502).json({
        error: timeout ? "Proxy timeout" : error.message || "Proxy error"
      });
    }
  }
);

// ════════════════════════════════════════════════════════════════
// 2) SAMSUNG HEALTH CONNECT WEBHOOK
// ════════════════════════════════════════════════════════════════

function dateOf(iso) {
  if (!iso) return null;
  return String(iso).split("T")[0];
}

function convertHealthConnectPayload(payload) {
  const wr = { steps: [], heartRate: [] };
  const stepsByDate = {};
  for (const step of payload.steps || []) {
    const date = dateOf(step.end_time || step.start_time);
    if (!date) continue;
    stepsByDate[date] = (stepsByDate[date] || 0) + step.count;
  }
  for (const date of Object.keys(stepsByDate)) {
    wr.steps.push({ date, value: stepsByDate[date], unit: "шаг/день" });
  }

  const heartRateByDate = {};
  for (const item of payload.heart_rate || []) {
    const date = dateOf(item.time);
    if (!date) continue;
    if (!heartRateByDate[date]) heartRateByDate[date] = { sum: 0, count: 0 };
    heartRateByDate[date].sum += item.bpm;
    heartRateByDate[date].count += 1;
  }
  for (const date of Object.keys(heartRateByDate)) {
    const item = heartRateByDate[date];
    wr.heartRate.push({
      date,
      value: Math.round(item.sum / item.count),
      unit: "уд/мин"
    });
  }
  return wr;
}

exports.samsungWebhook = onRequest(
  {
    cors: false,
    region: "us-central1",
    invoker: "public",
    timeoutSeconds: 60,
    memory: "256MiB",
    secrets: [samsungWebhookSecret]
  },
  async (req, res) => {
    if (req.method !== "POST") {
      res.status(405).json({ error: "Method not allowed" });
      return;
    }

    try {
      const expectedSecret = samsungWebhookSecret.value();
      if (!verifyWebhookSecret(req, expectedSecret)) {
        res.status(401).json({ error: "Invalid webhook secret" });
        return;
      }

      const uid = String(samsungTargetUid.value() || "").trim();
      if (!uid) {
        res.status(500).json({ error: "SAMSUNG_TARGET_UID is not configured" });
        return;
      }

      const contentType = String(req.get("Content-Type") || "").toLowerCase();
      if (!contentType.startsWith("application/json")) {
        res.status(415).json({ error: "Content-Type must be application/json" });
        return;
      }
      const payloadBytes = Buffer.byteLength(JSON.stringify(req.body || {}), "utf8");
      if (payloadBytes > 1_000_000) {
        res.status(413).json({ error: "Webhook payload too large" });
        return;
      }

      const validation = validateHealthPayload(req.body || {});
      if (!validation.valid) {
        res.status(400).json({ error: validation.error });
        return;
      }

      const limited = await enforceLimit(res, `samsung-webhook:${uid}`, 6, 60_000);
      if (!limited) return;

      const incoming = convertHealthConnectPayload(req.body || {});
      const docRef = db.collection("users").doc(uid).collection("health").doc("wearable");
      const result = await processHealthWebhook({
        store: db,
        healthRef: docRef,
        requestId: req.get("X-Request-Id"),
        timestamp: req.get("X-Webhook-Timestamp"),
        incoming
      });

      res.status(200).json({
        status: "ok",
        duplicate: result.duplicate,
        stepsAdded: incoming.steps.length,
        heartRateAdded: incoming.heartRate.length
      });
    } catch (error) {
      console.error("samsungWebhook error", { message: error.message });
      const clientError = /request id|timestamp/.test(error.message);
      res.status(clientError ? 400 : 500).json({ error: error.message || "Webhook error" });
    }
  }
);
