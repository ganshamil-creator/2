"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");

const {
  ALLOWED_ORIGINS,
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
} = require("../security");

function responseRecorder() {
  return {
    headers: {},
    statusCode: null,
    payload: null,
    set(name, value) { this.headers[name] = value; return this; },
    status(code) { this.statusCode = code; return this; },
    json(value) { this.payload = value; return this; },
    send(value) { this.payload = value; return this; }
  };
}

test("CORS allows only production AI Hub origins", () => {
  const res = responseRecorder();
  const allowed = applyCors({ get: () => "https://ai-hub-21af9.web.app" }, res);
  assert.equal(allowed, true);
  assert.equal(res.headers["Access-Control-Allow-Origin"], "https://ai-hub-21af9.web.app");
  assert.equal(res.headers.Vary, "Origin");
  assert.match(res.headers["Access-Control-Allow-Headers"], /Authorization/);
  assert.match(res.headers["Access-Control-Allow-Headers"], /X-Firebase-AppCheck/);
  assert.deepEqual(ALLOWED_ORIGINS.sort(), [
    "https://ai-hub-21af9.firebaseapp.com",
    "https://ai-hub-21af9.web.app"
  ]);
});

test("CORS rejects an untrusted browser origin", () => {
  const res = responseRecorder();
  const allowed = applyCors({ get: () => "https://evil.example" }, res);
  assert.equal(allowed, false);
  assert.equal(res.headers["Access-Control-Allow-Origin"], undefined);
});

test("bearer token parser accepts only Bearer scheme", () => {
  assert.equal(extractBearerToken("Bearer abc.def"), "abc.def");
  assert.equal(extractBearerToken("bearer abc"), "abc");
  assert.equal(extractBearerToken("Basic abc"), null);
  assert.equal(extractBearerToken(""), null);
});

test("upstream headers are reduced to an explicit allowlist", () => {
  const sanitized = sanitizeUpstreamHeaders({
    Authorization: "Bearer provider-key",
    "X-API-KEY": "gamma-key",
    "Content-Type": "application/json",
    Cookie: "session=stolen",
    Host: "internal.example",
    "X-Forwarded-For": "127.0.0.1"
  });
  assert.deepEqual(sanitized, {
    authorization: "Bearer provider-key",
    "x-api-key": "gamma-key",
    "content-type": "application/json"
  });
});

test("proxy target requires https and an exact allowed hostname", () => {
  assert.equal(validateProxyTarget("https://api.openai.com/v1/chat/completions").hostname, "api.openai.com");
  assert.throws(() => validateProxyTarget("http://api.openai.com/v1/chat/completions"), /HTTPS/);
  assert.throws(() => validateProxyTarget("https://api.openai.com.evil.example/v1"), /not allowed/);
  assert.throws(() => validateProxyTarget("https://127.0.0.1/admin"), /not allowed/);
});

test("proxy permits only GET, POST and HEAD upstream methods", () => {
  assert.equal(validateUpstreamMethod("post"), "POST");
  assert.equal(validateUpstreamMethod("GET"), "GET");
  assert.throws(() => validateUpstreamMethod("DELETE"), /not allowed/);
});

test("proxy rejects oversized JSON requests", () => {
  assert.throws(
    () => validateProxyPayload({ url: "https://api.openai.com/v1/chat/completions", body: "x".repeat(1_100_000) }),
    /too large/
  );
});

test("Firebase auth verification returns trusted uid", async () => {
  const req = { get: name => name === "Authorization" ? "Bearer valid-id-token" : "" };
  const auth = { verifyIdToken: async token => ({ uid: token === "valid-id-token" ? "user-1" : "bad" }) };
  assert.deepEqual(await verifyFirebaseRequest(req, auth), { uid: "user-1" });
});

test("Firebase auth verification rejects missing token", async () => {
  await assert.rejects(() => verifyFirebaseRequest({ get: () => "" }, { verifyIdToken: async () => ({}) }), /Authentication required/);
});

test("App Check monitor mode reports missing token without blocking", async () => {
  const result = await verifyAppCheckRequest({ get: () => "" }, { verifyToken: async () => ({}) }, false);
  assert.deepEqual(result, { valid: false, enforced: false, reason: "missing" });
});

test("App Check enforcement rejects missing token", async () => {
  await assert.rejects(
    () => verifyAppCheckRequest({ get: () => "" }, { verifyToken: async () => ({}) }, true),
    /App Check required/
  );
});

test("rate limiter blocks after configured threshold", async () => {
  const store = new Map();
  const now = 1_700_000_000_000;
  const first = await checkRateLimit({ store, key: "proxy:user-1", limit: 2, windowMs: 60_000, now });
  const second = await checkRateLimit({ store, key: "proxy:user-1", limit: 2, windowMs: 60_000, now: now + 1 });
  const third = await checkRateLimit({ store, key: "proxy:user-1", limit: 2, windowMs: 60_000, now: now + 2 });
  assert.equal(first.allowed, true);
  assert.equal(second.allowed, true);
  assert.equal(third.allowed, false);
  assert.ok(third.retryAfterSeconds > 0);
});

test("webhook secret comes from a header and never from query", () => {
  const request = {
    get: name => name === "X-Webhook-Secret" ? "correct" : "",
    query: { token: "correct" }
  };
  assert.equal(verifyWebhookSecret(request, "correct"), true);
  assert.equal(verifyWebhookSecret({ get: () => "", query: { token: "correct" } }, "correct"), false);
});

test("webhook replay protection requires fresh unique request ids", async () => {
  const store = new Map();
  const now = 1_700_000_000_000;
  const first = await claimWebhookRequest({ store, requestId: "request-1", timestamp: now, now });
  const duplicate = await claimWebhookRequest({ store, requestId: "request-1", timestamp: now, now: now + 1_000 });
  assert.equal(first.accepted, true);
  assert.equal(duplicate.accepted, false);
  await assert.rejects(
    () => claimWebhookRequest({ store, requestId: "request-2", timestamp: now - 600_000, now }),
    /timestamp/
  );
  await assert.rejects(
    () => claimWebhookRequest({ store, requestId: "", timestamp: now, now }),
    /request id/
  );
});

function transactionalStore(initialDocuments = {}) {
  const documents = new Map(Object.entries(initialDocuments));
  const store = {
    documents,
    collection(name) {
      return { doc: id => ({ path: `${name}/${id}` }) };
    },
    async runTransaction(work) {
      const writes = new Map();
      const transaction = {
        async get(ref) {
          const value = writes.has(ref.path) ? writes.get(ref.path) : documents.get(ref.path);
          return {
            exists: value !== undefined,
            data: () => value
          };
        },
        create(ref, value) {
          if (writes.has(ref.path) || documents.has(ref.path)) {
            throw new Error("Document already exists");
          }
          writes.set(ref.path, value);
        },
        set(ref, value) {
          writes.set(ref.path, value);
        }
      };
      const result = await work(transaction);
      for (const [path, value] of writes) documents.set(path, value);
      return result;
    }
  };
  return store;
}

test("health webhook receipt and wearable update commit atomically and completed duplicates are idempotent", async () => {
  const now = 1_700_000_000_000;
  const request = {
    store: transactionalStore({ "users/user-1/health/wearable": { data: "not-json" } }),
    healthRef: { path: "users/user-1/health/wearable" },
    requestId: "request-atomic-1",
    timestamp: now,
    now,
    incoming: { steps: [{ date: "2026-12-01", value: 1000 }], heartRate: [] }
  };

  await assert.rejects(() => processHealthWebhook(request), /Invalid stored wearable document/);
  assert.equal(request.store.documents.has("_webhookReceipts/request-atomic-1"), false);

  request.store.documents.delete("users/user-1/health/wearable");
  const first = await processHealthWebhook(request);
  const duplicate = await processHealthWebhook({ ...request, now: now + 1_000 });

  assert.deepEqual(first, { completed: true, duplicate: false });
  assert.deepEqual(duplicate, { completed: true, duplicate: true });
  const saved = request.store.documents.get("users/user-1/health/wearable");
  const allData = JSON.parse(JSON.parse(saved.data).__allData);
  assert.equal(allData.me.wearable.steps.length, 1);
  assert.equal(allData.me.wearable.steps[0].value, 1000);
});

test("health payload validation requires every steps record to have a timestamp", () => {
  const result = validateHealthPayload({ steps: [{ count: 1000 }] });
  assert.equal(result.valid, false);
  assert.match(result.error, /timestamp/i);
});

test("health payload validation rejects malformed ISO date-time timestamps", () => {
  const malformed = [
    "2026-12-01 10:00:00Z",
    "2026-02-30T10:00:00Z",
    "2026-12-01T10:00:00"
  ];
  for (const timestamp of malformed) {
    assert.equal(validateHealthPayload({
      steps: [{ count: 1000, start_time: timestamp }]
    }).valid, false, timestamp);
    assert.equal(validateHealthPayload({
      heart_rate: [{ bpm: 70, time: timestamp }]
    }).valid, false, timestamp);
  }
});

test("health payload validation rejects unrealistic and oversized input", () => {
  assert.deepEqual(validateHealthPayload({
    steps: [{ count: 1000, start_time: "2026-12-01T10:00:00Z", end_time: "2026-12-01T11:00:00Z" }],
    heart_rate: [{ bpm: 70, time: "2026-12-01T10:30:00Z" }]
  }), { valid: true });
  assert.equal(validateHealthPayload({ heart_rate: [{ bpm: 900, time: "2026-12-01T10:30:00Z" }] }).valid, false);
  assert.equal(validateHealthPayload({ steps: Array.from({ length: 5001 }, () => ({ count: 1 })) }).valid, false);
});

test("webhook preserves the browser wearable document schema", () => {
  const existing = {
    data: JSON.stringify({
      __profiles: JSON.stringify({
        me: { name: "Я" },
        child: { name: "Ребёнок" }
      }),
      __allData: JSON.stringify({
        me: {
          biomarkers: { glucose: 5.1 },
          wearable: { steps: [{ date: "2026-12-01", value: 1000 }] },
          diary: {},
          lastUpdated: 1
        },
        child: { biomarkers: {}, wearable: {}, diary: {}, lastUpdated: 2 }
      })
    }),
    ts: 1
  };

  const result = mergeHealthDocument(existing, {
    steps: [{ date: "2026-12-02", value: 2000, unit: "шаг/день" }],
    heartRate: [{ date: "2026-12-02", value: 70, unit: "уд/мин" }]
  }, 12345);
  const outer = JSON.parse(result.data);
  const profiles = JSON.parse(outer.__profiles);
  const allData = JSON.parse(outer.__allData);

  assert.equal(result.ts, 12345);
  assert.equal(profiles.child.name, "Ребёнок");
  assert.equal(allData.me.biomarkers.glucose, 5.1);
  assert.equal(allData.child.lastUpdated, 2);
  assert.deepEqual(allData.me.wearable.steps.map(item => item.date), ["2026-12-01", "2026-12-02"]);
  assert.equal(allData.me.wearable.heartRate[0].value, 70);
});

test("webhook fails closed instead of overwriting malformed wearable data", () => {
  assert.throws(
    () => mergeHealthDocument({ data: "not-json" }, { steps: [], heartRate: [] }, 12345),
    /Invalid stored wearable document/
  );
});
