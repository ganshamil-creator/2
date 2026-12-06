"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const {
  initializeTestEnvironment,
  assertSucceeds,
  assertFails
} = require("@firebase/rules-unit-testing");
const { doc, getDoc, setDoc, deleteDoc } = require("firebase/firestore");

let env;

async function getEnv() {
  if (env) return env;
  env = await initializeTestEnvironment({
    projectId: "demo-ai-hub-security",
    firestore: {
      rules: fs.readFileSync(path.join(__dirname, "..", "firestore.rules"), "utf8")
    }
  });
  return env;
}

test.after(async () => {
  if (env) await env.cleanup();
});

test("anonymous clients cannot read user settings", async () => {
  const testEnv = await getEnv();
  const db = testEnv.unauthenticatedContext().firestore();
  await assertFails(getDoc(doc(db, "users/user-1/settings/main")));
});

test("owner can store non-secret agent settings", async () => {
  const testEnv = await getEnv();
  const db = testEnv.authenticatedContext("user-1").firestore();
  await assertSucceeds(setDoc(doc(db, "users/user-1/settings/main"), {
    agentIds: JSON.stringify(["claude", "gemini"]),
    updatedAt: Date.now()
  }));
});

test("owner cannot store provider keys in Firestore", async () => {
  const testEnv = await getEnv();
  const db = testEnv.authenticatedContext("user-1").firestore();
  await assertFails(setDoc(doc(db, "users/user-1/settings/main"), {
    agentIds: "[]",
    keys: JSON.stringify({ deepseek: "secret" }),
    updatedAt: Date.now()
  }));
});

test("one user cannot read or write another user's subtree", async () => {
  const testEnv = await getEnv();
  const db = testEnv.authenticatedContext("user-2").firestore();
  await assertFails(getDoc(doc(db, "users/user-1/memory/main")));
  await assertFails(setDoc(doc(db, "users/user-1/memory/main"), { data: "{}", ts: Date.now() }));
});

test("valid chat documents are accepted and unknown fields are rejected", async () => {
  const testEnv = await getEnv();
  const db = testEnv.authenticatedContext("user-1").firestore();
  const valid = doc(db, "users/user-1/chats/chat-1");
  await assertSucceeds(setDoc(valid, { data: "{\"messages\":[]}", updatedAt: Date.now() }));
  await assertFails(setDoc(doc(db, "users/user-1/chats/chat-2"), {
    data: "{}",
    updatedAt: Date.now(),
    unexpected: true
  }));
});

test("oversized chat payloads are rejected", async () => {
  const testEnv = await getEnv();
  const db = testEnv.authenticatedContext("user-1").firestore();
  await assertFails(setDoc(doc(db, "users/user-1/chats/large"), {
    data: "x".repeat(900_001),
    updatedAt: Date.now()
  }));
});

test("health client documents accept only data and ts", async () => {
  const testEnv = await getEnv();
  const db = testEnv.authenticatedContext("user-1").firestore();
  await assertSucceeds(setDoc(doc(db, "users/user-1/health/biomarkers"), {
    data: "{}",
    ts: Date.now()
  }));
  await assertFails(setDoc(doc(db, "users/user-1/health/biomarkers"), {
    data: "{}",
    ts: Date.now(),
    apiKey: "secret"
  }));
});

test("unknown subcollections and root writes are denied", async () => {
  const testEnv = await getEnv();
  const db = testEnv.authenticatedContext("user-1").firestore();
  await assertFails(setDoc(doc(db, "users/user-1/private/anything"), { value: true }));
  await assertFails(setDoc(doc(db, "users/user-1"), { admin: true }));
});

test("owner can delete own supported documents", async () => {
  const testEnv = await getEnv();
  const db = testEnv.authenticatedContext("user-1").firestore();
  const ref = doc(db, "users/user-1/memory/main");
  await assertSucceeds(setDoc(ref, { data: "{}", ts: Date.now() }));
  await assertSucceeds(deleteDoc(ref));
  assert.ok(true);
});
