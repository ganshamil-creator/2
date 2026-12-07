"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");

const htmlPath = path.join(__dirname, "..", "public", "index.html");
const html = fs.readFileSync(htmlPath, "utf8");
const appConfigPath = path.join(__dirname, "..", "public", "app-config.js");
const appConfig = fs.readFileSync(appConfigPath, "utf8");

test("cloud settings never serialize provider API keys", () => {
  assert.doesNotMatch(html, /keys\s*:\s*JSON\.stringify\(keys\)/);
  assert.doesNotMatch(html, /settings\.keys/);
});

test("frontend exposes a one-time legacy key migration", () => {
  assert.match(html, /migrateLegacyCloudKeys/);
  assert.match(html, /deleteField/);
});

test("proxy calls attach Firebase authorization", () => {
  assert.match(html, /getProxySecurityHeaders/);
  assert.match(html, /Authorization/);
});

test("frontend contains optional App Check initialization", () => {
  assert.match(html, /initializeAppCheck/);
  assert.match(html, /ReCaptchaEnterpriseProvider/);
  assert.match(html, /X-Firebase-AppCheck/);
});

test("proxy request fails closed when user is signed out", () => {
  assert.match(html, /Необходимо войти через Google/);
});

test("app check public site key is configured outside index.html", () => {
  assert.match(html, /app-config\.js/);
  assert.doesNotMatch(html, /REPLACE_WITH_RECAPTCHA/);
});

test("production App Check config contains a reCAPTCHA Enterprise site key", () => {
  const match = /appCheckSiteKey:\s*"([^"]+)"/.exec(appConfig);
  assert.ok(match, "appCheckSiteKey must be present");
  assert.match(match[1], /^6L[0-9A-Za-z_-]{20,}$/);
});
