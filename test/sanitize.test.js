"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");

const {
  escHtml,
  escAttr,
  jsString,
  safeImageUrl,
  safeCssColor
} = require("../public/sanitize.js");

test("escHtml neutralizes markup characters", () => {
  assert.equal(escHtml('<img src=x onerror="alert(1)">'),
    "&lt;img src=x onerror=&quot;alert(1)&quot;&gt;");
});

test("escHtml keeps the ampersand from double-decoding", () => {
  assert.equal(escHtml("&lt;script&gt;"), "&amp;lt;script&amp;gt;");
});

test("escHtml handles null and numbers", () => {
  assert.equal(escHtml(null), "");
  assert.equal(escHtml(undefined), "");
  assert.equal(escHtml(42), "42");
});

test("escAttr escapes quotes and angle brackets", () => {
  const value = `" onmouseover="alert(1)" <x>`;
  const escaped = escAttr(value);
  assert.doesNotMatch(escaped, /"/);
  assert.doesNotMatch(escaped, /</);
});

test("jsString produces a quoted literal that cannot break out", () => {
  const literal = jsString("a'); alert(1); //");
  assert.equal(typeof literal, "string");
  assert.doesNotMatch(literal, /<\/script/i);
  assert.equal(vmEval(literal), "a'); alert(1); //");
});

function vmEval(literal) {
  const vm = require("node:vm");
  return vm.runInNewContext(literal);
}

test("safeImageUrl allows only https, http and raster data images", () => {
  assert.equal(safeImageUrl("https://example.com/a.png"), "https://example.com/a.png");
  assert.equal(safeImageUrl("http://example.com/a.png"), "http://example.com/a.png");
  assert.equal(safeImageUrl("data:image/png;base64,iVBORw0KGgo="), "data:image/png;base64,iVBORw0KGgo=");
  assert.equal(safeImageUrl("javascript:alert(1)"), "");
  assert.equal(safeImageUrl("data:text/html,<script>alert(1)</script>"), "");
  assert.equal(safeImageUrl('" onerror="alert(1)'), "");
  assert.equal(safeImageUrl("https://example.com/a.png\" onerror=\"x"), "");
  assert.equal(safeImageUrl(null), "");
});

test("safeCssColor accepts only hex colors", () => {
  assert.equal(safeCssColor("#6366f1"), "#6366f1");
  assert.equal(safeCssColor("#fff"), "#fff");
  assert.equal(safeCssColor("red;background:url(javascript:alert(1))"), "#6366f1");
  assert.equal(safeCssColor('"><img src=x>'), "#6366f1");
  assert.equal(safeCssColor(undefined), "#6366f1");
});
