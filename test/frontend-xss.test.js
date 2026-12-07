"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const htmlPath = path.join(__dirname, "..", "public", "index.html");
const html = fs.readFileSync(htmlPath, "utf8");

function extractFunction(source, startMarker, endMarker) {
  const start = source.indexOf(startMarker);
  const end = source.indexOf(endMarker, start);
  if (start < 0 || end < 0 || end <= start) {
    throw new Error(`Cannot locate ${startMarker}`);
  }
  return source.slice(start, end);
}

function loadRenderMd() {
  const sanitize = require("../public/sanitize.js");
  const source = extractFunction(html, "function renderMd(text){", "function scrollToBottom(");
  const context = {
    escHtml: sanitize.escHtml,
    escAttr: sanitize.escAttr,
    safeImageUrl: sanitize.safeImageUrl
  };
  vm.createContext(context);
  vm.runInContext(source + "\nthis.__renderMd = renderMd;", context);
  return context.__renderMd;
}

test("markdown image URL cannot break out of the src attribute", () => {
  const renderMd = loadRenderMd();
  const output = renderMd('![x](" onerror="alert(document.domain))');
  assert.doesNotMatch(output, /onerror="alert/);
  assert.doesNotMatch(output, /onerror=alert/);
});

test("markdown image URL cannot use javascript or data:text schemes", () => {
  const renderMd = loadRenderMd();
  const jsOutput = renderMd("![x](javascript:alert(1))");
  const dataOutput = renderMd("![x](data:text/html,<script>alert(1)</script>)");
  assert.doesNotMatch(jsOutput, /src="javascript:/i);
  assert.doesNotMatch(dataOutput, /src="data:text\/html/i);
});

test("markdown image alt text cannot break out of the alt attribute", () => {
  const renderMd = loadRenderMd();
  const output = renderMd('![a" onerror="alert(1)](https://example.com/a.png)');
  assert.doesNotMatch(output, /onerror="alert/);
});

test("a legitimate https image still renders", () => {
  const renderMd = loadRenderMd();
  const output = renderMd("![alt](https://example.com/pic.png)");
  assert.match(output, /src="https:\/\/example\.com\/pic\.png"/);
});

test("model output cannot inject raw HTML tags", () => {
  const renderMd = loadRenderMd();
  const output = renderMd("<img src=x onerror=alert(1)><script>alert(2)</script>");
  assert.doesNotMatch(output, /<script/i);
  assert.doesNotMatch(output, /<img src=x/i);
});

test("auth button escapes profile photo and display name", () => {
  assert.doesNotMatch(html, /'<img src="'\+\(u\.photoURL\|\|""\)\+'"/);
  assert.match(html, /safeImageUrl\(u\.photoURL\)/);
  assert.match(html, /escHtml\(\(u\.displayName\|\|u\.email\|\|""\)\.split\(" "\)\[0\]\)/);
});

test("profile UI escapes user-controlled names and colors", () => {
  assert.doesNotMatch(html, /btn\.innerHTML = p\.icon \+ " " \+ p\.name/);
  assert.doesNotMatch(html, /\(p\.icon\|\|"👤"\) \+ " " \+ p\.name/);
  assert.doesNotMatch(html, /value="' \+ p\.name \+ '"/);
  assert.match(html, /safeCssColor\(p\.color\)/);
});

test("biomarker rows escape OCR-derived names", () => {
  const rows = extractFunction(html, "function buildBioRows(){", "function categorizeBiomarkerNames(");
  assert.doesNotMatch(rows, /'<b>' \+ bm\.n \+ '<\/b>'/);
  assert.doesNotMatch(rows, /'<b>' \+ name \+ '<\/b>'/);
  assert.doesNotMatch(rows, /' \+ catName \+ ' <span/);
  assert.match(rows, /escHtml\(bm\.n\)/);
  assert.match(rows, /escHtml\(name\)/);
});

test("health vault header escapes the profile name", () => {
  const vault = extractFunction(html, "function buildVaultList(){", "function toggleVaultDocText(");
  assert.doesNotMatch(vault, /Health Vault — ' \+ p\.name \+/);
  assert.match(vault, /escHtml\(p\.name\)/);
});

test("provider and parser error messages are escaped before rendering", () => {
  assert.doesNotMatch(html, /\+err\.message\+/);
  assert.doesNotMatch(html, /\+e\.message\+/);
  assert.match(html, /escHtml\(err\.message/);
});

test("uploaded file names are escaped before rendering", () => {
  assert.doesNotMatch(html, /color:#15803d'>"\+file\.name\+"/);
  assert.match(html, /escHtml\(file\.name\)/);
});

test("vision-parsed biomarker names and results are escaped", () => {
  assert.doesNotMatch(html, /color:#334155;flex:1'>"\+m\.name\+"/);
  assert.doesNotMatch(html, /color:#475569'>"\+m\.qualitative\+"/);
  assert.match(html, /escHtml\(m\.name\)/);
  assert.match(html, /escHtml\(m\.qualitative\)/);
});

test("no later script redefines the hardened escHtml", () => {
  assert.equal((html.match(/function escHtml\s*\(/g) || []).length, 0);
  assert.equal((html.match(/var escHtml\s*=/g) || []).length, 1);
});

test("AI visualization HTML is isolated in a sandboxed frame", () => {
  assert.doesNotMatch(html, /shadow\.innerHTML\s*=\s*_vizHtml/);
  assert.doesNotMatch(html, /host\.innerHTML\s*=\s*_vizHtml/);
  assert.doesNotMatch(html, /document\.write\(_vizHtml\)/);
  assert.match(html, /setAttribute\("sandbox"/);
  assert.match(html, /allow-scripts/);
});

test("trend chart escapes OCR biomarker names and dates", () => {
  const trends = extractFunction(html, "function buildTrendHtml(){", "function hTab(");
  assert.doesNotMatch(trends, /margin-bottom:8px">' \+ name \+ '</);
  assert.doesNotMatch(trends, /margin-bottom:6px">' \+ name \+ '</);
  assert.doesNotMatch(trends, /\+ v\.date \+/);
  assert.match(trends, /escHtml\(name\)/);
  assert.match(trends, /escHtml\(v\.date\)/);
});

test("imported Samsung dates and profile birth date stay inside attributes", () => {
  assert.doesNotMatch(html, /\(' \+ last\.date \+ '\)<\/div>/);
  assert.match(html, /escHtml\(last\.date\)/);
  assert.match(html, /escAttr\(p\.dob\|\|""\)/);
});

test("PDF drag-and-drop words escape model answers", () => {
  assert.doesNotMatch(html, /data-val="\$\{a\.val\}"/);
  assert.match(html, /escAttr\(a\.val\)/);
});

test("chat ids cannot break out of the inline delete handler", () => {
  assert.doesNotMatch(html, /deleteChat\('\$\{c\.id\}'/);
  assert.match(html, /deleteChat\(\$\{escAttr\(jsString\(c\.id\)\)\}/);
});

test("reminder panel escapes stored biomarker names and dates", () => {
  const reminders = extractFunction(html, "function showReminders(){", "function getMeds(){");
  assert.doesNotMatch(reminders, /font-size:13px">'\+name\+'/);
  assert.doesNotMatch(reminders, /color:#6b7280">'\+vals\[vals\.length-1\]\.date\+'/);
  assert.match(reminders, /escHtml\(name\)/);
  assert.match(reminders, /escHtml\(vals\[vals\.length-1\]\.date\)/);
});

test("bio-age list escapes names and values", () => {
  const bioAge = extractFunction(html, "function openBioAge(", "function exportHealthPDF(");
  assert.doesNotMatch(bioAge, /color:#334155;flex:1">'\+l\.name\+'/);
  assert.match(bioAge, /escHtml\(l\.name\)/);
  assert.match(bioAge, /escHtml\(l\.value\)/);
});

test("exported health report escapes biomarker fields", () => {
  const report = extractFunction(html, "function exportHealthPDF(", "function showReminders(");
  assert.doesNotMatch(report, /font-size:13px">'\+name\+'/);
  assert.doesNotMatch(report, /'\+last\.value\+' '\+last\.unit\+'/);
  assert.match(report, /escHtml\(name\)/);
  assert.match(report, /escHtml\(last\.value\)/);
  assert.match(report, /escHtml\(last\.unit\)/);
  assert.match(report, /escHtml\(last\.date\)/);
});

test("diary notes and gamma links are escaped", () => {
  assert.doesNotMatch(html, /\+\(\(e\.notes\|\|""\)\.slice\(0,30\)\)\+/);
  assert.match(html, /escHtml\(\(e\.notes\|\|""\)\.slice\(0,30\)\)/);
  assert.doesNotMatch(html, /href="'\+poll\.gammaUrl\+'"/);
  assert.match(html, /escAttr\(poll\.gammaUrl\)/);
  assert.match(html, /escAttr\(poll\.exportUrl\)/);
});

test("presentation frames never run model HTML in the app origin", () => {
  assert.doesNotMatch(html, /sandbox="allow-scripts allow-same-origin"/);
  assert.doesNotMatch(html, /document\.write\(window\._revealHtml\)/);
  assert.match(html, /jsString\(window\._revealHtml\)/);
  assert.doesNotMatch(html, /JSON\.stringify\(window\._revealHtml\)/);
});

test("text vault files use the filename parameter, not a missing global", () => {
  const fn = extractFunction(html, "function processVaultFile(filename, text, claudeKey){", "// Извлекаем биомаркеры через Claude API");
  assert.doesNotMatch(fn, /file\.name/);
  assert.match(fn, /escHtml\(filename\)/);
});

test("reveal shell stays valid when model HTML contains a closing script tag", () => {
  const vm = require("node:vm");
  const sanitize = require("../public/sanitize.js");
  const src = extractFunction(html, "function openRevealNewTab(){", "// CHAT MANAGEMENT");
  let captured = "";
  const context = {
    window: {
      _revealHtml: '<div></script><img src=x onerror="window.__pwned=1"></div>',
      open: () => {}
    },
    URL: {
      createObjectURL: blob => { captured = blob.__text; return "blob:test"; },
      revokeObjectURL: () => {}
    },
    Blob: class { constructor(parts) { this.__text = parts.join(""); } },
    setTimeout: () => {},
    jsString: sanitize.jsString
  };
  vm.createContext(context);
  vm.runInContext(src + "\nthis.__openReveal = openRevealNewTab;", context);
  context.__openReveal();

  assert.ok(captured.length > 0, "shell HTML was built");
  const match = captured.match(/<script>([\s\S]*?)<\/script>/);
  assert.ok(match, "inline script is present in the shell");
  assert.doesNotMatch(match[1], /<\/script/);
  assert.doesNotThrow(() => new vm.Script(match[1]), "inline script must parse");
});
