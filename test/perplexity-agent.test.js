"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const html = fs.readFileSync(path.join(__dirname, "..", "public", "index.html"), "utf8");

function extract(source, startMarker, endMarker) {
  const start = source.indexOf(startMarker);
  const end = source.indexOf(endMarker, start);
  if (start < 0 || end < 0 || end <= start) throw new Error(`Cannot locate ${startMarker}`);
  return source.slice(start, end);
}

test("Perplexity Agent uses the current effort parameter", () => {
  const fn = extract(html, "async function callPerplexity(", "async function callDeepSeek(");
  assert.match(fn, /effort:\s*"fast"/);
  assert.doesNotMatch(fn, /preset:\s*"fast"/);
});

test("Perplexity is labelled as a routed web agent rather than a base model", () => {
  assert.match(html, /id:"perplexity",name:"Perplexity Agent"/);
  assert.match(html, /не называй себя ChatGPT/i);
  assert.match(html, /внутренняя базовая модель может меняться/i);
});

test("Perplexity response exposes the actual routed model", () => {
  const source = extract(html, "function extractPerplexityAgentText(data){", "async function callPerplexity(");
  const context = {};
  vm.createContext(context);
  vm.runInContext(source + "\nthis.__format = formatPerplexityAgentAnswer;", context);

  const answer = context.__format({
    model: "openai/gpt-5.4",
    output: [{type:"message", content:[{type:"output_text", text:"Ответ с источниками"}]}]
  });
  assert.equal(answer, "Ответ с источниками\n\n_Маршрут Perplexity Agent: openai/gpt-5.4_");
});

test("Perplexity response omits routing footer when API provides no model", () => {
  const source = extract(html, "function extractPerplexityAgentText(data){", "async function callPerplexity(");
  const context = {};
  vm.createContext(context);
  vm.runInContext(source + "\nthis.__format = formatPerplexityAgentAnswer;", context);
  const answer = context.__format({
    output: [{type:"message", content:[{type:"output_text", text:"Ответ"}]}]
  });
  assert.equal(answer, "Ответ");
});
