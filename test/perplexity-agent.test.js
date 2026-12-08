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

test("text Perplexity requests pin the supported Perplexity Sonar model", async () => {
  const source = extract(html, "function extractPerplexityAgentText(data){", "async function callDeepSeek(");
  let request = null;
  const context = {
    callWithRetry: fn => fn(),
    proxyFetch: async (url, headers, body) => {
      request = {url, headers, body: JSON.parse(body)};
      return {model:"perplexity/sonar", output:[{type:"message", content:[{type:"output_text", text:"OK"}]}]};
    }
  };
  vm.createContext(context);
  vm.runInContext(source + "\nthis.__call = callPerplexity;", context);

  const answer = await context.__call("pplx-test", "system", [{role:"user", content:"Что нового?"}]);
  assert.equal(answer, "OK");
  assert.equal(request.url, "https://api.perplexity.ai/v1/agent");
  assert.equal(request.body.model, "perplexity/sonar");
  assert.deepEqual(request.body.tools, [{type:"web_search"}]);
  assert.equal(request.body.effort, undefined);
});

test("image Perplexity requests preserve the dedicated vision route", async () => {
  const source = extract(html, "function extractPerplexityAgentText(data){", "async function callDeepSeek(");
  let request = null;
  const context = {
    callWithRetry: fn => fn(),
    proxyFetch: async (url, headers, body) => {
      request = {url, headers, body: JSON.parse(body)};
      return {model:"openai/gpt-5.4", output:[{type:"message", content:[{type:"output_text", text:"Вижу изображение"}]}]};
    }
  };
  vm.createContext(context);
  vm.runInContext(source + "\nthis.__call = callPerplexity;", context);

  const answer = await context.__call("pplx-test", "system", [{
    role:"user",
    content:[
      {type:"text", text:"Прочитай документ"},
      {type:"image_url", image_url:{url:"data:image/png;base64,AAAA"}}
    ]
  }]);
  assert.equal(answer, "Вижу изображение");
  assert.equal(request.body.model, "openai/gpt-5.4");
  assert.equal(request.body.tools, undefined);
  assert.deepEqual(request.body.input[0].content, [
    {type:"input_text", text:"Прочитай документ"},
    {type:"input_image", image_url:"data:image/png;base64,AAAA"}
  ]);
});

test("Perplexity is labelled as the fixed Perplexity Sonar provider", () => {
  assert.match(html, /id:"perplexity",name:"Perplexity Sonar"/);
  assert.match(html, /модель Perplexity Sonar/i);
  assert.doesNotMatch(html, /внутренняя базовая модель может меняться/i);
});

test("Perplexity response keeps route metadata out of answer text", () => {
  const source = extract(html, "function extractPerplexityAgentText(data){", "async function callPerplexity(");
  const context = {};
  vm.createContext(context);
  vm.runInContext(source + "\nthis.__format = formatPerplexityAgentAnswer;", context);

  const answer = context.__format({
    model: "perplexity/sonar",
    output: [{type:"message", content:[{type:"output_text", text:"Ответ с источниками"}]}]
  });
  assert.equal(answer, "Ответ с источниками");
  assert.doesNotMatch(answer, /Маршрут Perplexity/);
});

test("Perplexity response still returns plain text when API omits model metadata", () => {
  const source = extract(html, "function extractPerplexityAgentText(data){", "async function callPerplexity(");
  const context = {};
  vm.createContext(context);
  vm.runInContext(source + "\nthis.__format = formatPerplexityAgentAnswer;", context);
  const answer = context.__format({
    output: [{type:"message", content:[{type:"output_text", text:"Ответ"}]}]
  });
  assert.equal(answer, "Ответ");
});
