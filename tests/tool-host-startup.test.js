"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { JSDOM } = require("jsdom");

const root = path.join(__dirname, "..");
const indexHtml = fs.readFileSync(path.join(root, "index.html"), "utf8");
const domainHtml = fs.readFileSync(path.join(root, "domain-extractor.html"), "utf8");
const policySource = fs.readFileSync(path.join(root, "tool-capability-policy-v1-0.js"), "utf8");
const registrySource = fs.readFileSync(path.join(root, "tool-registry-v1-0.js"), "utf8");
const grantsSource = fs.readFileSync(path.join(root, "tool-host-grants-v1-0.js"), "utf8");
const startupSource = fs.readFileSync(path.join(root, "tool-host-startup-v1-0.js"), "utf8");

function loadHostStack(window) {
  window.eval(policySource);
  window.eval(registrySource);
  window.eval(grantsSource);
  window.eval(startupSource);
}

function assertScriptOrder(html, expected) {
  const sources = Array.from(
    html.matchAll(/<script\\b[^>]*\\bsrc=["']([^"']+)["'][^>]*>/gi),
    match => match[1].split("?")[0]
  );
  let previous = -1;
  for (const file of expected) {
    const index = sources.findIndex(source => source.endsWith(file));
    assert.ok(index > previous, file + " must load after the previous host dependency.");
    previous = index;
  }
}

assertScriptOrder(indexHtml, [
  "tool-capability-policy-v1-0.js",
  "tool-registry-v1-0.js",
  "tool-host-grants-v1-0.js",
  "tool-host-startup-v1-0.js",
  "tool-contracts-v1-9.js",
  "script.js"
]);
assertScriptOrder(domainHtml, [
  "tool-capability-policy-v1-0.js",
  "tool-registry-v1-0.js",
  "tool-host-grants-v1-0.js",
  "tool-host-startup-v1-0.js",
  "domain-extractor-bootstrap-v1-9.js"
]);

{
  const dom = new JSDOM(indexHtml, {
    runScripts: "outside-only",
    url: "https://example.test/"
  });
  try {
    loadHostStack(dom.window);
    const startup = dom.window.AbudiToolHostStartup;
    assert.ok(startup);
    assert.equal(startup.status, "ready");
    assert.equal(startup.mode, "metadata-preflight-only");
    assert.equal(startup.pageToolIds.length, 12);
    assert.equal(startup.preflightResults.length, 12);
    assert.equal(startup.preflightResults.every(item => item.decision === "preflight-pass"), true);
    assert.equal(Object.isFrozen(startup), true);
    assert.equal(Object.isFrozen(startup.pageToolIds), true);
    assert.equal(Object.isFrozen(startup.preflightResults), true);
    assert.equal(Object.isFrozen(startup.preflightResults[0].requiredCapabilities), true);
  } finally {
    dom.window.close();
  }
}

{
  const dom = new JSDOM(domainHtml, {
    runScripts: "outside-only",
    url: "https://example.test/domain-extractor.html"
  });
  try {
    loadHostStack(dom.window);
    const startup = dom.window.AbudiToolHostStartup;
    assert.deepEqual(Array.from(startup.pageToolIds), ["domain-extractor"]);
    assert.deepEqual(
      Array.from(startup.preflightResults[0].requiredCapabilities),
      ["network.dns", "crypto.digest", "clipboard.write"]
    );
  } finally {
    dom.window.close();
  }
}

{
  const dom = new JSDOM('<!doctype html><body data-host-tool-id="ai-assistant"></body>', {
    runScripts: "outside-only",
    url: "https://example.test/"
  });
  try {
    const { window } = dom;
    window.eval(policySource);
    window.eval(registrySource);
    window.AbudiToolRegistry.registerCategory({
      id: "ai",
      label: "AI",
      heading: "AI Tools",
      icon: "🤖",
      order: 60
    });
    window.AbudiToolRegistry.registerTool({
      id: "ai-assistant",
      title: "AI Assistant",
      category: "ai",
      keywords: ["ai", "assistant"],
      mode: "module",
      entrypoint: "tools/ai-assistant.js",
      version: "1.0.0",
      apiVersion: 1,
      privacy: "remote-service",
      capabilities: ["ai.remote-inference"]
    });
    window.eval(grantsSource);

    assert.throws(
      () => window.eval(startupSource),
      error =>
        error.message === "TOOL_HOST_PREFLIGHT_DENIED" &&
        error.toolId === "ai-assistant" &&
        error.denialCode === "HOST_GRANT_CATALOGUE_ENTRY_MISSING"
    );
    assert.equal(window.AbudiToolHostStartup, undefined);
  } finally {
    dom.window.close();
  }
}

{
  const dom = new JSDOM(indexHtml, {
    runScripts: "outside-only",
    url: "https://example.test/"
  });
  try {
    const { window } = dom;
    window.eval(policySource);
    window.eval(registrySource);
    window.eval(grantsSource);
    window.document.querySelector('[data-tool-id="base64"]').dataset.category = "password";
    assert.throws(
      () => window.eval(startupSource),
      error => error.message === "TOOL_REGISTRY_CARD_CATEGORY_MISMATCH"
    );
    assert.equal(window.AbudiToolHostStartup, undefined);
  } finally {
    dom.window.close();
  }
}

console.log("Host startup preflight regression test: PASS");
