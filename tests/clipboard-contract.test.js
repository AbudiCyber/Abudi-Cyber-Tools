"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { JSDOM } = require("jsdom");

const root = path.join(__dirname, "..");
const html = fs.readFileSync(path.join(root, "index.html"), "utf8");
const script = fs.readFileSync(path.join(root, "script.js"), "utf8");
const registrySource = fs.readFileSync(path.join(root, "tool-registry-v1-0.js"), "utf8");
const hostGrantsSource = fs.readFileSync(path.join(root, "tool-host-grants-v1-0.js"), "utf8");
const hostStartupSource = fs.readFileSync(path.join(root, "tool-host-startup-v1-0.js"), "utf8");
const capabilityPolicySource = fs.readFileSync(path.join(root, "tool-capability-policy-v1-0.js"), "utf8");
const contracts = fs.readFileSync(path.join(root, "tool-contracts-v1-9.js"), "utf8");

async function main() {
  const dom = new JSDOM(html, {
    runScripts: "outside-only",
    url: "https://example.test/"
  });

  try {
    const { window } = dom;
    window.eval(capabilityPolicySource);
  window.eval(registrySource);
  window.eval(hostGrantsSource);
  window.eval(hostStartupSource);
    window.eval(contracts);
    window.eval(
      script +
      "\nwindow.__copyState = () => lastClipboardEnvelope;"
    );

    const copied = [];
    Object.defineProperty(window.navigator, "clipboard", {
      configurable: true,
      value: {
        writeText: async value => { copied.push(value); }
      }
    });

    const successBox = window.document.createElement("div");
    await window.copyLogicalValue(
      "report-data",
      successBox,
      '<img src=x onerror="alert(1)">'
    );

    assert.deepEqual(copied, ["report-data"]);
    assert.equal(successBox.querySelector("img"), null);
    assert.match(successBox.textContent, /<img src=x onerror="alert\(1\)">/);
    assert.equal(window.__copyState().status, "success");
    assert.equal(window.__copyState().tool, "clipboard");
    assert.equal(window.__copyState().data.copied, true);
    assert.equal(window.__copyState().data.method, "native");
    assert.equal(
      window.AbudiToolContracts.isResult(window.__copyState(), "clipboard"),
      true
    );

    const emptyBox = window.document.createElement("div");
    await window.copyLogicalValue("", emptyBox, "Nothing to copy.");
    assert.equal(window.__copyState().status, "failure");
    assert.equal(window.__copyState().error.code, "INPUT_REQUIRED");
    assert.match(emptyBox.textContent, /Nothing to copy yet/);

    Object.defineProperty(window.navigator, "clipboard", {
      configurable: true,
      value: {
        writeText: async () => { throw new Error("CLIPBOARD_DENIED"); }
      }
    });
    window.document.execCommand = command => command === "copy";
    const fallbackBox = window.document.createElement("div");
    await window.copyLogicalValue("fallback-data", fallbackBox, "Fallback copied.");
    assert.equal(window.__copyState().status, "success");
    assert.equal(window.__copyState().data.method, "fallback");
    assert.match(fallbackBox.textContent, /Fallback copied/);

    Object.defineProperty(window.navigator, "clipboard", {
      configurable: true,
      value: {
        writeText: async () => { throw new Error("CLIPBOARD_DENIED"); }
      }
    });
    window.document.execCommand = () => false;
    const failureBox = window.document.createElement("div");
    await window.copyLogicalValue("cannot-copy", failureBox, "Must not appear.");
    assert.equal(window.__copyState().status, "failure");
    assert.equal(window.__copyState().error.code, "CLIPBOARD_COPY_FAILED");
    assert.match(failureBox.textContent, /Copy failed/);
    assert.doesNotMatch(failureBox.textContent, /Must not appear/);

    console.log("Clipboard contract regression test: PASS");
  } finally {
    dom.window.close();
  }
}

main().catch(error => {
  console.error(error);
  process.exitCode = 1;
});
