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
const contractsSource = fs.readFileSync(path.join(root, "tool-contracts-v1-9.js"), "utf8");
const dom = new JSDOM(html, { runScripts: "outside-only", url: "https://example.test/" });

try {
  const { window } = dom;
  const input = window.document.getElementById("urlCodecInput");
  const result = window.document.getElementById("urlCodecResult");
  window.eval(capabilityPolicySource);
  window.eval(registrySource);
  window.eval(hostGrantsSource);
  window.eval(hostStartupSource);
    window.eval(contractsSource);
  window.eval(
    script +
    "\nwindow.__urlCodecState = () => lastUrlCodecResult; " +
    "window.__urlCodecEnvelope = () => lastUrlCodecEnvelope;"
  );

  const original = "  hello 🌸\nمرحبا  ";
  input.value = original;
  window.encodeUrlValue();
  assert.equal(window.__urlCodecState(), encodeURIComponent(original));
  assert.ok(result.textContent.includes(encodeURIComponent(original)));
  assert.equal(window.__urlCodecEnvelope().tool, "url-codec");
  assert.equal(window.__urlCodecEnvelope().status, "success");
  assert.deepEqual(
    JSON.parse(JSON.stringify(window.__urlCodecEnvelope().data)),
    { encoded: encodeURIComponent(original) }
  );
  assert.equal(
    window.AbudiToolContracts.isResult(window.__urlCodecEnvelope(), "url-codec"),
    true
  );

  input.value = window.__urlCodecState();
  window.decodeUrlValue();
  assert.equal(window.__urlCodecState(), original);
  assert.ok(result.textContent.includes(original));
  assert.equal(window.__urlCodecEnvelope().status, "success");
  assert.deepEqual(
    JSON.parse(JSON.stringify(window.__urlCodecEnvelope().data)),
    { decoded: original }
  );

  input.value = " \t\n ";
  window.encodeUrlValue();
  assert.equal(window.__urlCodecState(), encodeURIComponent(input.value));
  assert.equal(
    JSON.parse(JSON.stringify(window.__urlCodecEnvelope().data)).encoded,
    encodeURIComponent(input.value),
    "Whitespace-only text remains valid data for encoding."
  );

  for (const invalid of ["%", "%E0%A4%A", "%ZZ"]) {
    input.value = invalid;
    window.decodeUrlValue();
    assert.match(result.textContent, /Invalid percent-encoded URL text/);
    assert.equal(window.__urlCodecState(), "");
    assert.equal(window.__urlCodecEnvelope().status, "failure");
    assert.equal(window.__urlCodecEnvelope().error.tool, "url-codec");
    assert.equal(
      window.AbudiToolContracts.isResult(window.__urlCodecEnvelope(), "url-codec"),
      true
    );
  }

  input.value = "\uD800";
  window.encodeUrlValue();
  assert.match(result.textContent, /Could not encode this value/);
  assert.equal(window.__urlCodecState(), "");
  assert.equal(window.__urlCodecEnvelope().status, "failure");
  assert.equal(window.__urlCodecEnvelope().error.code, "URL_CODEC_ENCODE_FAILED");

  input.value = '<img src=x onerror="alert(1)">';
  window.encodeUrlValue();
  assert.equal(result.querySelector("img"), null, "Untrusted input must not create HTML elements.");

  input.value = "";
  window.encodeUrlValue();
  assert.match(result.textContent, /Please enter text or URL to encode/);
  assert.equal(window.__urlCodecState(), "");
  assert.equal(window.__urlCodecEnvelope().status, "failure");
  assert.equal(window.__urlCodecEnvelope().error.code, "INPUT_REQUIRED");

  // The compatibility path must invalidate a previous contract envelope.
  delete window.AbudiToolContracts;
  input.value = "previous result";
  window.encodeUrlValue();
  assert.equal(window.__urlCodecEnvelope(), null);
  assert.equal(window.__urlCodecState(), encodeURIComponent("previous result"));
  input.value = "";
  window.encodeUrlValue();
  assert.equal(window.__urlCodecEnvelope(), null);
  assert.equal(window.__urlCodecState(), "");

  window.clearUrlCodecResult();
  assert.equal(input.value, "");
  assert.match(result.textContent, /Waiting for URL encode\/decode input/);
  assert.equal(window.__urlCodecState(), "");
  assert.equal(window.__urlCodecEnvelope(), null);

  console.log("URL codec whitespace-integrity regression test: PASS");
} finally {
  dom.window.close();
}
