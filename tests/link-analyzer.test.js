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
  const input = window.document.getElementById("linkInput");
  const result = window.document.getElementById("linkAnalyzerResult");
  window.eval(capabilityPolicySource);
  window.eval(registrySource);
  window.eval(hostGrantsSource);
  window.eval(hostStartupSource);
    window.eval(contractsSource);
  window.eval(
    script +
    "\nwindow.__linkState = () => lastLinkAnalysisResult; " +
    "window.__linkEnvelope = () => lastLinkAnalysisEnvelope;"
  );

  input.value = "example.com";
  window.analyzeLink();
  assert.match(result.textContent, /No obvious heuristic indicators/);
  assert.doesNotMatch(result.textContent, /Safe-looking Link|Safe Link/);
  assert.match(result.textContent, /No result proves a URL is safe/);
  assert.equal(window.__linkEnvelope().tool, "link-analyzer");
  assert.equal(window.__linkEnvelope().status, "success");
  assert.equal(window.__linkEnvelope().data.hostname, "example.com");
  assert.equal(
    window.AbudiToolContracts.isResult(window.__linkEnvelope(), "link-analyzer"),
    true
  );

  input.value = "HTTPS://example.com/path";
  window.analyzeLink();
  assert.match(result.textContent, /No obvious heuristic indicators/);

  input.value = "http://example.com";
  window.analyzeLink();
  assert.match(result.textContent, /Potentially suspicious indicators/);

  input.value = "example.com:8443/path";
  window.analyzeLink();
  assert.match(result.textContent, /Non-standard port/);

  input.value = "https://user:secret@example.com";
  window.analyzeLink();
  assert.match(result.textContent, /Embedded credentials/);
  assert.doesNotMatch(result.textContent, /user|secret/i);
  assert.doesNotMatch(window.__linkState(), /user|secret/i);
  assert.equal(window.__linkEnvelope().data.indicators.embeddedCredentials, true);

  input.value = "https://login.example.com";
  window.analyzeLink();
  assert.match(result.textContent, /Suspicious keywords/);

  input.value = "https://localhost";
  window.analyzeLink();
  assert.match(result.textContent, /Single-label hostname/);

  const sensitiveUrl =
    "https://alice:very-secret@example.com/private" +
    "?access_token=top-secret&api%5Fkey=key-secret&token=first&token=second&mode=read" +
    "#refresh_token=fragment-secret";
  input.value = sensitiveUrl;
  window.analyzeLink();
  const sensitiveEnvelope = window.__linkEnvelope();
  const sensitiveOutput = result.textContent + "\n" +
    window.__linkState() + "\n" + JSON.stringify(sensitiveEnvelope);
  for (const secret of [
    "alice",
    "very-secret",
    "top-secret",
    "key-secret",
    "first",
    "second",
    "fragment-secret"
  ]) {
    assert.equal(
      sensitiveOutput.includes(secret),
      false,
      "Sensitive value leaked from Link Analyzer: " + secret
    );
  }
  assert.match(result.textContent, /Sensitive URL parameters/);
  assert.match(window.__linkState(), /values redacted/);
  assert.match(sensitiveEnvelope.data.normalizedUrl, /REDACTED/);
  assert.equal(sensitiveEnvelope.data.indicators.sensitiveParameters, true);
  assert.equal(sensitiveEnvelope.data.indicators.embeddedCredentials, true);
  assert.equal(sensitiveEnvelope.status, "success");

  // Percent-encoded parameter names must receive the same treatment.
  input.value = "https://example.com/?%61ccess_token=encoded-secret";
  window.analyzeLink();
  assert.doesNotMatch(result.textContent, /encoded-secret/);
  assert.equal(window.__linkEnvelope().data.indicators.sensitiveParameters, true);

  for (const unsupported of ["ftp://example.com", "javascript:alert(1)", "mailto:user@example.com", "https://"]) {
    input.value = unsupported;
    window.analyzeLink();
    assert.match(result.textContent, /unsupported URL scheme|Invalid URL/i, unsupported);
    assert.equal(window.__linkState(), "");
    assert.equal(window.__linkEnvelope().status, "failure");
    assert.equal(
      window.AbudiToolContracts.isResult(window.__linkEnvelope(), "link-analyzer"),
      true
    );
  }

  input.value = "   ";
  window.analyzeLink();
  assert.match(result.textContent, /Please enter a URL or domain first/);
  assert.equal(window.__linkEnvelope().error.code, "INPUT_REQUIRED");
  assert.equal(window.__linkEnvelope().error.category, "validation");

  const payload = 'https://example.com/<img src=x onerror="alert(1)">';
  input.value = payload;
  window.analyzeLink();
  assert.equal(result.querySelector("img"), null, "Untrusted URL input must remain text.");
  assert.ok(result.textContent.includes(payload));

  // The compatibility path must clear a previous contract envelope.
  input.value = "https://example.com";
  window.analyzeLink();
  assert.equal(window.__linkEnvelope().status, "success");
  delete window.AbudiToolContracts;
  input.value = "not a valid URL";
  window.analyzeLink();
  assert.equal(window.__linkEnvelope(), null);
  assert.equal(window.__linkState(), "");

  window.clearLinkAnalysisResult();
  assert.equal(input.value, "");
  assert.match(result.textContent, /Waiting for link input/);
  assert.equal(window.__linkState(), "");
  assert.equal(window.__linkEnvelope(), null);

  console.log("Link analyzer scope regression test: PASS");
} finally {
  dom.window.close();
}
