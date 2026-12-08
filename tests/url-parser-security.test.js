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
  const input = window.document.getElementById("urlParserInput");
  const result = window.document.getElementById("urlParserResult");
  window.eval(capabilityPolicySource);
  window.eval(registrySource);
  window.eval(hostGrantsSource);
  window.eval(hostStartupSource);
    window.eval(contractsSource);
  window.eval(
    script +
    "\nwindow.__urlParserState = () => lastUrlParserResult; " +
    "window.__urlParserEnvelope = () => lastUrlParserEnvelope;"
  );

  input.value = "example.com/path?q=hello#section";
  window.parseURL();
  assert.match(window.__urlParserState(), /Normalized URL: https:\/\/example\.com\/path\?q=hello#section/);
  assert.match(window.__urlParserState(), /Protocol: https:/);
  assert.match(window.__urlParserState(), /Hostname: example.com/);
  assert.match(window.__urlParserState(), /Credentials: None/);
  assert.equal(window.__urlParserEnvelope().tool, "url-parser");
  assert.equal(window.__urlParserEnvelope().status, "success");
  assert.equal(window.AbudiToolContracts.isResult(window.__urlParserEnvelope(), "url-parser"), true);

  input.value = "http://example.com:8080/a";
  window.parseURL();
  assert.match(window.__urlParserState(), /Protocol: http:/);
  assert.match(window.__urlParserState(), /Port: 8080/);

  input.value = "localhost:3000/health";
  window.parseURL();
  assert.match(window.__urlParserState(), /Normalized URL: https:\/\/localhost:3000\/health/);

  input.value = "https://alice:super-secret@example.com/private?key=visible";
  window.parseURL();
  assert.match(window.__urlParserState(), /Credentials: Present \(redacted\)/);
  assert.doesNotMatch(window.__urlParserState(), /alice|super-secret/);
  assert.doesNotMatch(result.textContent, /alice|super-secret/);
  assert.match(window.__urlParserState(), /key=visible/, "Query values remain visible as parser output.");

  input.value = "https://example.com/path?access_token=top-secret&mode=read#token=fragment-secret";
  window.parseURL();
  assert.doesNotMatch(window.__urlParserState(), /top-secret|fragment-secret/);
  assert.doesNotMatch(result.textContent, /top-secret|fragment-secret/);
  assert.match(window.__urlParserState(), /access_token=\[REDACTED\]/);
  assert.match(window.__urlParserState(), /token=\[REDACTED\]/);
  assert.match(window.__urlParserState(), /URL contains sensitive data; redacted/);

  input.value = "https://example.com/path?api%5Fkey=encoded-secret&token=first-secret&token=second-secret&mode=read#refresh%5Ftoken=fragment-secret";
  window.parseURL();
  const redactedReport = window.__urlParserState();
  assert.doesNotMatch(redactedReport, /encoded-secret|first-secret|second-secret|fragment-secret/);
  assert.match(redactedReport, /api%5Fkey=\[REDACTED\]/);
  assert.match(redactedReport, /token=\[REDACTED\]/);
  assert.match(redactedReport, /mode=read/);
  assert.equal(JSON.stringify(window.__urlParserEnvelope()).includes("fragment-secret"), false);

  for (const invalid of [
    "ftp://example.com",
    "javascript:alert(1)",
    "javascript:123",
    "mailto:user@example.com",
    "https://",
    "https://example.com:99999",
    "https://exa mple.com",
    "https://example.com\u0001.evil"
  ]) {
    input.value = invalid;
    window.parseURL();
    assert.equal(window.__urlParserState(), "", invalid);
    assert.equal(window.__urlParserEnvelope().status, "failure");
    assert.match(result.textContent, /Only HTTP and HTTPS|Invalid URL|control characters/, invalid);
  }

  input.value = '<img src=x onerror="alert(1)">';
  window.parseURL();
  assert.equal(result.querySelector("img"), null, "Untrusted input must not create HTML elements.");
  assert.equal(window.__urlParserState(), "");

  input.value = "   ";
  window.parseURL();
  assert.match(result.textContent, /Please enter a URL/);
  assert.equal(window.__urlParserState(), "");

  input.value = "https://example.com";
  window.parseURL();
  assert.notEqual(window.__urlParserState(), "");
  window.clearUrlParserResult();
  assert.equal(input.value, "");
  assert.equal(window.__urlParserState(), "");
  assert.equal(window.__urlParserEnvelope(), null);
  assert.match(result.textContent, /Waiting for URL input/);

  console.log("URL parser protocol and credential regression test: PASS");
} finally {
  dom.window.close();
}
