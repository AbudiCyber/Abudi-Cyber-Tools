const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { JSDOM } = require("jsdom");
const { TextEncoder, TextDecoder } = require("node:util");

const root = path.join(__dirname, "..");
const html = fs.readFileSync(path.join(root, "index.html"), "utf8");
const script = fs.readFileSync(path.join(root, "script.js"), "utf8");
const contractsSource = fs.readFileSync(path.join(root, "tool-contracts-v1-9.js"), "utf8");
const dom = new JSDOM(html, { runScripts: "outside-only", url: "https://example.test/" });

try {
  const { window } = dom;
  window.TextEncoder = TextEncoder;
  window.TextDecoder = TextDecoder;
  const input = window.document.getElementById("base64Input");
  const result = window.document.getElementById("base64Result");
  window.eval(contractsSource);
  window.eval(
    script +
    "\nwindow.__base64State = () => lastBase64Result; " +
    "window.__base64Envelope = () => lastBase64Envelope;"
  );

  const original = "  hello\n🌸 مرحباً  ";
  input.value = original;
  window.encodeBase64();
  const encoded = Buffer.from(original, "utf8").toString("base64");
  assert.ok(result.textContent.includes(encoded));
  assert.equal(window.__base64State(), encoded);
  assert.equal(window.__base64Envelope().tool, "base64");
  assert.equal(window.__base64Envelope().status, "success");
  assert.deepEqual(
    JSON.parse(JSON.stringify(window.__base64Envelope().data)),
    { encoded }
  );
  assert.equal(
    window.AbudiToolContracts.isResult(window.__base64Envelope(), "base64"),
    true
  );

  input.value = encoded;
  window.decodeBase64();
  assert.ok(result.textContent.includes(original));
  assert.equal(window.__base64State(), original);
  assert.equal(window.__base64Envelope().status, "success");
  assert.deepEqual(
    JSON.parse(JSON.stringify(window.__base64Envelope().data)),
    { decoded: original }
  );

  input.value = " \t\n ";
  window.encodeBase64();
  assert.equal(window.__base64State(), Buffer.from(input.value, "utf8").toString("base64"));

  for (const invalid of ["!!!!", "YQ", "YR==", "/w==", "YQ===", "SGVsbG8_"]) {
    input.value = invalid;
    window.decodeBase64();
    assert.match(result.textContent, /Invalid Base64 or malformed UTF-8/, invalid);
    assert.equal(window.__base64State(), "");
    assert.equal(window.__base64Envelope().status, "failure");
    assert.equal(window.__base64Envelope().error.tool, "base64");
    assert.equal(window.AbudiToolContracts.isResult(window.__base64Envelope(), "base64"), true);
  }

  input.value = "Y Q==\n";
  window.decodeBase64();
  assert.equal(window.__base64State(), "a", "ASCII whitespace between Base64 characters is ignored.");

  input.value = '<img src=x onerror="alert(1)">';
  window.encodeBase64();
  assert.equal(result.querySelector("img"), null, "Encoded output must not create HTML elements.");

  input.value = "";
  window.encodeBase64();
  assert.match(result.textContent, /Please enter text to encode/);
  assert.equal(window.__base64State(), "");
  assert.equal(window.__base64Envelope().error.code, "INPUT_REQUIRED");

  // An isolated legacy fallback must not retain a previous contract result.
  window.encodeBase64();
  delete window.AbudiToolContracts;
  input.value = "";
  window.encodeBase64();
  assert.equal(window.__base64Envelope(), null);
  assert.equal(window.__base64State(), "");

  window.AbudiToolContracts = undefined;
  window.clearBase64Result();
  assert.equal(input.value, "");
  assert.match(result.textContent, /Waiting for Base64 input/);
  assert.equal(window.__base64State(), "");
  assert.equal(window.__base64Envelope(), null);

  console.log("Base64 data-integrity regression test: PASS");
} finally {
  dom.window.close();
}
