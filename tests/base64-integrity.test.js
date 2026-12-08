const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { JSDOM } = require("jsdom");
const { TextEncoder, TextDecoder } = require("node:util");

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
  window.TextEncoder = TextEncoder;
  window.TextDecoder = TextDecoder;
  const input = window.document.getElementById("base64Input");
  const result = window.document.getElementById("base64Result");
  window.eval(capabilityPolicySource);
  window.eval(registrySource);
  window.eval(hostGrantsSource);
  window.eval(hostStartupSource);
    window.eval(contractsSource);
  window.eval(
    script +
    "\nwindow.__base64State = () => lastBase64Result; " +
    "window.__base64Envelope = () => lastBase64Envelope; " +
    "window.__base64Helpers = { encode: encodeUnicodeBase64, decode: decodeUnicodeBase64, maxBytes: BASE64_MAX_UTF8_BYTES, maxRawInput: BASE64_MAX_RAW_INPUT_CODE_UNITS, getUtf8ByteLength, encodeBoundedUtf8Text };"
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

  // Exact round-trips preserve BOM, combining marks, NUL, line endings and supplementary characters.
  const roundTripSamples = [
    "\uFEFFbom",
    "e\u0301",
    "\u0000nul",
    "line1\r\nline2",
    "😀🌸",
    "مرحبا بالعالم",
    "   "
  ];
  for (const sample of roundTripSamples) {
    const roundTrip = window.__base64Helpers.decode(
      window.__base64Helpers.encode(sample)
    );
    assert.equal(roundTrip, sample, "Base64 must preserve exact Unicode text.");
  }

  const canonicalPaddingCases = [
    ["Zg==", "f"],
    ["Zm8=", "fo"],
    ["Zm9v", "foo"]
  ];
  for (const [encodedValue, expectedValue] of canonicalPaddingCases) {
    assert.equal(window.__base64Helpers.decode(encodedValue), expectedValue);
  }

  assert.throws(
    () => window.__base64Helpers.encode("\uD800"),
    error => error.message === "INVALID_UTF16_INPUT",
    "Unpaired UTF-16 surrogates must not be silently replaced."
  );
  assert.throws(
    () => window.__base64Helpers.encode("\uDC00"),
    error => error.message === "INVALID_UTF16_INPUT"
  );
  assert.equal(window.__base64Helpers.getUtf8ByteLength("A🌸", 5), 5);
  assert.throws(
    () => window.__base64Helpers.getUtf8ByteLength("A🌸", 4),
    error => error.message === "INPUT_TOO_LARGE"
  );
  assert.equal(
    Buffer.from(window.__base64Helpers.encodeBoundedUtf8Text("A🌸", 5)).toString("utf8"),
    "A🌸"
  );
  assert.throws(
    () => window.__base64Helpers.decode("/w=="),
    error => error.message === "INVALID_BASE64_UTF8",
    "Binary bytes that are not valid UTF-8 must not be treated as text."
  );
  assert.throws(
    () => window.__base64Helpers.decode("SGVsbG8_"),
    error => error.message === "INVALID_BASE64_FORMAT",
    "URL-safe Base64 is outside this text codec's contract."
  );

  const maxBytes = window.__base64Helpers.maxBytes;
  const maximumText = "x".repeat(maxBytes);
  const maximumEncoded = window.__base64Helpers.encode(maximumText);
  assert.equal(maximumEncoded.length, 4 * Math.ceil(maxBytes / 3));
  assert.equal(window.__base64Helpers.decode(maximumEncoded), maximumText);

  assert.throws(
    () => window.__base64Helpers.encode("x".repeat(maxBytes + 1)),
    error => error.message === "INPUT_TOO_LARGE"
  );
  const oversizedEncoded = Buffer.alloc(maxBytes + 1, 0x78).toString("base64");
  assert.throws(
    () => window.__base64Helpers.decode(oversizedEncoded),
    error => error.message === "INPUT_TOO_LARGE"
  );
  assert.throws(
    () => window.__base64Helpers.decode(" ".repeat(window.__base64Helpers.maxRawInput + 1)),
    error => error.message === "INPUT_TOO_LARGE"
  );

  // UI failures must surface typed contract failures and clear stale results.
  input.value = "x".repeat(maxBytes + 1);
  window.encodeBase64();
  assert.equal(window.__base64Envelope().status, "failure");
  assert.equal(window.__base64Envelope().error.code, "INPUT_TOO_LARGE");
  assert.equal(window.__base64State(), "");
  assert.match(result.textContent, /1 MiB/);

  input.value = oversizedEncoded;
  window.decodeBase64();
  assert.equal(window.__base64Envelope().status, "failure");
  assert.equal(window.__base64Envelope().error.code, "INPUT_TOO_LARGE");
  assert.equal(window.__base64State(), "");

  input.value = "!!!!";
  window.decodeBase64();
  assert.equal(window.__base64Envelope().error.code, "INVALID_BASE64_FORMAT");

  input.value = "\uD800";
  window.encodeBase64();
  assert.equal(window.__base64Envelope().error.code, "INVALID_UTF16_INPUT");
  assert.match(result.textContent, /unpaired UTF-16 surrogate/i);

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
