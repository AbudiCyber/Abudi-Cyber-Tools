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
  const input = window.document.getElementById("textInput");
  const result = window.document.getElementById("textAnalyzerResult");
  window.eval(capabilityPolicySource);
  window.eval(registrySource);
  window.eval(hostGrantsSource);
  window.eval(hostStartupSource);
    window.eval(contractsSource);
  window.eval(script + "\nwindow.__textState = () => lastTextAnalysisResult; window.__textEnvelope = () => lastTextAnalysisEnvelope;");

  input.value = "  alpha  beta  ";
  window.analyzeText();
  assert.match(result.textContent, /Characters: 15/);
  assert.match(result.textContent, /Words: 2/);
  assert.match(result.textContent, /Whitespace: 6/);
  assert.match(window.__textState(), /Characters \(Unicode code points\): 15/);
  assert.equal(window.__textEnvelope().status, "success");
  assert.equal(window.__textEnvelope().tool, "text-analyzer");
  assert.equal(window.__textEnvelope().data.characters, 15);
  assert.equal(window.__textEnvelope().data.utf16CodeUnits, 15);
  assert.equal(window.__textEnvelope().data.characterUnit, "unicode-code-points");
  assert.equal(window.__textEnvelope().data.wordUnit, "whitespace-separated-tokens");
  assert.equal(window.__textEnvelope().data.normalization, "none");
  assert.match(result.textContent, /not UTF-16 units or grapheme clusters/);

  input.value = "A😀B";
  window.analyzeText();
  assert.match(result.textContent, /Characters: 3/);
  assert.match(result.textContent, /UTF-16 Code Units: 4/);
  assert.match(result.textContent, /Symbols: 1/);
  assert.equal(window.__textEnvelope().data.characters, 3);
  assert.equal(window.__textEnvelope().data.utf16CodeUnits, 4);

  // A family emoji is one grapheme cluster but seven Unicode code points.
  input.value = "👨‍👩‍👧‍👦";
  window.analyzeText();
  assert.equal(window.__textEnvelope().data.characters, 7);
  assert.equal(window.__textEnvelope().data.utf16CodeUnits, 11);
  assert.equal(window.__textEnvelope().data.symbols, 4);
  
  // A flag emoji is two regional-indicator code points.
  input.value = "🇮🇶";
  window.analyzeText();
  assert.equal(window.__textEnvelope().data.characters, 2);
  assert.equal(window.__textEnvelope().data.utf16CodeUnits, 4);
  assert.equal(window.__textEnvelope().data.symbols, 2);

  input.value = "مَرْحَبًا";
  window.analyzeText();
  assert.match(result.textContent, /Symbols: 0/);
  assert.equal(window.__textEnvelope().data.characters, 9);
  assert.equal(window.__textEnvelope().data.words, 1);
  assert.equal(window.__textEnvelope().data.symbols, 0);

  // Canonically equivalent strings are not normalized behind the user's back.
  input.value = "é";
  window.analyzeText();
  assert.equal(window.__textEnvelope().data.characters, 1);
  input.value = "e\u0301";
  window.analyzeText();
  assert.equal(window.__textEnvelope().data.characters, 2);
  assert.equal(window.__textEnvelope().data.normalization, "none");

  input.value = "١٢٣";
  window.analyzeText();
  assert.match(result.textContent, /Numbers: 3/);
  assert.match(result.textContent, /Symbols: 0/);
  assert.equal(window.__textEnvelope().data.numbers, 3);

  input.value = "Hello مرحبا ١٢٣!";
  window.analyzeText();
  assert.equal(window.__textEnvelope().data.words, 3);
  assert.equal(window.__textEnvelope().data.numbers, 3);
  assert.equal(window.__textEnvelope().data.symbols, 1);

  input.value = "\uD800";
  window.analyzeText();
  assert.equal(window.__textEnvelope().status, "failure");
  assert.equal(window.__textEnvelope().error.code, "INVALID_UTF16_INPUT");
  assert.equal(window.__textEnvelope().error.category, "validation");
  assert.equal(window.__textState(), "");
  assert.match(result.textContent, /unpaired UTF-16 surrogate/i);

  input.value = "first\r\nsecond\rthird\nfourth";
  window.analyzeText();
  assert.match(result.textContent, /Lines: 4/);
  assert.match(result.textContent, /Words: 4/);
  assert.equal(window.__textEnvelope().data.lines, 4);

  // A terminal line break creates a final empty line segment.
  input.value = "one\n";
  window.analyzeText();
  assert.equal(window.__textEnvelope().data.lines, 2);

  input.value = " \t\r\n ";
  window.analyzeText();
  assert.match(result.textContent, /Please enter text first/);
  assert.equal(window.__textState(), "");
  assert.equal(window.__textEnvelope().status, "failure");
  assert.equal(window.__textEnvelope().error.code, "TEXT_INPUT_REQUIRED");
  assert.equal(window.__textEnvelope().error.category, "validation");
  assert.equal(window.__textEnvelope().error.retryable, false);

  input.value = "x".repeat(5000);
  window.analyzeText();
  assert.match(result.textContent, /Characters: 5000/);
  assert.equal(window.__textState().includes("Characters (Unicode code points): 5000"), true);

  // The maximum is measured in code points, not UTF-16 code units.
  input.value = "😀".repeat(5000);
  window.analyzeText();
  assert.equal(window.__textEnvelope().status, "success");
  assert.equal(window.__textEnvelope().data.characters, 5000);
  assert.equal(window.__textEnvelope().data.utf16CodeUnits, 10000);

  input.value = "😀".repeat(5001);
  window.analyzeText();
  assert.match(result.textContent, /Maximum supported length is 5000 Unicode code points/);
  assert.equal(window.__textState(), "");
  assert.equal(window.__textEnvelope().status, "failure");
  assert.equal(window.__textEnvelope().error.code, "TEXT_INPUT_TOO_LONG");

  input.value = '<img src=x onerror="alert(1)">';
  window.analyzeText();
  assert.equal(result.querySelector("img"), null, "User text must be rendered as text.");
  assert.doesNotMatch(result.textContent, /alert\\(1\\)/, "Raw HTML input must never be reflected into the result.");

  window.clearTextAnalysisResult();
  assert.equal(input.value, "");
  assert.match(result.textContent, /Waiting for text input/);
  assert.equal(window.__textState(), "");
  assert.equal(window.__textEnvelope(), null);

  console.log("Text analyzer Unicode and whitespace regression test: PASS");
} finally {
  dom.window.close();
}



function verifyContractLoadFailureFallback() {
  const fallbackDom = new JSDOM(html, {
    runScripts: "outside-only",
    url: "https://example.test/"
  });

  try {
    const { window } = fallbackDom;
    const input = window.document.getElementById("textInput");
    const result = window.document.getElementById("textAnalyzerResult");

    window.eval(capabilityPolicySource);
  window.eval(registrySource);
  window.eval(hostGrantsSource);
  window.eval(hostStartupSource);
    window.eval(contractsSource);
    window.eval(
      script +
      "\nwindow.__textState = () => lastTextAnalysisResult; " +
      "window.__textEnvelope = () => lastTextAnalysisEnvelope;"
    );

    input.value = "contract-enabled result";
    window.analyzeText();
    assert.equal(window.__textEnvelope().status, "success");

    // Simulate the contracts script failing to load after a previous result.
    delete window.AbudiToolContracts;
    input.value = " \t\r\n ";
    window.analyzeText();
    assert.match(result.textContent, /Please enter text first/);
    assert.equal(window.__textState(), "");
    assert.equal(
      window.__textEnvelope(),
      null,
      "The legacy fallback must not retain a stale contract envelope."
    );

    window.eval(contractsSource);
    input.value = "another contract-enabled result";
    window.analyzeText();
    assert.equal(window.__textEnvelope().status, "success");

    delete window.AbudiToolContracts;
    input.value = "x".repeat(5001);
    window.analyzeText();
    assert.match(result.textContent, /Maximum supported length is 5000/);
    assert.equal(window.__textState(), "");
    assert.equal(
      window.__textEnvelope(),
      null,
      "Fallback validation failures must invalidate prior envelopes."
    );
  } finally {
    fallbackDom.window.close();
  }
}

verifyContractLoadFailureFallback();
