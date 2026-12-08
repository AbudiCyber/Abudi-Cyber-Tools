const assert = require("node:assert/strict");
const { createHash } = require("node:crypto");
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

async function main() {
  const dom = new JSDOM(html, { runScripts: "outside-only", url: "https://example.test/" });
  try {
    const { window } = dom;
    window.TextEncoder = TextEncoder;
    window.eval(capabilityPolicySource);
window.eval(registrySource);
  window.eval(hostGrantsSource);
  window.eval(hostStartupSource);
    window.eval(contractsSource);
    const input = window.document.getElementById("hashInput");
    const algorithm = window.document.getElementById("hashType");
    const result = window.document.getElementById("hashResult");
    const expected = createHash("sha256").update("abc").digest("hex");

    Object.defineProperty(window.crypto, "subtle", {
      configurable: true,
      value: {
        digest: async (name, data) => {
          const nodeAlgorithm = { "SHA-1": "sha1", "SHA-256": "sha256" }[name];
          assert.ok(nodeAlgorithm, "Only the supported algorithms should reach Web Crypto.");
          return Uint8Array.from(createHash(nodeAlgorithm).update(Buffer.from(data)).digest()).buffer;
        }
      }
    });

    window.eval(
      script +
      "\nwindow.__hashState = () => ({ value: lastHashResult, max: HASH_GENERATOR_MAX_BYTES }); " +
      "window.__hashEnvelope = () => lastHashEnvelope;"
    );

    input.value = "abc";
    await window.generateHash();
    assert.equal(window.__hashState().value, expected, "SHA-256 must match the known test vector.");
    assert.match(result.textContent, /3 UTF-8 bytes/);
    assert.equal(window.__hashEnvelope().tool, "hash-generator");
    assert.equal(window.__hashEnvelope().status, "success");
    assert.equal(window.__hashEnvelope().data.algorithm, "SHA-256");
    assert.equal(window.__hashEnvelope().data.inputLength, 3);
    assert.equal(window.__hashEnvelope().data.inputBytes, 3);
    assert.equal(window.__hashEnvelope().data.digest, expected);
    assert.equal(
      window.AbudiToolContracts.isResult(window.__hashEnvelope(), "hash-generator"),
      true
    );

    input.value = " a ";
    await window.generateHash();
    assert.equal(
      window.__hashState().value,
      createHash("sha256").update(" a ").digest("hex"),
      "Leading and trailing spaces are part of the input and must affect the digest."
    );

    algorithm.value = "SHA-1";
    await window.generateHash();
    assert.equal(
      window.__hashState().value,
      createHash("sha1").update(" a ").digest("hex"),
      "SHA-1 must remain supported."
    );
    assert.equal(window.__hashEnvelope().data.algorithm, "SHA-1");
    assert.equal(window.__hashEnvelope().data.inputBytes, 3);

    input.value = "change me";
    algorithm.value = "SHA-256";
    await window.generateHash();
    assert.ok(window.__hashState().value);
    input.value = "changed";
    input.dispatchEvent(new window.Event("input"));
    assert.equal(window.__hashState().value, "", "Editing input must invalidate a previous digest.");
    assert.equal(window.__hashEnvelope(), null);
    assert.match(result.textContent, /Input changed/);

    input.value = "algorithm";
    await window.generateHash();
    algorithm.value = "SHA-1";
    algorithm.dispatchEvent(new window.Event("change"));
    assert.equal(window.__hashState().value, "", "Changing algorithm must invalidate a previous digest.");
    assert.equal(window.__hashEnvelope(), null);

    let resolveDigest;
    window.crypto.subtle.digest = () => new Promise(resolve => { resolveDigest = resolve; });
    input.value = "slow";
    algorithm.value = "SHA-256";
    const pending = window.generateHash();
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(typeof resolveDigest, "function");
    window.clearHashResult();
    resolveDigest(Uint8Array.from(Buffer.alloc(32, 9)).buffer);
    await pending;
    assert.equal(window.__hashState().value, "", "Clearing while hashing must discard the stale result.");
    assert.equal(window.__hashEnvelope(), null);
    assert.match(result.textContent, /Waiting for hash input/);

    let resolveEditedDigest;
    window.crypto.subtle.digest = () => new Promise(resolve => { resolveEditedDigest = resolve; });
    input.value = "pending edit";
    const pendingEdit = window.generateHash();
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(typeof resolveEditedDigest, "function");
    input.value = "new input";
    input.dispatchEvent(new window.Event("input"));
    resolveEditedDigest(Uint8Array.from(Buffer.alloc(32, 5)).buffer);
    await pendingEdit;
    assert.equal(window.__hashState().value, "", "Editing while hashing must discard the stale digest.");
    assert.equal(window.__hashEnvelope(), null);
    assert.match(result.textContent, /Input changed/);

    input.value = "x".repeat(window.__hashState().max + 1);
    await window.generateHash();
    assert.match(result.textContent, /too large/i);
    assert.equal(window.__hashState().value, "");
    assert.equal(window.__hashEnvelope().status, "failure");
    assert.equal(window.__hashEnvelope().error.code, "INPUT_TOO_LARGE");
    assert.equal(window.__hashEnvelope().error.category, "validation");

    input.value = "";
    await window.generateHash();
    assert.match(result.textContent, /enter text/i);
    assert.equal(window.__hashState().value, "");
    assert.equal(window.__hashEnvelope().status, "failure");
    assert.equal(window.__hashEnvelope().error.code, "INPUT_REQUIRED");

    input.value = "\uD800";
    await window.generateHash();
    assert.equal(window.__hashEnvelope().status, "failure");
    assert.equal(window.__hashEnvelope().error.code, "INVALID_UTF16_INPUT");
    assert.equal(window.__hashEnvelope().error.category, "validation");
    assert.equal(window.__hashState().value, "");
    assert.match(result.textContent, /unpaired UTF-16 surrogate/i);

    const unsupportedOption = window.document.createElement("option");
    unsupportedOption.value = "MD5";
    unsupportedOption.textContent = "MD5";
    algorithm.appendChild(unsupportedOption);
    algorithm.value = "MD5";
    let unsupportedDigestCalled = false;
    window.crypto.subtle.digest = () => {
      unsupportedDigestCalled = true;
      throw new Error("Unsupported algorithm reached Web Crypto.");
    };
    input.value = "algorithm";
    await window.generateHash();
    assert.equal(unsupportedDigestCalled, false);
    assert.equal(window.__hashEnvelope().error.code, "UNSUPPORTED_HASH_ALGORITHM");
    assert.equal(window.__hashEnvelope().error.category, "unsupported");
    assert.match(result.textContent, /Unsupported hash algorithm/);

    algorithm.value = "SHA-256";
    window.crypto.subtle.digest = async () => {
      throw new Error("browser crypto digest operation rejected");
    };
    await window.generateHash();
    assert.equal(window.__hashEnvelope().status, "failure");
    assert.equal(window.__hashEnvelope().error.code, "HASH_GENERATION_FAILED");
    assert.equal(window.__hashEnvelope().error.category, "operation");
    assert.equal(window.__hashState().value, "");
    assert.match(result.textContent, /Hash generation failed/);

    window.crypto.subtle.digest = undefined;
    await window.generateHash();
    assert.equal(window.__hashEnvelope().error.code, "CRYPTO_UNAVAILABLE");
    assert.equal(window.__hashEnvelope().error.category, "unavailable");
    assert.match(result.textContent, /unavailable in this browser context/i);

    window.crypto.subtle.digest = async () => Uint8Array.from(Buffer.alloc(19, 1)).buffer;
    await window.generateHash();
    assert.equal(window.__hashEnvelope().error.code, "OUTPUT_HASH_LENGTH_INVALID");
    assert.equal(window.__hashEnvelope().error.category, "contract");
    assert.equal(window.__hashState().value, "");

    // An older rejected request must not overwrite a newer successful digest.
    const deferredDigests = [];
    window.crypto.subtle.digest = () => new Promise((resolve, reject) => {
      deferredDigests.push({ resolve, reject });
    });

    input.value = "older request";
    const olderPending = window.generateHash();
    await new Promise(resolve => setImmediate(resolve));
    input.value = "newer request";
    const newerPending = window.generateHash();
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(deferredDigests.length, 2);

    const newerDigest = createHash("sha256").update("newer request").digest();
    deferredDigests[1].resolve(Uint8Array.from(newerDigest).buffer);
    await newerPending;
    const latestExpected = newerDigest.toString("hex");
    assert.equal(window.__hashState().value, latestExpected);
    assert.equal(window.__hashEnvelope().status, "success");
    assert.equal(window.__hashEnvelope().data.digest, latestExpected);

    deferredDigests[0].reject(new Error("STALE_DIGEST_REJECTED"));
    await olderPending;
    assert.equal(window.__hashState().value, latestExpected);
    assert.equal(window.__hashEnvelope().status, "success");
    assert.equal(window.__hashEnvelope().data.digest, latestExpected);

    // The old compatibility path remains usable without the contract registry.
    delete window.AbudiToolContracts;
    input.value = "legacy mode";
    algorithm.value = "SHA-256";
    window.crypto.subtle.digest = async (name, data) =>
      Uint8Array.from(createHash("sha256").update(Buffer.from(data)).digest()).buffer;
    await window.generateHash();
    assert.equal(
      window.__hashState().value,
      createHash("sha256").update("legacy mode").digest("hex")
    );
    assert.equal(window.__hashEnvelope(), null);

    console.log("Hash generator lifecycle regression test: PASS");
  } finally {
    dom.window.close();
  }
}

main().catch(error => {
  console.error(error);
  process.exitCode = 1;
});
