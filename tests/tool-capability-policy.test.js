"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const source = fs.readFileSync(
  path.join(__dirname, "..", "tool-capability-policy-v1-0.js"),
  "utf8"
);
const window = {};
vm.runInNewContext(source, { window });

const policy = window.AbudiToolCapabilityPolicy;
assert.ok(policy);
assert.equal(policy.version, "1.0.0");
assert.equal(Object.isFrozen(policy), true);
assert.equal(Object.isFrozen(policy.capabilities), true);

assert.deepEqual(
  Array.from(policy.validateDeclaration("local", ["crypto.digest", "clipboard.write"])),
  ["crypto.digest", "clipboard.write"]
);
assert.deepEqual(Array.from(policy.validateDeclaration("local", [])), []);

assert.throws(() => policy.validateDeclaration("local", ["network.http"]),
  error => error.message === "TOOL_CAPABILITY_PRIVACY_CONFLICT");
assert.throws(() => policy.validateDeclaration("external-request", []),
  error => error.message === "TOOL_CAPABILITY_EXTERNAL_DECLARATION_REQUIRED");
assert.throws(() => policy.validateDeclaration("remote-service", ["network.dns"]),
  error => error.message === "TOOL_CAPABILITY_REMOTE_SERVICE_DECLARATION_REQUIRED");
assert.throws(() => policy.validateDeclaration("local", ["not-a-capability"]),
  error => error.message === "TOOL_CAPABILITY_UNKNOWN");
assert.throws(() => policy.validateDeclaration("local", ["crypto.digest", "crypto.digest"]),
  error => error.message === "TOOL_CAPABILITY_DUPLICATE");

const remoteAiManifest = Object.freeze({
  id: "ai-assistant", version: "1.0.0", apiVersion: 1,
  privacy: "remote-service",
  capabilities: Object.freeze(["ai.remote-inference"])
});
const denied = policy.authorize(remoteAiManifest, []);
assert.equal(denied.allowed, false);
assert.equal(denied.status, "denied");
assert.equal(denied.code, "TOOL_CAPABILITY_NOT_GRANTED");
assert.deepEqual(Array.from(denied.missingCapabilities), ["ai.remote-inference"]);

const granted = policy.authorize(remoteAiManifest, ["ai.remote-inference"]);
assert.equal(granted.allowed, true);
assert.equal(granted.status, "allowed");
assert.deepEqual(Array.from(granted.missingCapabilities), []);

assert.throws(() => policy.authorize(remoteAiManifest, ["unknown.capability"]),
  error => error.message === "TOOL_CAPABILITY_UNKNOWN");
assert.throws(() => policy.authorize(remoteAiManifest, ["ai.remote-inference", "ai.remote-inference"]),
  error => error.message === "TOOL_CAPABILITY_DUPLICATE");

let inferenceCalls = 0;
const context = policy.createCapabilityContext(
  remoteAiManifest,
  ["ai.remote-inference", "clipboard.write"],
  {
    "ai.remote-inference": async input => {
      inferenceCalls += 1;
      return { answer: input };
    },
    "clipboard.write": async () => true,
    "network.http": async () => "must-not-be-exposed"
  }
);
assert.equal(context.tool, "ai-assistant");
assert.equal(typeof context.capabilities["ai.remote-inference"], "function");
assert.equal(Object.hasOwn(context.capabilities, "clipboard.write"), false);
assert.equal(Object.hasOwn(context.capabilities, "network.http"), false);
assert.equal(Object.isFrozen(context), true);
assert.equal(Object.isFrozen(context.capabilities), true);

(async () => {
  const result = await context.capabilities["ai.remote-inference"]("test prompt");
  assert.deepEqual(result, { answer: "test prompt" });
  assert.equal(inferenceCalls, 1);
  assert.throws(() => policy.createCapabilityContext(remoteAiManifest, [], {}),
    error => error.message === "TOOL_CAPABILITY_NOT_GRANTED");
  assert.throws(() => policy.createCapabilityContext(remoteAiManifest, ["ai.remote-inference"], {}),
    error => error.message === "TOOL_CAPABILITY_PROVIDER_NOT_READY");
  console.log("Tool capability policy regression test: PASS");
})().catch(error => {
  console.error(error);
  process.exitCode = 1;
});
