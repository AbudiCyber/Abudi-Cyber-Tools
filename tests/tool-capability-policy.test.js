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
assert.equal(policy.version, "1.1.0");
assert.equal(Object.isFrozen(policy), true);
assert.equal(Object.isFrozen(policy.capabilities), true);
assert.deepEqual(
  Array.from(policy.validateDeclaration("local", ["crypto.digest", "clipboard.write"])),
  ["crypto.digest", "clipboard.write"]
);
assert.deepEqual(Array.from(policy.validateDeclaration("local", [])), []);

assert.throws(
  () => policy.validateDeclaration("local", ["network.http"]),
  error => error.message === "TOOL_CAPABILITY_PRIVACY_CONFLICT"
);
assert.throws(
  () => policy.validateDeclaration("external-request", []),
  error => error.message === "TOOL_CAPABILITY_EXTERNAL_DECLARATION_REQUIRED"
);
assert.throws(
  () => policy.validateDeclaration("remote-service", ["network.dns"]),
  error => error.message === "TOOL_CAPABILITY_REMOTE_SERVICE_DECLARATION_REQUIRED"
);
assert.throws(
  () => policy.validateDeclaration("local", ["not-a-capability"]),
  error => error.message === "TOOL_CAPABILITY_UNKNOWN"
);
assert.throws(
  () => policy.validateDeclaration("local", ["crypto.digest", "crypto.digest"]),
  error => error.message === "TOOL_CAPABILITY_DUPLICATE"
);
assert.throws(
  () => policy.normalizeCapabilities("crypto.digest"),
  error => error.message === "TOOL_CAPABILITY_LIST_INVALID"
);

// Runtime grants must not be accepted from arbitrary callers. This module
// validates declarations only; host-owned authorization is a separate phase.
assert.equal(policy.authorize, undefined);
assert.equal(policy.createCapabilityContext, undefined);

console.log("Tool capability declaration policy regression test: PASS");
