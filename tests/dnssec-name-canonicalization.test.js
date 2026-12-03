"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const { webcrypto } = require("node:crypto");

function load(file, globalName, extra = {}) {
  const source = fs.readFileSync(path.join(__dirname, "..", file), "utf8");
  const window = { crypto: webcrypto };
  vm.runInNewContext(source, { window, ...extra });
  return window[globalName];
}

const ds = load("domain-dnssec-ds-dnskey-matching-v1-9.js", "AbudiDNSSECDsDnskeyMatching");
const nsec = load("domain-dnssec-nsec-coverage-v1-9.js", "AbudiDNSSECNsecCoverage");
const nsec3 = load("domain-dnssec-nsec3-hash-range-v1-9.js", "AbudiDNSSECNsec3HashRange");

const accepted = [
  "example.com",
  "Example.COM.",
  "_acme-challenge.example.com",
  "*.example.com",
  "xn--bcher-kva.example"
];

for (const name of accepted) {
  assert.deepEqual(
    Array.from(ds.canonicalWireName(name)),
    Array.from(nsec3.canonicalWireName(name)),
    `DS and NSEC3 canonical wire names must agree for ${name}`
  );
}
assert.equal(nsec.compareCanonicalNames("Example.COM.", "example.com"), 0);
assert.equal(nsec.compareCanonicalNames("_acme.example.com", "_ACME.EXAMPLE.COM."), 0);

const rejected = [
  "-bad.example.com",
  "bad-.example.com",
  "bad..example.com",
  "bad_label-.example.com",
  "bad.example.com..",
  "a".repeat(64) + ".example.com"
];

for (const name of rejected) {
  assert.throws(
    () => ds.canonicalWireName(name),
    undefined,
    `DS must reject invalid DNS owner name: ${name}`
  );
  assert.throws(
    () => nsec3.canonicalWireName(name),
    undefined,
    `NSEC3 must reject invalid DNS owner name: ${name}`
  );
}

assert.deepEqual(Array.from(ds.canonicalWireName(".")), [0]);
assert.deepEqual(Array.from(nsec3.canonicalWireName(".")), [0]);
assert.equal(nsec.compareCanonicalNames(".", "example.com"), -1);

console.log("DNSSEC shared name canonicalization contract: PASS");
