"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const source = fs.readFileSync(
  path.join(__dirname, "..", "dnssec-rrset-canonicalization-v1-0.js"),
  "utf8"
);
const window = {};
vm.runInNewContext(source, { window });
const engine = window.AbudiDNSSECRrsetCanonicalization;

assert.equal(engine.version, "1.0.0");

// Fixed expected octets are written independently of the implementation.
const vectors = [
  {
    input: "example.com",
    normalized: "example.com.",
    wire: [7, 101, 120, 97, 109, 112, 108, 101, 3, 99, 111, 109, 0]
  },
  {
    input: "Example.COM.",
    normalized: "example.com.",
    wire: [7, 101, 120, 97, 109, 112, 108, 101, 3, 99, 111, 109, 0]
  },
  {
    input: "_acme-challenge.example.com",
    normalized: "_acme-challenge.example.com.",
    wire: [15, 95, 97, 99, 109, 101, 45, 99, 104, 97, 108, 108, 101, 110, 103, 101,
      7, 101, 120, 97, 109, 112, 108, 101, 3, 99, 111, 109, 0]
  },
  {
    input: "*.example.com.",
    normalized: "*.example.com.",
    wire: [1, 42, 7, 101, 120, 97, 109, 112, 108, 101, 3, 99, 111, 109, 0]
  },
  { input: ".", normalized: ".", wire: [0] }
];

for (const vector of vectors) {
  assert.equal(engine.normalizeOwnerName(vector.input), vector.normalized);
  assert.deepEqual(Array.from(engine.canonicalWireName(vector.input)), vector.wire);
}

const maxName = [
  "a".repeat(63), "b".repeat(63), "c".repeat(63), "d".repeat(61)
].join(".");
assert.equal(maxName.length, 253);
assert.equal(engine.canonicalWireName(maxName).length, 255);
assert.equal(engine.normalizeOwnerName(maxName + "."), maxName + ".");

const rejected = [
  "", " ", "example..com", "example.com..", "-bad.example", "bad-.example",
  "bad_label-.example", "a".repeat(64) + ".example", "example.com\\",
  "example\\.com", "example.com/path", "éxample.com", "example. com",
  "a".repeat(63) + "." + "b".repeat(63) + "." +
    "c".repeat(63) + "." + "d".repeat(62)
];

for (const input of rejected) {
  assert.throws(
    () => engine.canonicalWireName(input),
    /DNSSEC_CANONICAL_OWNER_NAME_INVALID/,
    "must reject invalid owner name: " + input
  );
}
assert.throws(
  () => engine.normalizeOwnerName(null),
  /DNSSEC_CANONICAL_OWNER_NAME_INVALID/
);


const aRdata = engine.encodeARecordData("192.0.2.1");
assert.deepEqual(Array.from(aRdata), [192, 0, 2, 1]);

// Fixed canonical RR vector: owner | TYPE=A | CLASS=IN | Original TTL |
// RDLENGTH=4 | IPv4 RDATA.
const canonicalA = engine.canonicalizeARecord({
  ownerName: "Example.COM.",
  typeCode: 1,
  classCode: 1,
  originalTTL: 3600,
  rdataText: "192.0.2.1"
});
assert.deepEqual(Array.from(canonicalA), [
  7, 101, 120, 97, 109, 112, 108, 101, 3, 99, 111, 109, 0,
  0, 1, 0, 1, 0, 0, 14, 16, 0, 4, 192, 0, 2, 1
]);

for (const invalid of [
  "", "192.0.2", "256.0.2.1", "192.0.2.01", "192.0.2.-1",
  "192.0.2.1 ", " 192.0.2.1", "192.0.2.1.5", "example.com"
]) {
  assert.throws(
    () => engine.encodeARecordData(invalid),
    /DNSSEC_CANONICAL_A_RDATA_INVALID/,
    "must reject invalid A RDATA: " + invalid
  );
}
assert.throws(
  () => engine.canonicalizeARecord({
    ownerName: "example.com", typeCode: 28, classCode: 1,
    originalTTL: 3600, rdataText: "192.0.2.1"
  }),
  /DNSSEC_CANONICAL_RR_TYPE_UNSUPPORTED/
);
for (const invalid of [-1, 65536, 1.5, NaN]) {
  assert.throws(
    () => engine.canonicalizeARecord({
      ownerName: "example.com", typeCode: 1, classCode: invalid,
      originalTTL: 3600, rdataText: "192.0.2.1"
    }),
    /DNSSEC_CANONICAL_RR_CLASS_INVALID/
  );
}
for (const invalid of [-1, 0x100000000, 1.5, NaN]) {
  assert.throws(
    () => engine.canonicalizeARecord({
      ownerName: "example.com", typeCode: 1, classCode: 1,
      originalTTL: invalid, rdataText: "192.0.2.1"
    }),
    /DNSSEC_CANONICAL_RR_TTL_INVALID/
  );
}

console.log("DNSSEC RRset canonicalization owner-name tests passed.");
