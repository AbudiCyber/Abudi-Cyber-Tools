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
  "example\\.com", "\\001.z.example", "a\\046b.example", "\\200.z.example",
  "example.com/path", "éxample.com", "example. com",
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


const aSetInput = [
  { ownerName: "example.com", typeCode: 1, classCode: 1, originalTTL: 3600, rdataText: "192.0.2.2" },
  { ownerName: "EXAMPLE.COM.", typeCode: 1, classCode: 1, originalTTL: 3600, rdataText: "192.0.2.1" }
];
const aSet = engine.canonicalizeARecordSet(aSetInput);
assert.equal(aSet.length, 2);
assert.deepEqual(Array.from(aSet[0]), [
  7, 101, 120, 97, 109, 112, 108, 101, 3, 99, 111, 109, 0,
  0, 1, 0, 1, 0, 0, 14, 16, 0, 4, 192, 0, 2, 1
]);
assert.deepEqual(Array.from(aSet[1]), [
  7, 101, 120, 97, 109, 112, 108, 101, 3, 99, 111, 109, 0,
  0, 1, 0, 1, 0, 0, 14, 16, 0, 4, 192, 0, 2, 2
]);
assert.equal(aSetInput[0].rdataText, "192.0.2.2");

assert.throws(() => engine.canonicalizeARecordSet([]), /DNSSEC_CANONICAL_RRSET_INPUT_INVALID/);
assert.throws(() => engine.canonicalizeARecordSet([
  ...aSetInput, { ...aSetInput[1] }
]), /DNSSEC_CANONICAL_RRSET_DUPLICATE_RDATA/);
assert.throws(() => engine.canonicalizeARecordSet([
  aSetInput[0], { ...aSetInput[1], ownerName: "other.example" }
]), /DNSSEC_CANONICAL_RRSET_OWNER_MISMATCH/);
assert.throws(() => engine.canonicalizeARecordSet([
  aSetInput[0], { ...aSetInput[1], classCode: 3 }
]), /DNSSEC_CANONICAL_RRSET_CLASS_MISMATCH/);
assert.throws(() => engine.canonicalizeARecordSet([
  aSetInput[0], { ...aSetInput[1], originalTTL: 7200 }
]), /DNSSEC_CANONICAL_RRSET_TTL_MISMATCH/);
assert.throws(() => engine.canonicalizeARecordSet([
  aSetInput[0], { ...aSetInput[1], typeCode: 28 }
]), /DNSSEC_CANONICAL_RR_TYPE_UNSUPPORTED/);


assert.deepEqual(
  Array.from(engine.canonicalizeARecord({
    ownerName: "example.com", typeCode: 1, classCode: 1,
    originalTTL: 0x7FFFFFFF, rdataText: "192.0.2.1"
  }).slice(17, 21)),
  [0x7F, 0xFF, 0xFF, 0xFF],
  "maximum RFC 2181 TTL must be serialized as unsigned 31-bit value"
);
for (const invalidTTL of [0x80000000, 0xFFFFFFFF]) {
  assert.throws(
    () => engine.canonicalizeARecord({
      ownerName: "example.com", typeCode: 1, classCode: 1,
      originalTTL: invalidTTL, rdataText: "192.0.2.1"
    }),
    /DNSSEC_CANONICAL_RR_TTL_INVALID/
  );
}
assert.throws(
  () => engine.canonicalizeARecordSet([
    { ...aSetInput[0], originalTTL: 0x80000000 }
  ]),
  /DNSSEC_CANONICAL_RR_TTL_INVALID/
);


const sparseSet = new Array(2);
sparseSet[1] = aSetInput[0];
assert.throws(
  () => engine.canonicalizeARecordSet(sparseSet),
  /DNSSEC_CANONICAL_RRSET_INPUT_INVALID/,
  "sparse RRset arrays must fail closed"
);

console.log("DNSSEC RRset canonicalization tests passed.");
