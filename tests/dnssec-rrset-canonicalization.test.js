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


const parsedAResponse = {
  classCode: 1,
  status: 0,
  truncated: false,
  records: [
    { name: "www.example.com", type: "A", ttl: 120, data: "192.0.2.9" },
    { name: "www.example.com", type: "A", ttl: 120, data: "192.0.2.3" },
    { name: "elsewhere.example.com", type: "A", ttl: 120, data: "192.0.2.99" }
  ],
  dnssecRecords: [
    {
      name: "www.example.com", type: "RRSIG", ttl: 120,
      rrsigTypeCovered: { code: 1, originalTTL: 3600, labels: 3 }
    },
    {
      name: "www.example.com", type: "RRSIG", ttl: 90,
      rrsigTypeCovered: { code: 1, originalTTL: 3600, labels: 3 }
    },
    {
      name: "www.example.com", type: "RRSIG", ttl: 60,
      rrsigTypeCovered: { code: 28, originalTTL: 1800, labels: 3 }
    }
  ]
};

const associatedA = engine.canonicalizeARecordSetFromParsedResponse(
  parsedAResponse,
  "WWW.EXAMPLE.COM."
);
assert.equal(associatedA.ownerName, "www.example.com.");
assert.equal(associatedA.responseOwnerName, "www.example.com.");
assert.equal(associatedA.classCode, 1);
assert.equal(associatedA.resolverTTL, 120);
assert.equal(associatedA.originalTTL, 3600);
assert.equal(associatedA.coveringRrsigCount, 2);
assert.deepEqual(Array.from(associatedA.coveringRrsigTTLs), [120, 90]);
assert.equal(associatedA.canonicalRecords.length, 2);
assert.equal(associatedA.cryptographicallyValidated, false);
assert.equal(associatedA.trustChainValidated, false);
assert.deepEqual(
  Array.from(associatedA.canonicalRecords[0].slice(-4)),
  [192, 0, 2, 3]
);
assert.deepEqual(
  Array.from(associatedA.canonicalRecords[1].slice(-4)),
  [192, 0, 2, 9]
);
const associatedOwnerWire = engine.canonicalWireName(associatedA.ownerName);
assert.deepEqual(
  Array.from(associatedA.canonicalRecords[0].slice(
    associatedOwnerWire.length + 4,
    associatedOwnerWire.length + 8
  )),
  [0, 0, 14, 16],
  "Canonical RR TTL must be Original TTL, not resolver TTL."
);

const wildcardResponse = {
  classCode: 1,
  status: 0,
  truncated: false,
  records: [
    { name: "host.example.com", type: "A", ttl: 60, data: "192.0.2.10" }
  ],
  dnssecRecords: [{
    name: "host.example.com",
    type: "RRSIG",
    ttl: 60,
    rrsigTypeCovered: { code: 1, originalTTL: 300, labels: 2 }
  }]
};
const wildcardCanonical = engine.canonicalizeARecordSetFromParsedResponse(
  wildcardResponse,
  "host.example.com"
);
assert.equal(wildcardCanonical.ownerName, "*.example.com.");

// Every covering RRSIG for the same expanded owner must derive the same
// canonical wildcard owner. A conflicting Labels value must fail closed.
assert.throws(
  () => engine.canonicalizeARecordSetFromParsedResponse({
    ...wildcardResponse,
    dnssecRecords: [
      wildcardResponse.dnssecRecords[0],
      {
        name: "host.example.com",
        type: "RRSIG",
        ttl: 60,
        rrsigTypeCovered: { code: 1, originalTTL: 300, labels: 3 }
      }
    ]
  }, "host.example.com"),
  /DNSSEC_CANONICAL_RRSIG_OWNER_DERIVATION_MISMATCH/
);

assert.throws(
  () => engine.deriveCanonicalOwnerName("host.example.com", 4),
  /DNSSEC_CANONICAL_RRSIG_LABELS_INVALID/
);
assert.throws(
  () => engine.deriveCanonicalOwnerName("*.example.com", 1),
  /DNSSEC_CANONICAL_RRSIG_LABELS_INVALID/
);

const withoutCoveringSignature = {
  ...parsedAResponse,
  dnssecRecords: parsedAResponse.dnssecRecords.filter(
    record => record.rrsigTypeCovered.code !== 1
  )
};
assert.throws(
  () => engine.canonicalizeARecordSetFromParsedResponse(
    withoutCoveringSignature,
    "www.example.com"
  ),
  /DNSSEC_CANONICAL_A_RRSET_SIGNATURE_MISSING/
);
assert.throws(
  () => engine.canonicalizeARecordSetFromParsedResponse(
    { ...parsedAResponse, truncated: true },
    "www.example.com"
  ),
  /DNSSEC_CANONICAL_RESPONSE_TRUNCATED/
);
assert.throws(
  () => engine.canonicalizeARecordSetFromParsedResponse(
    { ...parsedAResponse, classCode: 3 },
    "www.example.com"
  ),
  /DNSSEC_CANONICAL_RESPONSE_CLASS_UNSUPPORTED/
);
assert.throws(
  () => engine.canonicalizeARecordSetFromParsedResponse({
    ...parsedAResponse,
    dnssecRecords: [
      parsedAResponse.dnssecRecords[0],
      {
        name: "www.example.com",
        type: "RRSIG",
        ttl: 120,
        rrsigTypeCovered: { code: 1, originalTTL: 7200, labels: 3 }
      }
    ]
  }, "www.example.com"),
  /DNSSEC_CANONICAL_RRSIG_ORIGINAL_TTL_MISMATCH/
);
const differentObservedRrsigTtl = engine.canonicalizeARecordSetFromParsedResponse({
  ...parsedAResponse,
  dnssecRecords: [{
    name: "www.example.com",
    type: "RRSIG",
    ttl: 90,
    rrsigTypeCovered: { code: 1, originalTTL: 3600, labels: 3 }
  }]
}, "www.example.com");
assert.deepEqual(Array.from(differentObservedRrsigTtl.coveringRrsigTTLs), [90]);
assert.equal(differentObservedRrsigTtl.originalTTL, 3600);

// Resolver-observed TTL must be homogeneous within the selected A RRset.
assert.throws(
  () => engine.canonicalizeARecordSetFromParsedResponse({
    ...parsedAResponse,
    records: [
      parsedAResponse.records[0],
      { ...parsedAResponse.records[1], ttl: 119 }
    ]
  }, "www.example.com"),
  /DNSSEC_CANONICAL_A_RRSET_RESOLVER_TTL_MISMATCH/
);

// RRSIG presentation TTL is independently bounded by the DNS TTL range.
assert.throws(
  () => engine.canonicalizeARecordSetFromParsedResponse({
    ...parsedAResponse,
    dnssecRecords: [{
      name: "www.example.com",
      type: "RRSIG",
      ttl: 0x80000000,
      rrsigTypeCovered: { code: 1, originalTTL: 3600, labels: 3 }
    }]
  }, "www.example.com"),
  /DNSSEC_CANONICAL_RRSIG_TTL_INVALID/
);

// Every parsed DNSSEC record collection must be dense.
const sparseDnssecRecords = new Array(2);
sparseDnssecRecords[0] = parsedAResponse.dnssecRecords[0];
assert.throws(
  () => engine.canonicalizeARecordSetFromParsedResponse({
    ...parsedAResponse,
    dnssecRecords: sparseDnssecRecords
  }, "www.example.com"),
  /DNSSEC_CANONICAL_RESPONSE_DNSSEC_RECORDS_INVALID/
);

// Missing and malformed RRSIG metadata must never be treated as a covering
// signature or silently fall back to the resolver-observed TTL.
for (const invalidMetadata of [
  null,
  {},
  { code: 1, originalTTL: 3600 },
  { code: 1, originalTTL: 0x80000000, labels: 3 },
  { code: 1, originalTTL: 3600, labels: -1 },
  { code: 1, originalTTL: 3600, labels: 256 }
]) {
  assert.throws(
    () => engine.canonicalizeARecordSetFromParsedResponse({
      ...parsedAResponse,
      dnssecRecords: [{
        name: "www.example.com",
        type: "RRSIG",
        ttl: 120,
        rrsigTypeCovered: invalidMetadata
      }]
    }, "www.example.com")
  );
}
assert.throws(
  () => engine.canonicalizeARecordSetFromParsedResponse({
    ...parsedAResponse,
    dnssecRecords: [{
      name: "other.example.com",
      type: "RRSIG",
      ttl: 120,
      rrsigTypeCovered: { code: 1, originalTTL: 3600, labels: 3 }
    }]
  }, "www.example.com"),
  /DNSSEC_CANONICAL_A_RRSET_SIGNATURE_MISSING/
);

console.log("DNSSEC RRset canonicalization tests passed.");
