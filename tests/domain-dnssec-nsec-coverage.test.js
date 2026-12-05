"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const sourcePath = path.join(
  __dirname,
  "..",
  "domain-dnssec-nsec-coverage-v1-9.js"
);
const source = fs.readFileSync(sourcePath, "utf8");
const window = {};

vm.runInNewContext(source, { window }, {
  filename: "domain-dnssec-nsec-coverage-v1-9.js"
});

const engine = window.AbudiDNSSECNsecCoverage;
assert.ok(engine);
assert.equal(engine.version, "1.0.1");

assert.equal(engine.compareCanonicalNames("example.com.", "a.example.com"), -1);
assert.equal(engine.compareCanonicalNames("a.example.com", "z.example.com."), -1);
assert.equal(engine.compareCanonicalNames("z.example.com", "0.z.example.com"), -1);
assert.equal(engine.compareCanonicalNames("A.Example.COM.", "a.example.com"), 0);
assert.equal(engine.compareCanonicalNames(".", "example.com"), -1);
assert.equal(engine.compareCanonicalNames("", "example.com"), -1);

const normalRange = {
  name: "a.example.com",
  nsec: { nextDomainName: "z.example.com", types: ["A", "NSEC"] }
};
assert.equal(engine.nsecCoversName(normalRange, "m.example.com"), true);
assert.equal(engine.nsecCoversName(normalRange, "a.example.com"), false);
assert.equal(engine.nsecCoversName(normalRange, "z.example.com"), false);
assert.equal(engine.nsecCoversName(normalRange, "zz.example.com"), false);

// evaluateNsecCoverage() normalizes NSEC records to this internal shape.
// The standalone predicate must accept the same shape it consumes internally.
const normalizedRange = {
  owner: "a.example.com",
  nextDomainName: "z.example.com",
  types: ["A", "NSEC", "RRSIG"]
};
assert.equal(engine.nsecCoversName(normalizedRange, "m.example.com"), true);
assert.equal(engine.nsecCoversName(normalizedRange, "a.example.com"), false);
assert.equal(engine.nsecCoversName(normalizedRange, "z.example.com"), false);

const wrapRange = {
  name: "z.example.com",
  nsec: { nextDomainName: "a.example.com", types: ["A", "NSEC"] }
};
assert.equal(engine.nsecCoversName(wrapRange, "zz.example.com"), true);
assert.equal(engine.nsecCoversName(wrapRange, "0.z.example.com"), true);
assert.equal(engine.nsecCoversName(wrapRange, "m.example.com"), false);
assert.equal(engine.nsecCoversName(wrapRange, "z.example.com"), false);
assert.equal(engine.nsecCoversName(wrapRange, "a.example.com"), false);

const selfLoopRange = {
  name: "a.example.com",
  nsec: { nextDomainName: "a.example.com", types: ["A", "NSEC"] }
};
assert.equal(engine.nsecCoversName(selfLoopRange, "z.example.com"), true);
assert.equal(engine.nsecCoversName(selfLoopRange, "a.example.com"), false);

function authority(owner, next, types = ["A", "NSEC", "RRSIG"]) {
  return {
    name: owner,
    typeCode: 47,
    nsec: { nextDomainName: next, types }
  };
}
function soa(owner = "example.com", data = "ns.example.com. hostmaster.example.com. 1 3600 600 86400 300") {
  return { name: owner, typeCode: 6, data };
}
function evaluate(records, target = "m.example.com") {
  return engine.evaluateNsecCoverage(records, target);
}

const covered = evaluate([
  soa(),
  authority("a.example.com", "z.example.com")
]);
assert.equal(covered.status, "covered");
assert.equal(covered.zoneApex, "example.com");
assert.equal(covered.targetName, "m.example.com");
assert.equal(covered.matchedRecord.owner, "a.example.com");
assert.equal(covered.matchedRecord.nextDomainName, "z.example.com");
assert.equal(covered.cryptographicallyValidated, false);
assert.equal(covered.proofComplete, false);
assert.equal(Object.isFrozen(covered), true);
assert.equal(Object.isFrozen(covered.matchedRecord), true);

// RR type name and numeric code are one identity contract. Conflicting
// identifiers must not be accepted as NSEC evidence through either field.
for (const conflictingRecord of [
  { ...authority("a.example.com", "z.example.com"), type: "SOA" },
  { ...authority("a.example.com", "z.example.com"), typeCode: 6, type: "NSEC" }
]) {
  const conflictingType = evaluate([soa(), conflictingRecord]);
  assert.equal(conflictingType.status, "invalid-evidence");
  assert.equal(conflictingType.reason, "NSEC_RECORD_TYPE_IDENTIFIER_CONFLICT");
}

// A type-name-only record remains a supported public input shape.
const typeNameOnlyNsec = evaluate([
  soa(),
  {
    name: "a.example.com",
    type: "NSEC",
    nsec: { nextDomainName: "z.example.com", types: ["A", "NSEC", "RRSIG"] }
  }
]);
assert.equal(typeNameOnlyNsec.status, "covered");

// DNS RR type mnemonics are case-insensitive (RFC 4343).
const lowerCaseTypeNsec = evaluate([
  soa(),
  {
    name: "a.example.com",
    type: "nsec",
    typeCode: 47,
    nsec: { nextDomainName: "z.example.com", types: ["A", "NSEC", "RRSIG"] }
  }
]);
assert.equal(lowerCaseTypeNsec.status, "covered");

const exactOwner = evaluate([
  soa(),
  authority("m.example.com", "z.example.com", ["A", "NSEC", "RRSIG"])
]);
assert.equal(exactOwner.status, "exact-owner");
assert.equal(exactOwner.matchedRecord.owner, "m.example.com");

const notCovered = evaluate([
  soa(),
  authority("a.example.com", "c.example.com")
]);
assert.equal(notCovered.status, "not-covered");

const noEvidence = evaluate([soa()]);
assert.equal(noEvidence.status, "no-nsec-evidence");

const noZoneContext = evaluate([
  authority("a.example.com", "z.example.com")
]);
assert.equal(noZoneContext.status, "insufficient-zone-context");
assert.equal(noZoneContext.reason, "SOA_ZONE_APEX_UNAVAILABLE");

const conflictingZone = evaluate([
  soa("example.com"),
  soa("example.net", "ns.example.net. hostmaster.example.net. 1 3600 600 86400 300"),
  authority("a.example.com", "z.example.com")
]);
assert.equal(conflictingZone.status, "ambiguous-zone-context");

// A SOA owner without usable RDATA is not sufficient zone context. This
// helper is also a public engine boundary, so it must fail closed even when
// callers bypass the response parser.
for (const invalidSoaData of [undefined, null, "", "  \t ", 42]) {
  const invalidSoaContext = evaluate([
    { name: "example.com", typeCode: 6, data: invalidSoaData },
    authority("a.example.com", "z.example.com")
  ]);
  assert.equal(invalidSoaContext.status, "invalid-zone-context");
  assert.equal(invalidSoaContext.reason, "SOA_RDATA_INVALID");
}

const outsideZone = evaluate([
  soa(),
  authority("a.example.com", "z.example.com")
], "example.net");
assert.equal(outsideZone.status, "target-outside-zone");

const outOfZoneEdge = evaluate([
  soa(),
  authority("a.example.com", "z.example.net")
]);
assert.equal(outOfZoneEdge.status, "invalid-evidence");
assert.equal(outOfZoneEdge.reason, "NSEC_EDGE_OUTSIDE_SOA_ZONE");
const missingNsecBitmapBit = evaluate([
  soa(),
  authority("a.example.com", "z.example.com", ["A", "RRSIG"])
]);
assert.equal(missingNsecBitmapBit.status, "covered");

const missingRrsigBitmapBit = evaluate([
  soa(),
  authority("a.example.com", "z.example.com", ["A", "NSEC"])
]);
assert.equal(missingRrsigBitmapBit.status, "covered");

const emptyNonTerminalBitmap = evaluate([
  soa(),
  authority("a.example.com", "z.example.com", [])
]);
assert.equal(emptyNonTerminalBitmap.status, "covered");

const noDataExact = engine.evaluateNsecNoDataProof([
  soa(),
  authority("missing.example.com", "z.example.com", ["AAAA", "RRSIG"])
], "missing.example.com", "A");
assert.equal(noDataExact.status, "structural-nodata-proof-candidate");
assert.equal(noDataExact.basis, "RFC4035_SECTION_5_4");
assert.equal(noDataExact.cryptographicallyValidated, false);
assert.equal(noDataExact.proofComplete, false);

const noDataTypePresent = engine.evaluateNsecNoDataProof([
  soa(),
  authority("missing.example.com", "z.example.com", ["A", "RRSIG"])
], "missing.example.com", "A");
assert.equal(noDataTypePresent.status, "qname-type-present");
assert.equal(noDataTypePresent.reason, "NSEC_QTYPE_PRESENT");

const noDataCnamePresent = engine.evaluateNsecNoDataProof([
  soa(),
  authority("missing.example.com", "z.example.com", ["CNAME", "RRSIG"])
], "missing.example.com", "A");
assert.equal(noDataCnamePresent.status, "qname-type-present");
assert.equal(noDataCnamePresent.reason, "NSEC_CNAME_PRESENT");

// RFC 6840 Section 4.3: DS NODATA must also reject an exact-owner
// type bitmap that contains CNAME, even when the DS bit is absent.
const noDataDsCnamePresent = engine.evaluateNsecNoDataProof([
  soa(),
  authority("missing.example.com", "z.example.com", ["CNAME", "RRSIG"])
], "missing.example.com", "DS");
assert.equal(noDataDsCnamePresent.status, "qname-type-present");
assert.equal(noDataDsCnamePresent.reason, "NSEC_CNAME_PRESENT");

const dsNoDataWithDelegation = engine.evaluateNsecNoDataProof([
  soa(),
  authority("child.example.com", "z.example.com", ["NS", "RRSIG"])
], "child.example.com", "DS");
assert.equal(dsNoDataWithDelegation.status, "structural-nodata-proof-candidate");
assert.equal(dsNoDataWithDelegation.delegationStatus, "insecure-delegation-candidate");
assert.equal(dsNoDataWithDelegation.cryptographicallyValidated, false);
assert.equal(dsNoDataWithDelegation.proofComplete, false);

const dsNoDataWithoutDelegation = engine.evaluateNsecNoDataProof([
  soa(),
  authority("host.example.com", "z.example.com", ["A", "RRSIG"])
], "host.example.com", "DS");
assert.equal(dsNoDataWithoutDelegation.status, "structural-nodata-proof-candidate");
assert.equal(dsNoDataWithoutDelegation.delegationStatus, "not-established");

const dsChildZoneResponse = engine.evaluateNsecNoDataProof([
  soa(),
  authority("child.example.com", "z.example.com", ["NS", "SOA", "RRSIG"])
], "child.example.com", "DS");
assert.equal(dsChildZoneResponse.status, "ds-child-zone-response");
assert.equal(dsChildZoneResponse.reason, "NSEC_DS_RESPONSE_FROM_CHILD_ZONE");
assert.equal(dsChildZoneResponse.delegationStatus, "child-zone-response");

const dsAlreadyPresent = engine.evaluateNsecNoDataProof([
  soa(),
  authority("child.example.com", "z.example.com", ["NS", "DS", "RRSIG"])
], "child.example.com", "DS");
assert.equal(dsAlreadyPresent.status, "qname-type-present");
assert.equal(dsAlreadyPresent.reason, "NSEC_QTYPE_PRESENT");

const noDataNonExact = engine.evaluateNsecNoDataProof([
  soa(),
  authority("a.example.com", "z.example.com")
], "missing.example.com", "A");
assert.equal(noDataNonExact.status, "qname-exact-owner-required");

assert.throws(
  () => engine.evaluateNsecNoDataProof([soa()], "missing.example.com", ""),
  error => error.message === "DNSSEC_NSEC_QTYPE_INVALID"
);


const conflictingOwner = evaluate([
  soa(),
  authority("a.example.com", "m.example.com"),
  authority("a.example.com", "z.example.com")
]);
assert.equal(conflictingOwner.status, "ambiguous-evidence");
assert.equal(conflictingOwner.reason, "NSEC_OWNER_HAS_CONFLICTING_RRDATA");

const overlappingIntervals = evaluate([
  soa(),
  authority("a.example.com", "z.example.com"),
  authority("b.example.com", "y.example.com")
]);
assert.equal(overlappingIntervals.status, "ambiguous-evidence");
assert.equal(overlappingIntervals.reason, "MULTIPLE_NSEC_INTERVALS_COVER_TARGET");

const duplicateInterval = evaluate([
  soa(),
  authority("a.example.com", "z.example.com"),
  authority("a.example.com", "z.example.com")
]);
assert.equal(duplicateInterval.status, "covered");
assert.equal(duplicateInterval.nsecRecordCount, 2);

assert.throws(
  () => engine.compareCanonicalNames("bad..example.com", "example.com"),
  error => error.message === "DNSSEC_NSEC_NAME_INVALID"
);
assert.throws(
  () => engine.evaluateNsecCoverage({}, "missing.example.com"),
  error => error.message === "DNSSEC_NSEC_RECORDS_INVALID"
);

console.log("DNSSEC NSEC coverage engine regression test: PASS");
