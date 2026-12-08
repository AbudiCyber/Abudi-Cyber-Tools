"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const { webcrypto } = require("node:crypto");

const sourcePath = path.join(__dirname, "..", "domain-dnssec-nsec3-hash-range-v1-9.js");
const source = fs.readFileSync(sourcePath, "utf8");
const window = { crypto: webcrypto };
vm.runInNewContext(source, { window }, {
  filename: "domain-dnssec-nsec3-hash-range-v1-9.js"
});

const engine = window.AbudiDNSSECNsec3HashRange;
assert.ok(engine);
assert.equal(engine.version, "1.3.1");
assert.equal(engine.maxHashIterations, 150);
assert.deepEqual(
  Array.from(engine.canonicalWireName("Example.COM.")),
  [7, 101, 120, 97, 109, 112, 108, 101, 3, 99, 111, 109, 0]
);
assert.deepEqual(Array.from(engine.canonicalWireName(".")), [0]);
assert.equal(
  engine.encodeBase32hex(engine.decodeBase32hex("ONIB9MGUB9H0RML3CDF5BGRJ59DKJHVK")),
  "ONIB9MGUB9H0RML3CDF5BGRJ59DKJHVK"
);
assert.equal(
  engine.compareHashes("00000000000000000000000000000000", "VVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVV"),
  -1
);
assert.equal(
  engine.compareHashes("VVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVV", "00000000000000000000000000000000"),
  1
);
for (const invalid of ["", "ABC", "0000000=", "01", "0000000000000000000000000000000W"]) {
  assert.throws(() => engine.decodeBase32hex(invalid), error =>
    error.message === "DNSSEC_NSEC3_BASE32HEX_INVALID"
  );
}
assert.throws(() => engine.canonicalWireName("bad..example.com"), error =>
  error.message === "DNSSEC_NSEC3_NAME_INVALID"
);
assert.throws(() => engine.canonicalWireName("münich.example"), error =>
  error.message === "DNSSEC_NSEC3_NAME_INVALID"
);

(async () => {
  // Independently generated SHA-1/Base32hex reference vector:
  // example.com, salt AABBCCDD, 12 additional iterations.
  const vector = await engine.hashOwnerName("Example.COM.", {
    hashAlgorithm: 1, flags: 0, iterations: 12, saltHex: "AABBCCDD"
  });
  assert.equal(vector.hashBase32hex, "OOIS0F53AMKE3K6DNGIOS5KLBLT6IK7G");
  assert.equal(vector.hashHex, "C625C03CA355A8E1D0CDBC258E16955D7A6950F0");
  assert.equal(vector.cryptographicallyValidated, false);

  const zeroIteration = await engine.hashOwnerName("example.com", {
    hashAlgorithm: 1, flags: 0, iterations: 0, saltHex: null
  });
  assert.equal(zeroIteration.hashBase32hex, "ONIB9MGUB9H0RML3CDF5BGRJ59DKJHVK");

  const low = "00000000000000000000000000000000";
  const high = "VVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVV";
  assert.equal(engine.nsec3CoversHash({ ownerHash: low, nextHashedOwner: high }, vector.hashBase32hex), true);
  assert.equal(engine.nsec3CoversHash({ ownerHash: low, nextHashedOwner: high }, low), false);
  assert.equal(engine.nsec3CoversHash({ ownerHash: low, nextHashedOwner: high }, high), false);
  assert.equal(engine.nsec3CoversHash({ ownerHash: "C0000000000000000000000000000000", nextHashedOwner: "10000000000000000000000000000000" }, vector.hashBase32hex), true);

  assert.equal(engine.deriveNextCloserName("alpha.beta.gamma.example", "gamma.example"), "beta.gamma.example");
  assert.equal(engine.deriveNextCloserName("alpha.beta.example.com", "example.com"), "beta.example.com");
  assert.throws(
    () => engine.deriveNextCloserName("example.com", "example.com"),
    error => error.message === "DNSSEC_NSEC3_CLOSEST_ENCLOSER_NOT_ANCESTOR"
  );
  assert.throws(
    () => engine.deriveNextCloserName("attacker.net", "example.com"),
    error => error.message === "DNSSEC_NSEC3_CLOSEST_ENCLOSER_NOT_ANCESTOR"
  );

  function nsec3(ownerHash, nextHash, opts = {}) {
    return {
      name: ownerHash + ".example.com",
      typeCode: 50,
      nsec3: {
        hashAlgorithm: opts.hashAlgorithm ?? 1,
        flags: opts.flags ?? 0,
        iterations: opts.iterations ?? 12,
        saltHex: opts.saltHex ?? "AABBCCDD",
        nextHashedOwner: nextHash,
        types: opts.types ?? ["A", "RRSIG"]
      }
    };
  }
  const soa = { name: "example.com", typeCode: 6, data: "soa fixture" };

  const invalidBitmapCoverage = await engine.evaluateNsec3Coverage([
    soa, nsec3(low, high, { types: ["A", "NSEC3", "RRSIG"] })
  ], "example.com");
  assert.equal(invalidBitmapCoverage.status, "invalid-evidence");
  assert.equal(invalidBitmapCoverage.reason, "DNSSEC_NSEC3_TYPE_BITMAP_CONTAINS_NSEC3");

  const invalidBitmapClosest = await engine.evaluateClosestEncloserProof([
    soa, nsec3(low, high, { types: ["A", "NSEC3", "RRSIG"] })
  ], "alpha.beta.example.com");
  assert.equal(invalidBitmapClosest.status, "invalid-evidence");
  assert.equal(invalidBitmapClosest.reason, "DNSSEC_NSEC3_TYPE_BITMAP_CONTAINS_NSEC3");

  // Conflicting RR type identifiers must never be accepted as NSEC3 evidence.
  const conflictingNsec3CoverageType = await engine.evaluateNsec3Coverage([
    soa,
    { ...nsec3(low, high), type: "SOA" }
  ], "example.com");
  assert.equal(conflictingNsec3CoverageType.status, "invalid-evidence");
  assert.equal(
    conflictingNsec3CoverageType.reason,
    "NSEC3_RECORD_TYPE_IDENTIFIER_CONFLICT"
  );

  const conflictingNsec3ClosestType = await engine.evaluateClosestEncloserProof([
    soa,
    { ...nsec3(low, high), type: "SOA" }
  ], "alpha.beta.example.com");
  assert.equal(conflictingNsec3ClosestType.status, "invalid-evidence");
  assert.equal(
    conflictingNsec3ClosestType.reason,
    "NSEC3_RECORD_TYPE_IDENTIFIER_CONFLICT"
  );

  const lowerCaseTypeNsec3 = await engine.evaluateNsec3Coverage([
    soa,
    { ...nsec3(low, high), type: "nsec3" }
  ], "example.com");
  assert.equal(lowerCaseTypeNsec3.status, "covered");

  const typeNameOnlyNsec3 = await engine.evaluateNsec3Coverage([
    soa,
    {
      name: low + ".example.com",
      type: "NSEC3",
      nsec3: {
        hashAlgorithm: 1,
        flags: 0,
        iterations: 12,
        saltHex: "AABBCCDD",
        nextHashedOwner: high,
        types: ["A", "RRSIG"]
      }
    }
  ], "example.com");
  assert.equal(typeNameOnlyNsec3.status, "covered");

  // RR type mnemonics are case-insensitive even when the caller supplies
  // the type-name-only public record shape (without a numeric typeCode).
  const lowerCaseTypeNameOnlyNsec3 = await engine.evaluateNsec3Coverage([
    soa,
    {
      name: low + ".example.com",
      type: "nsec3",
      nsec3: {
        hashAlgorithm: 1,
        flags: 0,
        iterations: 12,
        saltHex: "AABBCCDD",
        nextHashedOwner: high,
        types: ["A", "RRSIG"]
      }
    }
  ], "example.com");
  assert.equal(lowerCaseTypeNameOnlyNsec3.status, "covered");

  const lowerCaseExactNsec3 = {
    name: vector.hashBase32hex + ".example.com",
    type: "nsec3",
    nsec3: {
      hashAlgorithm: 1,
      flags: 0,
      iterations: 12,
      saltHex: "AABBCCDD",
      nextHashedOwner: high,
      types: ["AAAA", "RRSIG"]
    }
  };
  const lowerCaseTypeOnlyNoData = await engine.evaluateNsec3NoDataProof(
    [soa, lowerCaseExactNsec3], "example.com", "A"
  );
  assert.equal(lowerCaseTypeOnlyNoData.status, "structural-nodata-proof-candidate");

  const covered = await engine.evaluateNsec3Coverage([soa, nsec3(low, high)], "example.com");
  assert.equal(covered.status, "covered");
  assert.equal(covered.zoneApex, "example.com");
  assert.equal(covered.targetHash, vector.hashBase32hex);
  assert.equal(covered.matchedRecord.ownerHash, low);
  assert.equal(covered.optOut, false);
  assert.equal(covered.cryptographicallyValidated, false);
  assert.equal(covered.proofComplete, false);
  assert.equal(Object.isFrozen(covered), true);

  const exact = await engine.evaluateNsec3Coverage([soa, nsec3(vector.hashBase32hex, high)], "example.com");
  assert.equal(exact.status, "exact-owner");

  const exactOwnerWithOverlappingInterval = await engine.evaluateNsec3Coverage([
    soa,
    nsec3(vector.hashBase32hex, high),
    nsec3(low, high)
  ], "example.com");
  assert.equal(exactOwnerWithOverlappingInterval.status, "ambiguous-evidence");
  assert.equal(
    exactOwnerWithOverlappingInterval.reason,
    "NSEC3_EXACT_OWNER_OVERLAPPED_BY_INTERVAL"
  );

  const exactQueryWithOverlappingInterval = await engine.evaluateClosestEncloserProof([
    soa,
    nsec3(vector.hashBase32hex, high),
    nsec3(low, high)
  ], "example.com");
  assert.equal(exactQueryWithOverlappingInterval.status, "ambiguous-evidence");
  assert.equal(
    exactQueryWithOverlappingInterval.reason,
    "NSEC3_ANCESTOR_OWNER_HASH_OVERLAPPED"
  );

  const exactQueryWithOptOutInterval = await engine.evaluateClosestEncloserProof([
    soa,
    nsec3(vector.hashBase32hex, high),
    nsec3(low, high, { flags: 1 })
  ], "example.com");
  assert.equal(exactQueryWithOptOutInterval.status, "ambiguous-evidence");
  assert.equal(
    exactQueryWithOptOutInterval.reason,
    "NSEC3_ANCESTOR_OWNER_HASH_OVERLAPPED"
  );
  assert.equal(exactQueryWithOptOutInterval.proofComplete, false);

  const notCovered = await engine.evaluateNsec3Coverage([
    soa,
    nsec3(low, "00000000000000000000000000000001")
  ], "example.com");
  assert.equal(notCovered.status, "not-covered");

  const optOut = await engine.evaluateNsec3Coverage([soa, nsec3(low, high, { flags: 1 })], "example.com");
  assert.equal(optOut.status, "covered");
  assert.equal(optOut.optOut, true);
  assert.equal(optOut.matchedRecord.optOut, true);

  const unsupported = await engine.evaluateNsec3Coverage([
    soa, nsec3(low, high, { hashAlgorithm: 2 })
  ], "example.com");
  assert.equal(unsupported.status, "unsupported-algorithm");

  const resourceLimit = await engine.evaluateNsec3Coverage([
    soa, nsec3(low, high, { iterations: 151 })
  ], "example.com");
  assert.equal(resourceLimit.status, "resource-limit");
  assert.equal(resourceLimit.resourceLimit, 150);

  const inconsistent = await engine.evaluateNsec3Coverage([
    soa,
    nsec3(low, high),
    nsec3("11111111111111111111111111111111", high, { saltHex: "AABBCCDE" })
  ], "example.com");
  assert.equal(inconsistent.status, "inconsistent-parameters");

  const ignoredUnknownFlags = await engine.evaluateNsec3Coverage([
    soa, nsec3(low, high, { flags: 2 })
  ], "example.com");
  assert.equal(ignoredUnknownFlags.status, "no-nsec3-evidence");

  const ignoredUnknownFlagsClosest = await engine.evaluateClosestEncloserProof([
    soa, nsec3(low, high, { flags: 2 })
  ], "alpha.example.com");
  assert.equal(ignoredUnknownFlagsClosest.status, "no-nsec3-evidence");

  const conflict = await engine.evaluateNsec3Coverage([
    soa,
    nsec3(low, high),
    nsec3(low, "11111111111111111111111111111111")
  ], "example.com");
  assert.equal(conflict.status, "ambiguous-evidence");
  assert.equal(conflict.reason, "NSEC3_OWNER_HAS_CONFLICTING_RDATA");

  const overlapping = await engine.evaluateNsec3Coverage([
    soa,
    nsec3(low, high),
    nsec3("11111111111111111111111111111111", high)
  ], "example.com");
  assert.equal(overlapping.status, "ambiguous-evidence");

  const outside = await engine.evaluateNsec3Coverage([soa, nsec3(low, high)], "example.net");
  assert.equal(outside.status, "target-outside-zone");
  const noEvidence = await engine.evaluateNsec3Coverage([soa], "example.com");
  assert.equal(noEvidence.status, "no-nsec3-evidence");

  const ceHash = await engine.hashOwnerName("example.com", {
    hashAlgorithm: 1, flags: 0, iterations: 12, saltHex: "AABBCCDD"
  });
  const nextCloserHash = await engine.hashOwnerName("beta.example.com", {
    hashAlgorithm: 1, flags: 0, iterations: 12, saltHex: "AABBCCDD"
  });
  const ceQuery = "alpha.beta.example.com";
  const ceRecord = nsec3(
    ceHash.hashBase32hex,
    shiftBase32hexHash(ceHash.hashBase32hex, 1),
    { types: ["NS", "SOA", "RRSIG"] }
  );
  const nextCloserCoverageRecord = nsec3(
    shiftBase32hexHash(nextCloserHash.hashBase32hex, -1),
    shiftBase32hexHash(nextCloserHash.hashBase32hex, 1)
  );

  const closestProof = await engine.evaluateClosestEncloserProof(
    [soa, ceRecord, nextCloserCoverageRecord], ceQuery
  );
  assert.equal(closestProof.status, "structural-proof-candidate");
  assert.equal(closestProof.closestEncloser, "example.com");
  assert.equal(closestProof.closestProvableEncloser, null);
  assert.equal(closestProof.nextCloserName, "beta.example.com");
  assert.equal(closestProof.closestEncloserHash, ceHash.hashBase32hex);
  assert.equal(closestProof.nextCloserHash, nextCloserHash.hashBase32hex);
  assert.equal(closestProof.coveringRecord.ownerHash, shiftBase32hexHash(nextCloserHash.hashBase32hex, -1));
  assert.equal(closestProof.optOut, false);
  assert.equal(closestProof.structuralEvidenceComplete, true);
  assert.equal(closestProof.cryptographicallyValidated, false);
  assert.equal(closestProof.proofComplete, false);
  assert.equal(Object.isFrozen(closestProof), true);
  assert.equal(Object.isFrozen(closestProof.matchedRecord), true);
  assert.equal(Object.isFrozen(closestProof.coveringRecord), true);

  const optOutNextCloserRecord = nsec3(
    shiftBase32hexHash(nextCloserHash.hashBase32hex, -1),
    shiftBase32hexHash(nextCloserHash.hashBase32hex, 1),
    { flags: 1 }
  );
  const optOutProof = await engine.evaluateClosestEncloserProof([
    soa, ceRecord, optOutNextCloserRecord
  ], ceQuery);
  assert.equal(optOutProof.status, "structural-proof-candidate");
  assert.equal(optOutProof.closestEncloser, null);
  assert.equal(optOutProof.closestProvableEncloser, "example.com");
  assert.equal(optOutProof.encloserKind, "closest-provable-encloser");
  assert.equal(optOutProof.optOut, true);
  assert.equal(optOutProof.proofComplete, false);

  const missingNext = await engine.evaluateClosestEncloserProof([
    soa,
    nsec3(ceHash.hashBase32hex, nextCloserHash.hashBase32hex, {
      types: ["NS", "SOA", "RRSIG"]
    })
  ], ceQuery);
  assert.equal(missingNext.status, "missing-next-closer-coverage");
  assert.equal(missingNext.reason, "NEXT_CLOSER_NOT_COVERED");
  assert.equal(missingNext.nextCloserName, "beta.example.com");

  // Two distinct NSEC3 intervals covering the same next-closer hash are
  // contradictory evidence. Neither interval may be selected as a proof.
  const overlappingNextCloserEvidence = [
    soa,
    ceRecord,
    nsec3(
      shiftBase32hexHash(nextCloserHash.hashBase32hex, -1),
      shiftBase32hexHash(nextCloserHash.hashBase32hex, 1)
    ),
    nsec3(
      shiftBase32hexHash(nextCloserHash.hashBase32hex, -2),
      shiftBase32hexHash(nextCloserHash.hashBase32hex, 2)
    )
  ];
  const ambiguousNextCloser = await engine.evaluateClosestEncloserProof(
    overlappingNextCloserEvidence,
    ceQuery
  );
  assert.equal(ambiguousNextCloser.status, "ambiguous-evidence");
  assert.equal(
    ambiguousNextCloser.reason,
    "MULTIPLE_NSEC3_INTERVALS_COVER_NEXT_CLOSER"
  );
  assert.equal(ambiguousNextCloser.coveringRecord, null);
  assert.equal(ambiguousNextCloser.structuralEvidenceComplete, false);
  assert.equal(ambiguousNextCloser.proofComplete, false);

  const ambiguousNameError = await engine.evaluateNsec3NameErrorProof(
    overlappingNextCloserEvidence,
    ceQuery
  );
  assert.equal(ambiguousNameError.status, "closest-encloser-proof-unavailable");
  assert.equal(ambiguousNameError.closestEncloserProof.status, "ambiguous-evidence");
  assert.equal(ambiguousNameError.wildcardCoverage, null);
  assert.notEqual(ambiguousNameError.status, "structural-name-error-proof-candidate");

  const queryHash = await engine.hashOwnerName(ceQuery, {
    hashAlgorithm: 1, flags: 0, iterations: 12, saltHex: "AABBCCDD"
  });
  const exactQuery = await engine.evaluateClosestEncloserProof([
    soa,
    nsec3(queryHash.hashBase32hex, queryHash.hashBase32hex, { types: ["A", "RRSIG"] })
  ], ceQuery);
  assert.equal(exactQuery.status, "query-name-exact-match");
  assert.equal(exactQuery.reason, "QNAME_MATCHES_NSEC3_OWNER");

  const noEncloser = await engine.evaluateClosestEncloserProof([
    soa, nsec3(low, high)
  ], ceQuery);
  assert.equal(noEncloser.status, "no-provable-encloser");

  const noSoa = await engine.evaluateClosestEncloserProof([ceRecord], ceQuery);
  assert.equal(noSoa.status, "insufficient-zone-context");

  const outsideZone = await engine.evaluateClosestEncloserProof(
    [soa, ceRecord], "alpha.beta.example.net"
  );
  assert.equal(outsideZone.status, "target-outside-zone");

  const dnameBitmap = await engine.evaluateClosestEncloserProof([
    soa,
    nsec3(ceHash.hashBase32hex, ceHash.hashBase32hex, {
      types: ["DNAME", "SOA", "RRSIG"]
    })
  ], ceQuery);
  assert.equal(dnameBitmap.status, "invalid-evidence");
  assert.equal(dnameBitmap.reason, "CLOSEST_ENCLOSER_DNAME_BIT_SET");

  const nsWithoutSoa = await engine.evaluateClosestEncloserProof([
    soa,
    nsec3(ceHash.hashBase32hex, ceHash.hashBase32hex, { types: ["NS", "RRSIG"] })
  ], ceQuery);
  assert.equal(nsWithoutSoa.status, "invalid-evidence");
  assert.equal(nsWithoutSoa.reason, "CLOSEST_ENCLOSER_NS_WITHOUT_SOA");

  const soaConflict = await engine.evaluateClosestEncloserProof([
    soa,
    { name: "example.com", typeCode: 6, data: "different SOA RDATA" },
    ceRecord
  ], ceQuery);
  assert.equal(soaConflict.status, "ambiguous-zone-context");

  const abortedProof = new AbortController();
  abortedProof.abort();
  await assert.rejects(
    engine.evaluateClosestEncloserProof([soa, ceRecord, nextCloserCoverageRecord], ceQuery, {
      signal: abortedProof.signal
    }),
    error => error.name === "AbortError"
  );

  const wildcardHash = "OJRC4PR5PQSJIFQVAM390A7A6MPS5LCC";
  const wildcardDenialRecord = nsec3(
    shiftBase32hexHash(wildcardHash, -1),
    shiftBase32hexHash(wildcardHash, 1)
  );
  const nameErrorProof = await engine.evaluateNsec3NameErrorProof(
    [soa, ceRecord, nextCloserCoverageRecord, wildcardDenialRecord], ceQuery
  );
  assert.equal(nameErrorProof.status, "structural-name-error-proof-candidate");
  assert.equal(nameErrorProof.wildcardName, "*.example.com");
  assert.equal(nameErrorProof.wildcardHash, "OJRC4PR5PQSJIFQVAM390A7A6MPS5LCC");
  assert.equal(nameErrorProof.wildcardCoverage.status, "covered");
  assert.equal(nameErrorProof.wildcardCoverage.matchedRecord.optOut, false);
  assert.equal(nameErrorProof.cryptographicallyValidated, false);
  assert.equal(nameErrorProof.proofComplete, false);

  const wildcardPresent = await engine.evaluateNsec3NameErrorProof([
    soa, ceRecord, nextCloserCoverageRecord,
    nsec3(wildcardHash, shiftBase32hexHash(wildcardHash, 1), { types: ["A", "RRSIG"] })
  ], ceQuery);
  assert.equal(wildcardPresent.status, "wildcard-name-present");
  assert.equal(wildcardPresent.wildcardCoverage.status, "exact-owner");

  const nextCloserOnly = [
    soa, ceRecord, nextCloserCoverageRecord
  ];
  const missingWildcard = await engine.evaluateNsec3NameErrorProof(nextCloserOnly, ceQuery);
  assert.equal(missingWildcard.status, "missing-wildcard-denial-coverage");
  assert.equal(missingWildcard.wildcardCoverage.status, "not-covered");

  const wildcardOptOut = await engine.evaluateNsec3NameErrorProof([
    ...nextCloserOnly,
    nsec3(
      shiftBase32hexHash(wildcardHash, -1),
      shiftBase32hexHash(wildcardHash, 1),
      { flags: 1 }
    )
  ], ceQuery);
  assert.equal(wildcardOptOut.status, "wildcard-denial-inconclusive-opt-out");
  assert.equal(wildcardOptOut.wildcardCoverage.matchedRecord.optOut, true);

  const overlappingWildcardIntervals = await engine.evaluateNsec3NameErrorProof([
    ...nextCloserOnly,
    nsec3(
      shiftBase32hexHash(wildcardHash, -1),
      shiftBase32hexHash(wildcardHash, 1)
    ),
    nsec3(
      shiftBase32hexHash(wildcardHash, -2),
      shiftBase32hexHash(wildcardHash, 2)
    )
  ], ceQuery);
  assert.equal(overlappingWildcardIntervals.status, "wildcard-evidence-unavailable");
  assert.equal(overlappingWildcardIntervals.wildcardCoverage.status, "ambiguous-evidence");
  assert.equal(
    overlappingWildcardIntervals.wildcardCoverage.reason,
    "MULTIPLE_NSEC3_INTERVALS_COVER_TARGET_HASH"
  );
  assert.equal(overlappingWildcardIntervals.cryptographicallyValidated, false);
  assert.equal(overlappingWildcardIntervals.proofComplete, false);

  const wildcardExactOwnerOverlap = await engine.evaluateNsec3NameErrorProof([
    ...nextCloserOnly,
    nsec3(
      wildcardHash,
      shiftBase32hexHash(wildcardHash, 1),
      { types: ["A", "RRSIG"] }
    ),
    nsec3(
      shiftBase32hexHash(wildcardHash, -1),
      shiftBase32hexHash(wildcardHash, 1),
      { flags: 1 }
    )
  ], ceQuery);
  assert.equal(wildcardExactOwnerOverlap.status, "wildcard-evidence-unavailable");
  assert.equal(wildcardExactOwnerOverlap.wildcardCoverage.status, "ambiguous-evidence");
  assert.equal(
    wildcardExactOwnerOverlap.wildcardCoverage.reason,
    "NSEC3_EXACT_OWNER_OVERLAPPED_BY_INTERVAL"
  );
  assert.equal(wildcardExactOwnerOverlap.cryptographicallyValidated, false);
  assert.equal(wildcardExactOwnerOverlap.proofComplete, false);

  function shiftBase32hexHash(hash, offset) {
    const alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUV";
    let value = 0n;
    for (const character of hash.toUpperCase()) {
      const digit = alphabet.indexOf(character);
      if (digit < 0) throw new Error("TEST_BASE32HEX_HASH_INVALID");
      value = (value << 5n) | BigInt(digit);
    }
    value += BigInt(offset);
    if (value < 0n || value >= (1n << 160n)) {
      throw new Error("TEST_BASE32HEX_HASH_SHIFT_OUT_OF_RANGE");
    }
    let output = "";
    for (let index = 0; index < 32; index += 1) {
      output = alphabet[Number(value & 31n)] + output;
      value >>= 5n;
    }
    return output;
  }

  const nodataName = "nodata.example.com";
  const nodataHash = await engine.hashOwnerName(nodataName, {
    hashAlgorithm: 1, flags: 0, iterations: 12, saltHex: "AABBCCDD"
  });
  const nodataExactRecord = nsec3(
    nodataHash.hashBase32hex,
    shiftBase32hexHash(nodataHash.hashBase32hex, 1),
    { types: ["AAAA", "RRSIG"] }
  );
  const nsec3NoData = await engine.evaluateNsec3NoDataProof(
    [soa, nodataExactRecord], nodataName, "A"
  );
  assert.equal(nsec3NoData.status, "structural-nodata-proof-candidate");
  assert.equal(nsec3NoData.proofKind, "exact-qname-type-bitmap");
  assert.equal(nsec3NoData.matchedRecord.ownerHash, nodataHash.hashBase32hex.toLowerCase());
  assert.equal(nsec3NoData.cryptographicallyValidated, false);
  assert.equal(nsec3NoData.proofComplete, false);

  const nsec3ARecordPresent = await engine.evaluateNsec3NoDataProof([
    soa,
    nsec3(nodataHash.hashBase32hex, shiftBase32hexHash(nodataHash.hashBase32hex, 1), {
      types: ["A", "RRSIG"]
    })
  ], nodataName, "A");
  assert.equal(nsec3ARecordPresent.status, "qname-type-present");
  assert.equal(nsec3ARecordPresent.reason, "NSEC3_QTYPE_OR_CNAME_PRESENT");

  const nsec3CnamePresent = await engine.evaluateNsec3NoDataProof([
    soa,
    nsec3(nodataHash.hashBase32hex, shiftBase32hexHash(nodataHash.hashBase32hex, 1), {
      types: ["CNAME", "RRSIG"]
    })
  ], nodataName, "A");
  assert.equal(nsec3CnamePresent.status, "qname-type-present");
  assert.equal(nsec3CnamePresent.reason, "NSEC3_QTYPE_OR_CNAME_PRESENT");

  const nsec3NoExactOwner = await engine.evaluateNsec3NoDataProof(
    [soa, nsec3(low, high)], "other.example.com", "A"
  );
  assert.equal(nsec3NoExactOwner.status, "qname-exact-owner-required");

  const dsExactHash = "T5CBTFS023TSKQQSQ2TCB9NPVP6AN9QC";
  const dsExactOwner = nsec3(
    dsExactHash,
    shiftBase32hexHash(dsExactHash, 1),
    { types: ["NS", "RRSIG"] }
  );
  const dsExactNoData = await engine.evaluateNsec3NoDataProof(
    [soa, dsExactOwner], "ds-child.example.com", "DS"
  );
  assert.equal(dsExactNoData.status, "structural-nodata-proof-candidate");
  assert.equal(dsExactNoData.proofKind, "exact-qname-type-bitmap");
  assert.equal(dsExactNoData.delegationStatus, "insecure-delegation-candidate");
  assert.equal(dsExactNoData.cryptographicallyValidated, false);
  assert.equal(dsExactNoData.proofComplete, false);

  const dsExactWithoutDelegation = await engine.evaluateNsec3NoDataProof([
    soa,
    nsec3(dsExactHash, shiftBase32hexHash(dsExactHash, 1), { types: ["A", "RRSIG"] })
  ], "ds-child.example.com", "DS");
  assert.equal(dsExactWithoutDelegation.status, "structural-nodata-proof-candidate");
  assert.equal(dsExactWithoutDelegation.delegationStatus, "not-established");

  const dsExactChildZone = await engine.evaluateNsec3NoDataProof([
    soa,
    nsec3(dsExactHash, shiftBase32hexHash(dsExactHash, 1), {
      types: ["NS", "SOA", "RRSIG"]
    })
  ], "ds-child.example.com", "DS");
  assert.equal(dsExactChildZone.status, "ds-child-zone-response");
  assert.equal(dsExactChildZone.reason, "NSEC3_DS_RESPONSE_FROM_CHILD_ZONE");
  assert.equal(dsExactChildZone.delegationStatus, "child-zone-response");

  const dsExactPresent = await engine.evaluateNsec3NoDataProof([
    soa,
    nsec3(dsExactHash, shiftBase32hexHash(dsExactHash, 1), {
      types: ["NS", "DS", "RRSIG"]
    })
  ], "ds-child.example.com", "DS");
  assert.equal(dsExactPresent.status, "qname-type-present");
  assert.equal(dsExactPresent.reason, "NSEC3_QTYPE_OR_CNAME_PRESENT");

  const dsExactCname = await engine.evaluateNsec3NoDataProof([
    soa,
    nsec3(dsExactHash, shiftBase32hexHash(dsExactHash, 1), {
      types: ["CNAME", "RRSIG"]
    })
  ], "ds-child.example.com", "DS");
  assert.equal(dsExactCname.status, "qname-type-present");
  assert.equal(dsExactCname.reason, "NSEC3_QTYPE_OR_CNAME_PRESENT");

  const dsName = "ds-child.example.com";
  const dsNameHash = await engine.hashOwnerName(dsName, {
    hashAlgorithm: 1, flags: 0, iterations: 12, saltHex: "AABBCCDD"
  });
  const dsClosestEncloserRecord = nsec3(
    ceHash.hashBase32hex,
    shiftBase32hexHash(ceHash.hashBase32hex, 1),
    { types: ["NS", "SOA", "RRSIG"] }
  );
  const dsOptOutCover = nsec3(
    shiftBase32hexHash(dsNameHash.hashBase32hex, -1),
    shiftBase32hexHash(dsNameHash.hashBase32hex, 1),
    { flags: 1, types: ["A", "RRSIG"] }
  );
  const dsNoData = await engine.evaluateNsec3NoDataProof(
    [soa, dsClosestEncloserRecord, dsOptOutCover], dsName, "DS"
  );
  assert.equal(dsNoData.status, "structural-nodata-proof-candidate");
  assert.equal(dsNoData.proofKind, "ds-opt-out-next-closer");
  assert.equal(dsNoData.closestEncloserProof.optOut, true);
  assert.equal(dsNoData.proofComplete, false);

  const dsNoOptOut = await engine.evaluateNsec3NoDataProof([
    soa,
    dsClosestEncloserRecord,
    nsec3(
      shiftBase32hexHash(dsNameHash.hashBase32hex, -1),
      shiftBase32hexHash(dsNameHash.hashBase32hex, 1),
      { flags: 0, types: ["A", "RRSIG"] }
    )
  ], dsName, "DS");
  assert.equal(dsNoOptOut.status, "ds-optout-required");
  assert.equal(dsNoOptOut.reason, "NSEC3_DS_NEXT_CLOSER_NOT_OPTOUT");

  await assert.rejects(
    engine.evaluateNsec3NoDataProof([soa, nodataExactRecord], nodataName, ""),
    error => error.message === "DNSSEC_NSEC3_QTYPE_INVALID"
  );

  const closestProvableOptOutEvidence = [
    soa,
    nsec3(
      ceHash.hashBase32hex,
      shiftBase32hexHash(ceHash.hashBase32hex, 1),
      { types: ["NS", "SOA", "RRSIG"] }
    ),
    nsec3(
      shiftBase32hexHash(nextCloserHash.hashBase32hex, -1),
      shiftBase32hexHash(nextCloserHash.hashBase32hex, 1),
      { flags: 1, types: ["A", "RRSIG"] }
    ),
    nsec3(
      shiftBase32hexHash(wildcardHash, -1),
      shiftBase32hexHash(wildcardHash, 1),
      { flags: 0, types: ["A", "RRSIG"] }
    )
  ];
  const closestProvableOptOutProof = await engine.evaluateNsec3NameErrorProof(
    closestProvableOptOutEvidence,
    ceQuery
  );
  assert.equal(
    closestProvableOptOutProof.closestEncloserProof.status,
    "structural-proof-candidate"
  );
  assert.equal(
    closestProvableOptOutProof.closestEncloserProof.closestEncloser,
    null
  );
  assert.equal(
    closestProvableOptOutProof.closestEncloserProof.closestProvableEncloser,
    "example.com"
  );
  assert.equal(closestProvableOptOutProof.closestEncloserProof.optOut, true);
  assert.equal(closestProvableOptOutProof.wildcardCoverage.status, "covered");
  assert.equal(closestProvableOptOutProof.wildcardCoverage.matchedRecord.optOut, false);
  assert.equal(closestProvableOptOutProof.status, "structural-name-error-proof-candidate");
  assert.equal(closestProvableOptOutProof.cryptographicallyValidated, false);
  assert.equal(closestProvableOptOutProof.proofComplete, false);

  const combinedOptOutEvidence = closestProvableOptOutEvidence.map((record, index) =>
    index === 3
      ? { ...record, nsec3: { ...record.nsec3, flags: 1 } }
      : record
  );
  const combinedOptOutProof = await engine.evaluateNsec3NameErrorProof(
    combinedOptOutEvidence,
    ceQuery
  );
  assert.equal(
    combinedOptOutProof.closestEncloserProof.status,
    "structural-proof-candidate"
  );
  assert.equal(combinedOptOutProof.closestEncloserProof.optOut, true);
  assert.equal(
    combinedOptOutProof.wildcardCoverage.status,
    "covered"
  );
  assert.equal(
    combinedOptOutProof.wildcardCoverage.matchedRecord.optOut,
    true
  );
  assert.equal(
    combinedOptOutProof.status,
    "wildcard-denial-inconclusive-opt-out"
  );
  assert.equal(combinedOptOutProof.cryptographicallyValidated, false);
  assert.equal(combinedOptOutProof.proofComplete, false);

  const noClosestNameError = await engine.evaluateNsec3NameErrorProof([soa, nsec3(low, high)], ceQuery);
  assert.equal(noClosestNameError.status, "closest-encloser-proof-unavailable");
  const qnamePresentNameError = await engine.evaluateNsec3NameErrorProof([
    soa, nsec3(queryHash.hashBase32hex, queryHash.hashBase32hex, { types: ["A", "RRSIG"] })
  ], ceQuery);
  assert.equal(qnamePresentNameError.status, "qname-present");

  const abortedNameError = new AbortController();
  abortedNameError.abort();
  await assert.rejects(
    engine.evaluateNsec3NameErrorProof([soa, ceRecord], ceQuery, { signal: abortedNameError.signal }),
    error => error.name === "AbortError"
  );

  const aborted = new AbortController();
  aborted.abort();
  await assert.rejects(
    engine.hashOwnerName("example.com", {
      hashAlgorithm: 1, iterations: 0, saltHex: null
    }, { signal: aborted.signal }),
    error => error.name === "AbortError"
  );
  await assert.rejects(
    engine.evaluateNsec3Coverage({}, "example.com"),
    error => error.message === "DNSSEC_NSEC3_RECORDS_INVALID"
  );

  console.log("DNSSEC NSEC3 hash-range engine regression test: PASS");
})().catch(error => {
  console.error(error);
  process.exitCode = 1;
});
