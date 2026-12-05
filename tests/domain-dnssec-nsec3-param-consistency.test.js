"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const sourcePath = path.join(
  __dirname,
  "..",
  "domain-dnssec-nsec3-param-consistency-v1-9.js"
);
const source = fs.readFileSync(sourcePath, "utf8");
const window = {};
vm.runInNewContext(source, { window }, {
  filename: "domain-dnssec-nsec3-param-consistency-v1-9.js"
});

const engine = window.AbudiDNSSECNsec3ParamConsistency;
assert.ok(engine);
assert.equal(engine.version, "1.1.0");
assert.equal(engine.maxRecords, 256);

const soa = {
  name: "example.com.",
  type: "SOA",
  typeCode: 6,
  data: "ns.example.com. hostmaster.example.com. 1 3600 600 86400 300"
};
const low = "00000000000000000000000000000000";
const high = "VVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVV";
const middle = "11111111111111111111111111111111";

function nsec3(ownerHash, nextHash, options = {}) {
  return {
    name: ownerHash + ".example.com.",
    type: "NSEC3",
    typeCode: 50,
    nsec3: {
      hashAlgorithm: options.hashAlgorithm ?? 1,
      flags: options.flags ?? 0,
      iterations: options.iterations ?? 12,
      saltHex: options.saltHex ?? "AABBCCDD",
      nextHashedOwner: nextHash,
      types: ["A", "RRSIG"],
      usable: options.usable ?? ((options.flags ?? 0) === 0 || (options.flags ?? 0) === 1),
      ignored: options.ignored ?? ((options.flags ?? 0) !== 0 && (options.flags ?? 0) !== 1)
    }
  };
}

function nsec3param(owner = "example.com.", options = {}) {
  return {
    name: owner,
    type: "NSEC3PARAM",
    typeCode: 51,
    nsec3param: {
      hashAlgorithm: options.hashAlgorithm ?? 1,
      flags: options.flags ?? 0,
      iterations: options.iterations ?? 12,
      saltHex: options.saltHex ?? "AABBCCDD",
      usable: options.usable ?? (options.flags ?? 0) === 0,
      ignored: options.ignored ?? (options.flags ?? 0) !== 0
    }
  };
}

const lowerCaseTypeIdentity = engine.evaluate([
  { ...soa, type: "soa" },
  { ...nsec3(low, high), type: "nsec3" },
  { ...nsec3param(), type: "nsec3param" }
]);
assert.equal(lowerCaseTypeIdentity.status, "consistent");
assert.equal(lowerCaseTypeIdentity.parameterAgreement, "matched");

const matching = engine.evaluate([
  soa,
  nsec3(low, high),
  nsec3param()
]);
assert.equal(matching.status, "consistent");
assert.equal(matching.zoneApex, "example.com");
assert.equal(matching.zoneApexSource, "SOA_OWNER");
assert.equal(matching.chainConsistent, true);
assert.equal(matching.parameterAgreement, "matched");
assert.equal(matching.usableNsec3RecordCount, 1);
assert.equal(matching.usableNsec3paramCount, 1);
assert.equal(matching.matchingParameterCount, 1);
assert.equal(matching.cryptographicallyValidated, false);
assert.equal(matching.validatorInput, false);
assert.equal(matching.proofComplete, false);
assert.equal(Object.isFrozen(matching), true);
assert.equal(Object.isFrozen(matching.chainParameters), true);
assert.equal(Object.isFrozen(matching.advertisedParameterSets), true);

const rollover = engine.evaluate([
  soa,
  nsec3(low, high),
  nsec3param("example.com.", { iterations: 10, saltHex: "1122" }),
  nsec3param("example.com.", { iterations: 12, saltHex: "AABBCCDD" })
]);
assert.equal(rollover.status, "consistent");
assert.equal(rollover.advertisedParameterSetCount, 2);
assert.equal(rollover.matchingParameterCount, 1);

for (const mismatch of [
  { hashAlgorithm: 2, iterations: 12, saltHex: "AABBCCDD" },
  { hashAlgorithm: 1, iterations: 13, saltHex: "AABBCCDD" },
  { hashAlgorithm: 1, iterations: 12, saltHex: "AABBCCDE" }
]) {
  const result = engine.evaluate([
    soa,
    nsec3(low, high),
    nsec3param("example.com.", mismatch)
  ]);
  assert.equal(result.status, "nsec3param-mismatch");
  assert.equal(result.chainConsistent, true);
  assert.equal(result.parameterAgreement, "mismatch");
  assert.equal(result.matchingParameterCount, 0);
}

const absent = engine.evaluate([soa, nsec3(low, high)]);
assert.equal(absent.status, "nsec3param-not-observed");
assert.equal(absent.chainConsistent, true);
assert.equal(absent.parameterAgreement, "not-observed");
assert.equal(absent.reason, "NSEC3PARAM_NOT_INCLUDED_IN_RESPONSE");

for (const flags of [1, 2, 255]) {
  const ignoredParam = engine.evaluate([
    soa,
    nsec3(low, high),
    nsec3param("example.com.", { flags })
  ]);
  assert.equal(ignoredParam.status, "nsec3param-ignored");
  assert.equal(ignoredParam.ignoredNsec3paramCount, 1);
  assert.equal(ignoredParam.usableNsec3paramCount, 0);
  assert.equal(ignoredParam.parameterAgreement, "ignored");
  assert.equal(ignoredParam.reason, "NSEC3PARAM_FLAGS_NONZERO_IGNORED");
}

const misplacedParam = engine.evaluate([
  soa,
  nsec3(low, high),
  nsec3param("child.example.com.")
]);
assert.equal(misplacedParam.status, "nsec3param-owner-mismatch");
assert.equal(misplacedParam.misplacedNsec3paramCount, 1);

const misplacedAlongsideMatchingApex = engine.evaluate([
  soa,
  nsec3(low, high),
  nsec3param("example.com."),
  nsec3param("child.example.com.", { iterations: 13 })
]);
assert.equal(misplacedAlongsideMatchingApex.status, "nsec3param-owner-mismatch");
assert.equal(misplacedAlongsideMatchingApex.parameterAgreement, "owner-mismatch");
assert.equal(misplacedAlongsideMatchingApex.misplacedNsec3paramCount, 1);
assert.equal(misplacedAlongsideMatchingApex.matchingParameterCount, 0);

const missingSalt = nsec3param();
delete missingSalt.nsec3param.saltHex;
const missingSaltResult = engine.evaluate([soa, nsec3(low, high), missingSalt]);
assert.equal(missingSaltResult.status, "invalid-evidence");
assert.equal(missingSaltResult.reason, "DNSSEC_NSEC3PARAM_SALT_MISSING");

const contradictorySoa = engine.evaluate([
  { ...soa, data: "   " }, nsec3(low, high), nsec3param()
]);
assert.equal(contradictorySoa.status, "invalid-evidence");
assert.equal(contradictorySoa.reason, "DNSSEC_NSEC3PARAM_SOA_RDATA_INVALID");

const conflictingTypeIdentity = engine.evaluate([
  soa, nsec3(low, high), { ...nsec3param(), type: "SOA" }
]);
assert.equal(conflictingTypeIdentity.status, "invalid-evidence");
assert.equal(conflictingTypeIdentity.reason, "DNSSEC_RR_TYPE_IDENTITY_CONFLICT");

const contradictoryNsec3Metadata = nsec3(low, high);
contradictoryNsec3Metadata.nsec3.usable = false;
const contradictoryNsec3Result = engine.evaluate([
  soa, contradictoryNsec3Metadata, nsec3param()
]);
assert.equal(contradictoryNsec3Result.status, "invalid-evidence");
assert.equal(contradictoryNsec3Result.reason, "NSEC3_FLAGS_METADATA_CONFLICT");

const contradictoryNsec3paramMetadata = nsec3param("example.com.", {
  flags: 1, usable: true, ignored: false
});
const contradictoryNsec3paramResult = engine.evaluate([
  soa, nsec3(low, high), contradictoryNsec3paramMetadata
]);
assert.equal(contradictoryNsec3paramResult.status, "invalid-evidence");
assert.equal(contradictoryNsec3paramResult.reason, "NSEC3PARAM_FLAGS_METADATA_CONFLICT");

const noSoa = engine.evaluate([
  nsec3(low, high),
  nsec3param()
]);
assert.equal(noSoa.status, "insufficient-zone-context");
assert.equal(noSoa.reason, "SOA_ZONE_APEX_UNAVAILABLE");

const unknownNsec3Flags = engine.evaluate([
  soa,
  nsec3(low, high, { flags: 2 }),
  nsec3param()
]);
assert.equal(unknownNsec3Flags.status, "nsec3-records-not-observed");
assert.equal(unknownNsec3Flags.ignoredNsec3RecordCount, 1);
assert.equal(unknownNsec3Flags.usableNsec3RecordCount, 0);

const optOutIsPerRecord = engine.evaluate([
  soa,
  nsec3(low, high, { flags: 0 }),
  nsec3(middle, high, { flags: 1 }),
  nsec3param()
]);
assert.equal(optOutIsPerRecord.status, "consistent");
assert.equal(optOutIsPerRecord.usableNsec3RecordCount, 2);

const inconsistentChain = engine.evaluate([
  soa,
  nsec3(low, high),
  nsec3(middle, high, { saltHex: "AABBCCDE" }),
  nsec3param()
]);
assert.equal(inconsistentChain.status, "inconsistent-nsec3-parameters");
assert.equal(inconsistentChain.chainConsistent, false);
assert.equal(inconsistentChain.parameterAgreement, "blocked");

const wrongSoaApex = engine.evaluate([
  { ...soa, name: "example.net." },
  nsec3(low, high),
  nsec3param()
]);
assert.equal(wrongSoaApex.status, "zone-apex-mismatch");

const conflictingSoas = engine.evaluate([
  soa,
  { ...soa, name: "example.net." },
  nsec3(low, high),
  nsec3param()
]);
assert.equal(conflictingSoas.status, "ambiguous-zone-context");

const noNsec3 = engine.evaluate([
  soa,
  nsec3param()
]);
assert.equal(noNsec3.status, "nsec3-records-not-observed");

assert.throws(
  () => engine.evaluate({}),
  error => error.message === "DNSSEC_NSEC3PARAM_RECORDS_INVALID"
);
assert.throws(
  () => engine.evaluate(Array(257).fill(null)),
  error => error.message === "DNSSEC_NSEC3PARAM_RECORDS_INVALID"
);

console.log("DNSSEC NSEC3/NSEC3PARAM parameter consistency regression test: PASS");
