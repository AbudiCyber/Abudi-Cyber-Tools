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
const nsec3param = load(
  "domain-dnssec-nsec3-param-consistency-v1-9.js",
  "AbudiDNSSECNsec3ParamConsistency"
);
const rrset = load(
  "dnssec-rrset-canonicalization-v1-0.js",
  "AbudiDNSSECRrsetCanonicalization"
);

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
  assert.deepEqual(
    Array.from(rrset.canonicalWireName(name)),
    Array.from(ds.canonicalWireName(name)),
    `RRset owner canonicalization must agree with DS and NSEC3 for ${name}`
  );
  assert.equal(
    nsec.compareCanonicalNames(name, (name.endsWith(".") ? name.slice(0, -1) : name).toLowerCase()),
    0,
    `NSEC canonical comparison must be case/root-dot invariant for ${name}`
  );
}
assert.equal(nsec.compareCanonicalNames("Example.COM.", "example.com"), 0);
assert.equal(nsec.compareCanonicalNames("_acme.example.com", "_ACME.EXAMPLE.COM."), 0);
assert.equal(nsec.compareCanonicalNames(".", ""), 0);

// NSEC3PARAM must normalize the same A-label zone apex as the DS, NSEC,
// and NSEC3 engines. This fixture exercises the engine's actual evaluate path.
const zone = "XN--BCHER-KVA.EXAMPLE.";
const parameterConsistency = nsec3param.evaluate([
  {
    name: zone,
    type: "SOA",
    typeCode: 6,
    data: "ns.example. hostmaster.example. 1 3600 600 86400 300"
  },
  {
    name: "00000000000000000000000000000000." + zone,
    type: "NSEC3",
    typeCode: 50,
    nsec3: {
      hashAlgorithm: 1,
      flags: 0,
      iterations: 0,
      saltHex: null,
      nextHashedOwner: "11111111111111111111111111111111",
      types: ["A", "RRSIG"],
      usable: true,
      ignored: false
    }
  },
  {
    name: zone,
    type: "NSEC3PARAM",
    typeCode: 51,
    nsec3param: {
      hashAlgorithm: 1,
      flags: 0,
      iterations: 0,
      saltHex: null,
      usable: true,
      ignored: false
    }
  }
]);
assert.equal(parameterConsistency.status, "consistent");
assert.equal(parameterConsistency.zoneApex, "xn--bcher-kva.example");
assert.equal(parameterConsistency.parameterAgreement, "matched");

// The longest valid NSEC3 owner suffix is constrained by its 32-octet
// SHA-1 hash label plus the separating dot. Exercise that derived zone apex
// through the actual NSEC3PARAM evaluate path, including absolute root-dot
// presentation names.
const maxNsec3Zone = [
  "a".repeat(63),
  "b".repeat(63),
  "c".repeat(63),
  "d".repeat(28)
].join(".");
const maxNsec3Owner = "0".repeat(32) + "." + maxNsec3Zone + ".";
assert.equal(maxNsec3Zone.length, 220);
assert.equal(maxNsec3Owner.length, 254);
const maxNsec3ParameterConsistency = nsec3param.evaluate([
  {
    name: maxNsec3Zone + ".",
    type: "SOA",
    typeCode: 6,
    data: "ns.example. hostmaster.example. 1 3600 600 86400 300"
  },
  {
    name: maxNsec3Owner,
    type: "NSEC3",
    typeCode: 50,
    nsec3: {
      hashAlgorithm: 1,
      flags: 0,
      iterations: 0,
      saltHex: null,
      nextHashedOwner: "1".repeat(32),
      types: ["A", "RRSIG"],
      usable: true,
      ignored: false
    }
  },
  {
    name: maxNsec3Zone + ".",
    type: "NSEC3PARAM",
    typeCode: 51,
    nsec3param: {
      hashAlgorithm: 1,
      flags: 0,
      iterations: 0,
      saltHex: null,
      usable: true,
      ignored: false
    }
  }
]);
assert.equal(maxNsec3ParameterConsistency.status, "consistent");
assert.equal(maxNsec3ParameterConsistency.zoneApex, maxNsec3Zone);
assert.equal(maxNsec3ParameterConsistency.parameterAgreement, "matched");

// RFC 1035 §2.3.4: presentation-form names are at most 253 octets;
// the wire form adds one length octet per label and the terminating root octet.
const maxWireName = [
  "a".repeat(63),
  "b".repeat(63),
  "c".repeat(63),
  "d".repeat(61)
].join(".");
const overlongPresentationName = [
  "a".repeat(63),
  "b".repeat(63),
  "c".repeat(63),
  "d".repeat(62)
].join(".");
assert.equal(maxWireName.length, 253);
assert.equal(ds.canonicalWireName(maxWireName).length, 255);
assert.equal(rrset.canonicalWireName(maxWireName).length, 255);
assert.equal(nsec3.canonicalWireName(maxWireName).length, 255);
assert.equal(nsec.compareCanonicalNames(maxWireName, maxWireName), 0);
const maxAbsoluteName = maxWireName + ".";
assert.equal(maxAbsoluteName.length, 254);
assert.equal(ds.canonicalWireName(maxAbsoluteName).length, 255);
assert.equal(rrset.canonicalWireName(maxAbsoluteName).length, 255);
assert.equal(nsec3.canonicalWireName(maxAbsoluteName).length, 255);
assert.equal(nsec.compareCanonicalNames(maxAbsoluteName, maxWireName), 0);
assert.equal(overlongPresentationName.length, 254);

for (const [engineName, normalize] of [
  ["RRset", name => rrset.canonicalWireName(name)],
  ["DS", name => ds.canonicalWireName(name)],
  ["NSEC", name => nsec.compareCanonicalNames(name, name)],
  ["NSEC3", name => nsec3.canonicalWireName(name)]
]) {
  assert.throws(
    () => normalize(overlongPresentationName),
    undefined,
    engineName + " must reject a presentation-form DNS name longer than 253 octets"
  );
}

// NSEC3PARAM rejects the same overlong owner through its actual evaluate path.
const overlongParameter = nsec3param.evaluate([
  {
    name: "example.com.",
    type: "SOA",
    typeCode: 6,
    data: "ns.example.com. hostmaster.example.com. 1 3600 600 86400 300"
  },
  {
    name: "00000000000000000000000000000000.example.com.",
    type: "NSEC3",
    typeCode: 50,
    nsec3: {
      hashAlgorithm: 1,
      flags: 0,
      iterations: 0,
      saltHex: null,
      nextHashedOwner: "11111111111111111111111111111111",
      types: ["A", "RRSIG"],
      usable: true,
      ignored: false
    }
  },
  {
    name: overlongPresentationName,
    type: "NSEC3PARAM",
    typeCode: 51,
    nsec3param: {
      hashAlgorithm: 1,
      flags: 0,
      iterations: 0,
      saltHex: null,
      usable: true,
      ignored: false
    }
  }
]);
assert.equal(overlongParameter.status, "invalid-evidence");
assert.equal(overlongParameter.reason, "DNSSEC_NSEC3PARAM_NAME_INVALID");
const rejected = [
  "-bad.example.com",
  "bad-.example.com",
  "bad..example.com",
  "bad_label-.example.com",
  "bad.example.com..",
  "xn--.example.com",
  "xn--abc-.example.com",
  "a".repeat(64) + ".example.com"
];

for (const name of rejected) {
  assert.throws(
    () => rrset.canonicalWireName(name),
    undefined,
    `RRset must reject invalid DNS owner name: ${name}`
  );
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
  assert.throws(
    () => nsec.compareCanonicalNames(name, name),
    undefined,
    `NSEC must reject invalid DNS owner name: ${name}`
  );
}

assert.deepEqual(Array.from(rrset.canonicalWireName(".")), [0]);
assert.deepEqual(Array.from(ds.canonicalWireName(".")), [0]);
assert.deepEqual(Array.from(nsec3.canonicalWireName(".")), [0]);
assert.equal(nsec.compareCanonicalNames(".", "example.com"), -1);

// Empty string remains a legacy root alias in the exported NSEC comparator
// and NSEC3 wire-name encoder. RRset and DS public wire encoders reject it.
// Resolver-facing DNS presentation names must use the explicit root form ".".
assert.equal(nsec.compareCanonicalNames("", "."), 0);
assert.deepEqual(Array.from(nsec3.canonicalWireName("")), [0]);
assert.throws(() => rrset.canonicalWireName(""));
assert.throws(() => ds.canonicalWireName(""));


const rrsetInputForward = [
  { ownerName: "Example.COM.", typeCode: 1, classCode: 1, originalTTL: 300, rdataText: "192.0.2.9" },
  { ownerName: "example.com", typeCode: 1, classCode: 1, originalTTL: 300, rdataText: "192.0.2.3" }
];
const rrsetInputReverse = [...rrsetInputForward].reverse();
const canonicalForward = rrset.canonicalizeARecordSet(rrsetInputForward);
const canonicalReverse = rrset.canonicalizeARecordSet(rrsetInputReverse);
assert.deepEqual(
  canonicalForward.map(record => Array.from(record)),
  canonicalReverse.map(record => Array.from(record)),
  "RRset canonical serialization must be independent of input order"
);
assert.deepEqual(
  canonicalForward.map(record => Array.from(record.slice(-4))),
  [[192, 0, 2, 3], [192, 0, 2, 9]]
);
assert.equal(rrsetInputForward[0].rdataText, "192.0.2.9");
assert.throws(
  () => rrset.canonicalizeARecordSet([
    rrsetInputForward[0],
    { ...rrsetInputForward[1], originalTTL: 301 }
  ]),
  /DNSSEC_CANONICAL_RRSET_TTL_MISMATCH/
);

console.log("DNSSEC shared name canonicalization contract: PASS");
