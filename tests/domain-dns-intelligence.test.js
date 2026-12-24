"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const sourcePath = path.join(
  __dirname,
  "..",
  "domain-dns-intelligence-v1-9.js"
);
const source = fs.readFileSync(sourcePath, "utf8");
const nsecCoverageSourcePath = path.join(
  __dirname,
  "..",
  "domain-dnssec-nsec-coverage-v1-9.js"
);
const nsecCoverageSource = fs.readFileSync(nsecCoverageSourcePath, "utf8");
const nsec3HashRangeSourcePath = path.join(
  __dirname,
  "..",
  "domain-dnssec-nsec3-hash-range-v1-9.js"
);
const nsec3HashRangeSource = fs.readFileSync(nsec3HashRangeSourcePath, "utf8");
const nsec3ParamConsistencySourcePath = path.join(
  __dirname,
  "..",
  "domain-dnssec-nsec3-param-consistency-v1-9.js"
);
const nsec3ParamConsistencySource = fs.readFileSync(
  nsec3ParamConsistencySourcePath,
  "utf8"
);
const dsDnskeyMatchingSource = fs.readFileSync(
  path.join(__dirname, "..", "domain-dnssec-ds-dnskey-matching-v1-9.js"),
  "utf8"
);
const rrsetCanonicalizationSource = fs.readFileSync(
  path.join(__dirname, "..", "dnssec-rrset-canonicalization-v1-0.js"),
  "utf8"
);
const rrsetCanonicalizationWindow = {};
vm.runInNewContext(rrsetCanonicalizationSource, {
  window: rrsetCanonicalizationWindow
});
const rrsetCanonicalization =
  rrsetCanonicalizationWindow.AbudiDNSSECRrsetCanonicalization;
const { webcrypto } = require("node:crypto");

function createService(timerOverrides = {}) {
  // Deterministic PSL fixture for the domains used by this isolated DNS suite.
  // Include .net because the suffix-boundary regression case intentionally ends in attacker.net.
  const testPublicSuffixes = ["co.uk", "com", "net", "de", "arpa", "invalid", "test"];

  function getRegistrableDomain(hostname) {
    const labels = hostname.split(".");
    const publicSuffix = testPublicSuffixes.find(suffix =>
      hostname === suffix || hostname.endsWith("." + suffix)
    );
    if (!publicSuffix) return "none";

    const suffixLabelCount = publicSuffix.split(".").length;
    if (labels.length <= suffixLabelCount) return "none";
    return labels.slice(-(suffixLabelCount + 1)).join(".");
  }

  const window = {
    crypto: webcrypto,
    AbudiPublicSuffixService: {
      analyze(hostname) {
        return {
          hostname,
          registrableDomain: getRegistrableDomain(hostname)
        };
      }
    }
  };

  const sandbox = vm.createContext({
    window,
    URL,
    AbortController,
    setTimeout: timerOverrides.setTimeout || setTimeout,
    clearTimeout: timerOverrides.clearTimeout || clearTimeout,
    Date,
    Object,
    Array,
    Number,
    String,
    Set,
    Promise,
    Error,
    RegExp,
    Uint8Array,
    TextDecoder
  });

  vm.runInContext(nsecCoverageSource, sandbox, {
    filename: "domain-dnssec-nsec-coverage-v1-9.js"
  });
  vm.runInContext(nsec3HashRangeSource, sandbox, {
    filename: "domain-dnssec-nsec3-hash-range-v1-9.js"
  });
  vm.runInContext(nsec3ParamConsistencySource, sandbox, {
    filename: "domain-dnssec-nsec3-param-consistency-v1-9.js"
  });
  vm.runInContext(dsDnskeyMatchingSource, sandbox, {
    filename: "domain-dnssec-ds-dnskey-matching-v1-9.js"
  });
  vm.runInContext(source, sandbox, {
    filename: "domain-dns-intelligence-v1-9.js"
  });

  return window.AbudiDNSIntelligence;
}

function streamBody(chunks, options = {}) {
  let index = 0;

  return {
    cancel() {
      options.onBodyCancel?.();
      if (options.bodyCancelNeverResolves) return new Promise(() => {});
      return Promise.resolve();
    },
    getReader() {
      return {
        async read() {
          if (index >= chunks.length) return { done: true };
          return { done: false, value: chunks[index++] };
        },
        async cancel() {
          options.onReaderCancel?.();
          if (options.onReaderReleaseCount && options.onReaderReleaseCount() !== 0) {
            throw new Error("READER_RELEASED_BEFORE_CANCEL");
          }
          if (options.cancelError) throw new Error("STREAM_CANCEL_FAILED");
          if (options.cancelNeverResolves) return new Promise(() => {});
        },
        releaseLock() {
          options.onReaderRelease?.();
        }
      };
    }
  };
}

function responseFromChunks(chunks, options = {}) {
  return {
    ok: options.ok !== false,
    headers: {
      get(name) {
        if (name.toLowerCase() === "content-type") {
          return options.contentType || "application/dns-json; charset=UTF-8";
        }
        if (name.toLowerCase() === "content-length") {
          if (Object.prototype.hasOwnProperty.call(options, "contentLength")) {
            return options.contentLength;
          }
          return String(chunks.reduce((sum, chunk) => sum + chunk.byteLength, 0));
        }
        return null;
      }
    },
    body: streamBody(chunks, options)
  };
}

function response(payload, options = {}) {
  const bytes = new TextEncoder().encode(JSON.stringify(payload));
  return responseFromChunks([bytes], options);
}

(async () => {
  const service = createService();

  assert.equal(service.version, "1.6.0");
  assert.deepEqual(
    Array.from(service.supportedTypes),
    ["A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "CAA", "DS", "DNSKEY"]
  );

  assert.equal(
    service.normalizeHostname("https://Cloudflare.COM/path?token=private#fragment"),
    "cloudflare.com",
    "Only the hostname must be sent to the resolver."
  );
  assert.equal(
    service.normalizeHostname("https://bücher.com/path"),
    "xn--bcher-kva.com"
  );
  const idnaLookupVectors = [
    ["bücher.com", "xn--bcher-kva.com"],
    ["faß.de", "xn--fa-hia.de"],
    ["مثال.com", "xn--mgbh0fb.com"],
    ["café.com", "xn--caf-dma.com"],
    ["cafe\u0301.com", "xn--caf-dma.com"]
  ];
  for (const [unicodeName, expectedALabel] of idnaLookupVectors) {
    const actualALabel = service.normalizeHostname("https://" + unicodeName + "/path");
    assert.equal(actualALabel, expectedALabel);
    assert.equal(
      service.normalizeHostname("https://" + actualALabel.toUpperCase() + "/private"),
      expectedALabel,
      "A-label input must round-trip to the same lowercase ASCII form."
    );
  }
  assert.equal(
    service.normalizeHostname("https://XN--BCHER-KVA.COM/private"),
    "xn--bcher-kva.com",
    "A-label DNS input must be canonical lowercase ASCII."
  );
  for (const invalidIdnaInput of [
    "https://xn--.com",
    "https://xn--abc.com",
    "https://xn--u-ccb.com",
    "https://ab\u200D.com"
  ]) {
    assert.throws(
      () => service.normalizeHostname(invalidIdnaInput),
      undefined,
      "Malformed A-label or disallowed IDNA lookup input must be rejected: " + invalidIdnaInput
    );
  }

  for (const invalid of [
    "",
    "localhost",
    "127.0.0.1",
    "https://[::1]/",
    "https://user:pass@cloudflare.com",
    "https://cloudflare.com:8443",
    "https://cloudflare.com\\@evil.com",
    "https://bad..cloudflare.com",
    "https://bad_label.cloudflare.com",
    "not a domain",
    "co.uk"
  ]) {
    assert.throws(
      () => service.normalizeHostname(invalid),
      undefined,
      "Unsafe or non-registrable DNS input must be rejected: " + invalid
    );
  }


  const specialUseHostnames = [
    "printer.localhost",
    "printer.local",
    "gateway.home.arpa",
    "hiddenservice.onion",
    "project.alt",
    "resolver.resolver.arpa",
    "registration.service.arpa"
  ];
  for (const hostname of specialUseHostnames) {
    assert.throws(
      () => service.normalizeHostname(hostname),
      error => error.message === "DNS_SPECIAL_USE_DOMAIN",
      "Special-use names must not be sent to the public DNS provider: " + hostname
    );
  }

  const additionalIanaSpecialUseHostnames = [
    "device.test",
    "sensor.6tisch.arpa",
    "device.eap.arpa",
    "device.eap-noob.arpa",
    "nat64.ipv4only.arpa",
    "host.invalid"
  ];

  const ianaReverseDnsSpecialUseSuffixes = [
    "10.in-addr.arpa",
    "254.169.in-addr.arpa",
    ...Array.from({ length: 16 }, (_, index) => (index + 16) + ".172.in-addr.arpa"),
    "170.0.0.192.in-addr.arpa",
    "171.0.0.192.in-addr.arpa",
    "168.192.in-addr.arpa",
    "8.e.f.ip6.arpa",
    "9.e.f.ip6.arpa",
    "a.e.f.ip6.arpa",
    "b.e.f.ip6.arpa"
  ];
  for (const hostname of additionalIanaSpecialUseHostnames) {
    assert.throws(
      () => service.normalizeHostname(hostname),
      error => error.message === "DNS_SPECIAL_USE_DOMAIN",
      "IANA special-use namespaces must not be disclosed to the public DNS provider: " + hostname
    );
  }

  for (const suffix of ianaReverseDnsSpecialUseSuffixes) {
    for (const hostname of [suffix, "host." + suffix]) {
      assert.throws(
        () => service.normalizeHostname(hostname),
        error => error.message === "DNS_SPECIAL_USE_DOMAIN",
        "IANA reverse-DNS special-use namespaces and their subdomains must be blocked: " + hostname
      );
    }
  }

  for (const exampleName of ["www.example", "example.com", "docs.example.com", "example.net", "example.org"]) {
    assert.equal(
      service.normalizeHostname(exampleName),
      exampleName,
      "RFC 6761 requires example names to be handled as ordinary DNS names by applications."
    );
  }

  for (const hostname of [
    "cloudflare.com.localhost.attacker.net",
    "notcloudflare.com",
    "cloudflare.com.attacker.net"
  ]) {
    assert.equal(
      service.normalizeHostname(hostname),
      hostname,
      "Special-use suffix matching must not reject unrelated public hostnames."
    );
  }

  let specialUseNetworkCalls = 0;
  await assert.rejects(
    service.lookup("printer.local", {
      types: ["A"],
      fetchImpl: async () => {
        specialUseNetworkCalls += 1;
        throw new Error("SPECIAL_USE_QUERY_MUST_NOT_BE_SENT");
      }
    }),
    error => error.message === "DNS_SPECIAL_USE_DOMAIN"
  );
  assert.equal(
    specialUseNetworkCalls,
    0,
    "The external DNS transport must not be called for special-use names."
  );

  assert.throws(
    () => service.normalizeHostname(null),
    error => error.message === "INVALID_INPUT_TYPE"
  );

  assert.throws(
    () => service.parseResponse({
      Status: 0,
      Question: [{ name: "attacker.example.", type: 1 }],
      Answer: []
    }, "A", "cloudflare.com"),
    error => error.message === "DNS_QUESTION_MISMATCH"
  );
  assert.throws(
    () => service.parseResponse({
      Status: 0,
      Question: "invalid",
      Answer: []
    }, "A", "cloudflare.com"),
    error => error.message === "DNS_QUESTION_SECTION_INVALID"
  );

  const parsed = service.parseResponse({
    Status: 0,
    Question: [{ name: "cloudflare.com.", type: 1 }],
    AD: true,
    RA: true,
    Answer: [
      { name: "cloudflare.com.", type: 1, TTL: 300, data: "192.0.2.10" },
      { name: "cloudflare.com.", type: 1, TTL: 300, data: "192.0.2.11" }
    ]
  }, "A", "cloudflare.com");

  assert.equal(parsed.statusName, "NOERROR");
  assert.equal(parsed.authenticatedData, true);
  assert.equal(parsed.recursionAvailable, true);
  assert.equal(parsed.records.length, 2);
  assert.equal(parsed.records[0].type, "A");
  assert.equal(parsed.records[0].data, "192.0.2.10");
  assert.equal(Object.isFrozen(parsed), true);
  assert.equal(Object.isFrozen(parsed.records), true);
  assert.equal(Object.isFrozen(parsed.records[0]), true);

  // RFC 4592 permits an asterisk label as a literal DNS label. Signed
  // zones can expose wildcard-owned NSEC records in the Authority section.
  const wildcardAuthorityResponse = service.parseResponse({
    Status: 3,
    Question: [{ name: "cloudflare.com.", type: 1 }],
    Authority: [{
      name: "*.cloudflare.com.",
      type: 47,
      TTL: 300,
      data: "a.cloudflare.com. A NS SOA MX TXT AAAA RRSIG NSEC DNSKEY"
    }]
  }, "A", "cloudflare.com");
  assert.equal(wildcardAuthorityResponse.authorityRecords.length, 1);
  assert.equal(
    wildcardAuthorityResponse.authorityRecords[0].name,
    "*.cloudflare.com"
  );

  // RFC 4034 §3.1.3: RRSIG Labels excludes both the root label and
  // the leftmost asterisk label. *.cloudflare.com therefore has Labels=2,
  // not 3. The parser must reject a count that includes the wildcard label.
  const validWildcardRrsig = service.parseResponse({
    Status: 3,
    Question: [{ name: "cloudflare.com.", type: 1 }],
    Authority: [{
      name: "*.cloudflare.com.",
      type: 46,
      TTL: 300,
      data: "A 13 2 300 20300101000000 20260101000000 12345 cloudflare.com. QUJD"
    }]
  }, "A", "cloudflare.com");
  assert.equal(validWildcardRrsig.authorityRecords[0].type, "RRSIG");

  assert.throws(
    () => service.parseResponse({
      Status: 3,
      Question: [{ name: "cloudflare.com.", type: 1 }],
      Authority: [{
        name: "*.cloudflare.com.",
        type: 46,
        TTL: 300,
        data: "A 13 3 300 20300101000000 20260101000000 12345 cloudflare.com. QUJD"
      }]
    }, "A", "cloudflare.com"),
    error => error.message === "DNS_RRSIG_DATA_INVALID",
    "RRSIG Labels must exclude the wildcard owner label."
  );

  // A wildcard name in RDATA is a literal target; it is not expanded by
  // the response parser (RFC 4592, Section 2.3).
  const wildcardCnameTargetResponse = service.parseResponse({
    Status: 0,
    Question: [{ name: "cloudflare.com.", type: 1 }],
    Answer: [{
      name: "cloudflare.com.",
      type: 5,
      TTL: 60,
      data: "*.target.example."
    }]
  }, "A", "cloudflare.com");
  assert.equal(
    wildcardCnameTargetResponse.cnameFollowUp.target,
    "*.target.example"
  );
  assert.equal(
    wildcardCnameTargetResponse.outcome,
    "cname-follow-up-required"
  );

  // Only the complete asterisk label is accepted; arbitrary embedded or
  // repeated asterisks remain outside the supported hostname-label grammar.
  for (const invalidOwner of ["**.cloudflare.com.", "the*.cloudflare.com."]) {
    assert.throws(
      () => service.parseResponse({
        Status: 0,
        Question: [{ name: "cloudflare.com.", type: 1 }],
        Authority: [{
          name: invalidOwner,
          type: 47,
          TTL: 300,
          data: "a.cloudflare.com. A NS SOA"
        }]
      }, "A", "cloudflare.com"),
      error => error.message === "DNS_AUTHORITY_RECORD_INVALID"
    );
  }

  assert.equal(parsed.resolverAuthenticatedData, true);
  assert.equal(parsed.dnssecRecordsRequested, false);
  assert.equal(parsed.dnssecValidation, "not-performed");
  assert.throws(
    () => service.parseResponse({
      Status: 0,
      Question: [{ name: "cloudflare.com.", type: 1 }],
      Answer: []
    }, "A", "cloudflare.com", "true"),
    error => error.message === "DNS_DNSSEC_REQUEST_FLAG_INVALID"
  );

  assert.throws(
    () => service.parseResponse({
      Status: 0,
      Question: [{ name: "cloudflare.com.", type: 1 }],
      Answer: [
        { name: "cloudflare.com.", type: 1, TTL: 300, data: "192.0.2.20" },
        { name: "cloudflare.com.", type: 1, TTL: 60, data: "192.0.2.21" }
      ]
    }, "A", "cloudflare.com"),
    error => error.message === "DNS_RRSET_TTL_MISMATCH",
    "All records in the same RRset must have the same TTL."
  );

  assert.throws(
    () => service.parseResponse({
      Status: 0,
      Question: [{ name: "cloudflare.com.", type: 1 }],
      Answer: [
        { name: "cloudflare.com.", type: 46, TTL: 300, data: "a 13 2 300 1795991714 1795811714 34505 cloudflare.com. QUJD" },
        { name: "cloudflare.com.", type: 46, TTL: 120, data: "a 13 2 300 1795991714 1795811714 34505 cloudflare.com. QUJD" }
      ]
    }, "A", "cloudflare.com"),
    error => error.message === "DNS_RR_DUPLICATE",
    "The same RRSIG RDATA must not be repeated merely with a different TTL."
  );

  const svcbTypeAliasResponse = service.parseResponse({
    Status: 0,
    Question: [{ name: "cloudflare.com.", type: 1 }],
    Answer: [
      { name: "cloudflare.com.", type: 46, TTL: 300, data: "SVCB 13 2 300 20300101000000 20260101000000 12345 cloudflare.com. QUJD" },
      { name: "cloudflare.com.", type: 46, TTL: 120, data: "TYPE64 13 2 300 20300101000000 20260101000000 12345 cloudflare.com. REVG" }
    ]
  }, "A", "cloudflare.com");
  assert.deepEqual(
    Array.from(svcbTypeAliasResponse.dnssecRecords, record => record.rrsigTypeCovered.code),
    [64, 64]
  );
  assert.deepEqual(
    Array.from(svcbTypeAliasResponse.dnssecRecords, record => record.ttl),
    [300, 120],
    "Resolver-observed RRSIG TTLs must be preserved rather than treated as an equality contract."
  );

  assert.throws(
    () => service.parseResponse({
      Status: 0,
      Question: [{ name: "cloudflare.com.", type: 1 }],
      Answer: [{
        name: "cloudflare.com.",
        type: 46,
        TTL: 300,
        data: "NOT-REGISTERED 13 2 300 20300101000000 20260101000000 12345 cloudflare.com. QUJD"
      }]
    }, "A", "cloudflare.com"),
    error => error.message === "DNS_RRSIG_DATA_INVALID",
    "Unregistered mnemonic text must not be accepted as a Type Covered value."
  );

  // Registered RR types must resolve consistently from RFC 3597 TYPE<number>
  // notation in both NSEC and NSEC3 type bitmaps. Query support remains limited
  // to SUPPORTED_TYPES; this is a presentation/contract registry, not a query expansion.
  const assignedTypeBitmapResponse = service.parseResponse({
    Status: 0,
    Question: [{ name: "cloudflare.com.", type: 1 }],
    Answer: [
      { name: "cloudflare.com.", type: 1, TTL: 300, data: "192.0.2.10" }
    ],
    Authority: [
      {
        name: "cloudflare.com.",
        type: 47,
        TTL: 300,
        data: "a.cloudflare.com. TYPE52 TYPE53 TYPE55 TYPE56 TYPE57 TYPE58 TYPE61 TYPE62 TYPE63 TYPE64 TYPE65 TYPE66 TYPE67 TYPE68 TYPE69 TYPE70 TYPE99 TYPE100 TYPE101 TYPE102 TYPE103 TYPE104 TYPE105 TYPE106 TYPE107 TYPE108 TYPE109 TYPE128 TYPE256 TYPE258 TYPE259 TYPE260 TYPE261 TYPE262 TYPE263 TYPE264"
      },
      {
        name: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA.cloudflare.com.",
        type: 50,
        TTL: 300,
        data: "1 0 0 - BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB TYPE52 TYPE53 TYPE55 TYPE56 TYPE57 TYPE58 TYPE61 TYPE62 TYPE63 TYPE64 TYPE65 TYPE66 TYPE67 TYPE68 TYPE69 TYPE70 TYPE99 TYPE100 TYPE101 TYPE102 TYPE103 TYPE104 TYPE105 TYPE106 TYPE107 TYPE108 TYPE109 TYPE128 TYPE256 TYPE258 TYPE259 TYPE260 TYPE261 TYPE262 TYPE263 TYPE264"
      }
    ]
  }, "A", "cloudflare.com");
  const expectedAssignedTypeBitmap = [
    "TLSA", "SMIMEA", "HIP", "NINFO", "RKEY", "TALINK",
    "OPENPGPKEY", "CSYNC", "ZONEMD", "SVCB", "HTTPS", "DSYNC",
    "HHIT", "BRID", "UNECE", "ISO", "SPF", "UINFO", "UID", "GID",
    "UNSPEC", "NID", "L32", "L64", "LP", "EUI48", "EUI64", "NXNAME",
    "URI", "AVC", "DOA", "AMTRELAY", "RESINFO", "WALLET", "CLA", "IPN"
  ];
  assert.deepEqual(
    Array.from(assignedTypeBitmapResponse.authorityRecords.find(record => record.type === "NSEC").nsec.types),
    expectedAssignedTypeBitmap
  );
  assert.deepEqual(
    Array.from(assignedTypeBitmapResponse.authorityRecords.find(record => record.type === "NSEC3").nsec3.types),
    expectedAssignedTypeBitmap
  );
  assert.deepEqual(
    Array.from(service.supportedTypes),
    ["A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "CAA", "DS", "DNSKEY"],
    "Adding RR presentation names must not silently expand query support."
  );

  // DNS type bitmap names must be registered mnemonics. The generic
  // TYPE<number> representation remains valid for unknown/unassigned types.
  const legacyAndTemporaryTypeResponse = service.parseResponse({
    Status: 0,
    Question: [{ name: "cloudflare.com.", type: 1 }],
    Answer: [{ name: "cloudflare.com.", type: 1, TTL: 300, data: "192.0.2.10" }],
    Authority: [
      {
        name: "cloudflare.com.",
        type: 47,
        TTL: 300,
        data: "a.cloudflare.com. MD MF NSAP NSAP-PTR DELEGPARAM DLV DELEG"
      },
      {
        name: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA.cloudflare.com.",
        type: 50,
        TTL: 300,
        data: "1 0 0 - BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB MD MF NSAP NSAP-PTR DELEGPARAM DLV DELEG"
      }
    ]
  }, "A", "cloudflare.com");
  const expectedSpecialNames = [
    "MD", "MF", "NSAP", "NSAP-PTR", "DELEGPARAM", "DLV", "DELEG"
  ];
  assert.deepEqual(
    Array.from(legacyAndTemporaryTypeResponse.authorityRecords.find(record => record.type === "NSEC").nsec.types),
    expectedSpecialNames
  );
  assert.deepEqual(
    Array.from(legacyAndTemporaryTypeResponse.authorityRecords.find(record => record.type === "NSEC3").nsec3.types),
    expectedSpecialNames
  );

  const genericUnknownTypeResponse = service.parseResponse({
    Status: 0,
    Question: [{ name: "cloudflare.com.", type: 1 }],
    Answer: [{ name: "cloudflare.com.", type: 1, TTL: 300, data: "192.0.2.10" }],
    Authority: [{
      name: "cloudflare.com.",
      type: 47,
      TTL: 300,
      data: "a.cloudflare.com. TYPE71 TYPE265 TYPE65280"
    }]
  }, "A", "cloudflare.com");
  assert.deepEqual(
    Array.from(genericUnknownTypeResponse.authorityRecords[0].nsec.types),
    ["TYPE71", "TYPE265", "TYPE65280"]
  );

  for (const invalidMnemonic of ["NOTREGISTERED", "FAKE-TYPE", "SVCB-UNKNOWN"]) {
    assert.throws(
      () => service.parseResponse({
        Status: 0,
        Question: [{ name: "cloudflare.com.", type: 1 }],
        Answer: [{ name: "cloudflare.com.", type: 1, TTL: 300, data: "192.0.2.10" }],
        Authority: [{
          name: "cloudflare.com.",
          type: 47,
          TTL: 300,
          data: "a.cloudflare.com. " + invalidMnemonic
        }]
      }, "A", "cloudflare.com"),
      error => error.message === "DNS_NSEC_RDATA_INVALID",
      "Unregistered RR mnemonics must not be accepted: " + invalidMnemonic
    );
  }

  assert.equal(
    legacyAndTemporaryTypeResponse.authorityRecords.find(record => record.type === "NSEC").type,
    "NSEC"
  );
  assert.equal(
    legacyAndTemporaryTypeResponse.authorityRecords.find(record => record.type === "NSEC3").type,
    "NSEC3"
  );

  const liveGoogleAResponse = service.parseResponse({
    Status: 0,
    TC: false,
    RD: true,
    RA: true,
    AD: true,
    CD: false,
    Question: [{ name: "cloudflare.com.", type: 1 }],
    Answer: [
      { name: "cloudflare.com.", type: 1, TTL: 300, data: "104.16.133.229" },
      { name: "cloudflare.com.", type: 1, TTL: 300, data: "104.16.132.229" },
      {
        name: "cloudflare.com.",
        type: 46,
        TTL: 300,
        data: "a 13 2 300 1796169500 1795989500 34505 cloudflare.com. sXUpjWGd9NmR1PYc/ddqceLQLZVTAHBR8Qj1QznjWL4k7nnMwM7Y4jpJuHXxNxPeLJrjZynhAjNiSD9Ejpl8Ug=="
      }
    ]
  }, "A", "cloudflare.com");
  assert.equal(liveGoogleAResponse.outcome, "answer");
  assert.equal(liveGoogleAResponse.records.length, 2);
  assert.equal(liveGoogleAResponse.dnssecRecords.length, 1);
  assert.equal(liveGoogleAResponse.resolverAuthenticatedData, true);

  const decrementedResolverTtlResponse = service.parseResponse({
    Status: 0,
    Question: [{ name: "cloudflare.com.", type: 1 }],
    Answer: [
      { name: "cloudflare.com.", type: 1, TTL: 120, data: "192.0.2.44" },
      { name: "cloudflare.com.", type: 1, TTL: 120, data: "192.0.2.3" },
      {
        name: "cloudflare.com.", type: 46, TTL: 120,
        data: "A 13 2 3600 20300101000000 20260101000000 12345 cloudflare.com. QUJD"
      },
      {
        name: "cloudflare.com.", type: 46, TTL: 120,
        data: "A 13 2 3600 20300101000000 20260101000000 12346 cloudflare.com. REVG"
      },
      {
        name: "cloudflare.com.", type: 46, TTL: 60,
        data: "AAAA 13 2 1800 20300101000000 20260101000000 12347 cloudflare.com. R0hJ"
      }
    ]
  }, "A", "cloudflare.com");

  assert.equal(decrementedResolverTtlResponse.classCode, 1);
  const observedA = decrementedResolverTtlResponse.records[0];
  const observedRrsigs = decrementedResolverTtlResponse.dnssecRecords.filter(
    record => record.type === "RRSIG" &&
      record.rrsigTypeCovered.code === 1
  );
  assert.equal(observedA.ttl, 120, "record.ttl remains the resolver-observed TTL");
  assert.equal(observedRrsigs.length, 2);
  assert.equal(observedRrsigs[0].rrsigTypeCovered.originalTTL, 3600);
  assert.equal(observedRrsigs[0].rrsigTypeCovered.labels, 2);

  const canonicalizedFromResponse =
    rrsetCanonicalization.canonicalizeARecordSetFromParsedResponse(
      decrementedResolverTtlResponse,
      "cloudflare.com"
    );
  assert.equal(canonicalizedFromResponse.resolverTTL, 120);
  assert.equal(canonicalizedFromResponse.originalTTL, 3600);
  assert.equal(canonicalizedFromResponse.coveringRrsigCount, 2);
  assert.equal(canonicalizedFromResponse.canonicalRecords.length, 2);
  assert.equal(canonicalizedFromResponse.cryptographicallyValidated, false);

  const canonicalOwnerWire = rrsetCanonicalization.canonicalWireName(
    canonicalizedFromResponse.ownerName
  );
  assert.deepEqual(
    Array.from(canonicalizedFromResponse.canonicalRecords[0].slice(
      canonicalOwnerWire.length + 4,
      canonicalOwnerWire.length + 8
    )),
    [0, 0, 14, 16]
  );
  assert.deepEqual(
    Array.from(canonicalizedFromResponse.canonicalRecords[0].slice(-4)),
    [192, 0, 2, 3]
  );

  const wildcardExpandedResponse = service.parseResponse({
    Status: 0,
    Question: [{ name: "host.cloudflare.com.", type: 1 }],
    Answer: [
      { name: "host.cloudflare.com.", type: 1, TTL: 60, data: "192.0.2.50" },
      {
        name: "host.cloudflare.com.",
        type: 46,
        TTL: 60,
        data: "A 13 2 300 20300101000000 20260101000000 12345 cloudflare.com. QUJD"
      }
    ]
  }, "A", "host.cloudflare.com");

  const wildcardExpandedCanonical =
    rrsetCanonicalization.canonicalizeARecordSetFromParsedResponse(
      wildcardExpandedResponse,
      "host.cloudflare.com"
    );
  assert.equal(wildcardExpandedCanonical.ownerName, "*.cloudflare.com.");
  

  const conflictingAnswerOriginalTtls = {
    Status: 0,
    Question: [{ name: "cloudflare.com.", type: 1 }],
    Answer: [
      { name: "cloudflare.com.", type: 1, TTL: 120, data: "192.0.2.44" },
      {
        name: "cloudflare.com.", type: 46, TTL: 120,
        data: "A 13 2 3600 20300101000000 20260101000000 12345 cloudflare.com. QUJD"
      },
      {
        name: "cloudflare.com.", type: 46, TTL: 120,
        data: "A 13 2 7200 20300101000000 20260101000000 12346 cloudflare.com. REVG"
      }
    ]
  };
  assert.throws(
    () => service.parseResponse(conflictingAnswerOriginalTtls, "A", "cloudflare.com"),
    error => error.message === "DNS_RRSIG_ORIGINAL_TTL_MISMATCH",
    "Conflicting Original TTL values for one covered RRset must fail closed"
  );

  const conflictingAuthorityOriginalTtls = {
    Status: 3,
    Question: [{ name: "cloudflare.com.", type: 1 }],
    Authority: [
      {
        name: "cloudflare.com.", type: 46, TTL: 120,
        data: "A 13 2 3600 20300101000000 20260101000000 12345 cloudflare.com. QUJD"
      },
      {
        name: "cloudflare.com.", type: 46, TTL: 120,
        data: "A 13 2 7200 20300101000000 20260101000000 12346 cloudflare.com. REVG"
      }
    ]
  };
  assert.throws(
    () => service.parseResponse(conflictingAuthorityOriginalTtls, "A", "cloudflare.com"),
    error => error.message === "DNS_AUTHORITY_RRSIG_ORIGINAL_TTL_MISMATCH",
    "Conflicting Authority Original TTL values for one covered RRset must fail closed"
  );

  const authorityRrsigMetadata = service.parseResponse({
    Status: 3,
    Question: [{ name: "cloudflare.com.", type: 1 }],
    Authority: [{
      name: "cloudflare.com.",
      type: 46,
      TTL: 120,
      data: "A 13 2 3600 20300101000000 20260101000000 12345 cloudflare.com. QUJD"
    }]
  }, "A", "cloudflare.com");
  assert.equal(
    authorityRrsigMetadata.authorityRecords[0].rrsigTypeCovered.originalTTL,
    3600,
    "Authority RRSIG metadata must preserve Original TTL too"
  );

  // The root zone can sign a DS RRset at a TLD delegation even when the
  // RRSIG is returned in Authority rather than Answer.
  const rootSignerAuthorityResponse = service.parseResponse({
    Status: 0,
    Question: [{ name: "com.", type: 43 }],
    Authority: [{
      name: "com.",
      type: 46,
      TTL: 3600,
      data: "DS 13 1 3600 20300101000000 20260101000000 12345 . QUJD"
    }]
  }, "DS", "com");
  assert.equal(rootSignerAuthorityResponse.authorityRecords.length, 1);
  assert.equal(rootSignerAuthorityResponse.authorityRecords[0].type, "RRSIG");
  assert.equal(rootSignerAuthorityResponse.authorityRecords[0].rrsigTypeCovered.code, 43);
  assert.equal(rootSignerAuthorityResponse.authorityRecords[0].rrsigTypeCovered.labels, 1);
  assert.equal(rootSignerAuthorityResponse.authorityRecords[0].rrsigTypeCovered.originalTTL, 3600);

  const parentZoneSignerResponse = service.parseResponse({
    Status: 0,
    Question: [{ name: "www.cloudflare.com.", type: 1 }],
    Answer: [{
      name: "www.cloudflare.com.",
      type: 46,
      TTL: 300,
      data: "A 13 3 300 1796169500 1795989500 34505 cloudflare.com. QUJD"
    }]
  }, "A", "www.cloudflare.com");
  assert.equal(parentZoneSignerResponse.dnssecRecords.length, 1);

  // RFC 4034: the root zone is a valid signer for a DS RRset at a TLD
  // delegation. The root presentation name must not be normalized as empty.
  const rootZoneSignerDsResponse = service.parseResponse({
    Status: 0,
    Question: [{ name: "com.", type: 43 }],
    Answer: [
      {
        name: "com.",
        type: 43,
        TTL: 3600,
        data: "12345 13 2 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
      },
      {
        name: "com.",
        type: 46,
        TTL: 3600,
        data: "DS 13 1 3600 20300101000000 20260101000000 12345 . QUJD"
      }
    ]
  }, "DS", "com");
  assert.equal(rootZoneSignerDsResponse.records.length, 1);
  assert.equal(rootZoneSignerDsResponse.records[0].type, "DS");
  assert.equal(rootZoneSignerDsResponse.dnssecRecords.length, 1);
  assert.equal(rootZoneSignerDsResponse.dnssecRecords[0].rrsigTypeCovered.code, 43);
  assert.equal(rootZoneSignerDsResponse.dnssecRecords[0].rrsigTypeCovered.originalTTL, 3600);

  const mnemonicAlgorithmRrsig = service.parseResponse({
    Status: 0,
    Question: [{ name: "cloudflare.com.", type: 1 }],
    Answer: [{
      name: "cloudflare.com.",
      type: 46,
      TTL: 300,
      data: "A ECDSAP256SHA256 2 300 20300101000000 20260101000000 12345 cloudflare.com. QUJD"
    }]
  }, "A", "cloudflare.com");
  assert.equal(mnemonicAlgorithmRrsig.dnssecRecords[0].type, "RRSIG");

  for (const malformedRrsig of [
    "A 256 2 300 20300101000000 20260101000000 12345 cloudflare.com. QUJD",
    "A 13 3 300 20300101000000 20260101000000 12345 cloudflare.com. QUJD",
    "A 13 2 2147483648 20300101000000 20260101000000 12345 cloudflare.com. QUJD",
    "A 13 2 4294967296 20300101000000 20260101000000 12345 cloudflare.com. QUJD",
    "A 13 2 300 20260230000000 20260101000000 12345 cloudflare.com. QUJD",
    "A 13 2 300 20300101000000 20260101000000 65536 cloudflare.com. QUJD",
    "A 13 2 300 20300101000000 20260101000000 12345 bad..signer. QUJD",
    "A 13 2 300 20300101000000 20260101000000 12345 attacker.net. QUJD",
    "A 13 2 300 20300101000000 20260101000000 12345 cloudflare.com. not-base64!"
  ]) {
    assert.throws(
      () => service.parseResponse({
        Status: 0,
        Question: [{ name: "cloudflare.com.", type: 1 }],
        Answer: [{ name: "cloudflare.com.", type: 46, TTL: 300, data: malformedRrsig }]
      }, "A", "cloudflare.com"),
      error => error.message === "DNS_RRSIG_DATA_INVALID",
      "Malformed RRSIG fields must not be surfaced as DNSSEC metadata."
    );
  }

  const registeredTypeCoveredCases = [
    ["DELEGPARAM", 54],
    ["NXNAME", 128],
    ["UNECE", 69],
    ["ISO", 70],
    ["DELEG", 61440]
  ];
  for (const [mnemonic, code] of registeredTypeCoveredCases) {
    const accepted = service.parseResponse({
      Status: 0,
      Question: [{ name: "cloudflare.com.", type: 1 }],
      Answer: [{
        name: "cloudflare.com.",
        type: 46,
        TTL: 300,
        data: mnemonic + " 13 2 300 20300101000000 20260101000000 12345 cloudflare.com. QUJD"
      }]
    }, "A", "cloudflare.com");
    assert.equal(
      accepted.dnssecRecords[0].type,
      "RRSIG",
      "IANA-registered Type Covered mnemonic must be accepted: " + mnemonic
    );

    const parsedTypeAlias = service.parseResponse({
      Status: 0,
      Question: [{ name: "cloudflare.com.", type: 1 }],
      Answer: [
        {
          name: "cloudflare.com.",
          type: 46,
          TTL: 300,
          data: mnemonic + " 13 2 300 20300101000000 20260101000000 12345 cloudflare.com. QUJD"
        },
        {
          name: "cloudflare.com.",
          type: 46,
          TTL: 120,
          data: "TYPE" + code + " 13 2 300 20300101000000 20260101000000 12345 cloudflare.com. REVG"
        }
      ]
    }, "A", "cloudflare.com");
    assert.deepEqual(
      Array.from(parsedTypeAlias.dnssecRecords, record => record.rrsigTypeCovered.code),
      [code, code],
      "Registered mnemonics and their TYPE<number> forms must map to the same code: " + mnemonic
    );
    assert.deepEqual(
      Array.from(parsedTypeAlias.dnssecRecords, record => record.ttl),
      [300, 120],
      "Resolver-observed TTLs must remain independent for equivalent Type Covered aliases."
    );
  }

  const allocatedDelegTypeCovered = service.parseResponse({
    Status: 0,
    Question: [{ name: "cloudflare.com.", type: 1 }],
    Answer: [{
      name: "cloudflare.com.",
      type: 46,
      TTL: 300,
      data: "TYPE61440 13 2 300 20300101000000 20260101000000 12345 cloudflare.com. QUJD"
    }]
  }, "A", "cloudflare.com");
  assert.equal(
    allocatedDelegTypeCovered.dnssecRecords[0].type,
    "RRSIG",
    "IANA's currently allocated DELEG code 61440 must remain valid in generic TYPE notation."
  );

  const unassignedTypeCovered = service.parseResponse({
    Status: 0,
    Question: [{ name: "cloudflare.com.", type: 1 }],
    Answer: [{
      name: "cloudflare.com.",
      type: 46,
      TTL: 300,
      data: "TYPE71 13 2 300 20300101000000 20260101000000 12345 cloudflare.com. QUJD"
    }]
  }, "A", "cloudflare.com");
  assert.equal(
    unassignedTypeCovered.dnssecRecords[0].type,
    "RRSIG",
    "Unassigned Type Covered values remain representable using RFC 3597 TYPE notation."
  );

  for (const nonCoverableType of ["OPT", "TYPE41", "RRSIG", "TYPE46"]) {
    assert.throws(
      () => service.parseResponse({
        Status: 0,
        Question: [{ name: "cloudflare.com.", type: 1 }],
        Answer: [{
          name: "cloudflare.com.",
          type: 46,
          TTL: 300,
          data: nonCoverableType + " 13 2 300 20300101000000 20260101000000 12345 cloudflare.com. QUJD"
        }]
      }, "A", "cloudflare.com"),
      error => error.message === "DNS_RRSIG_DATA_INVALID",
      "Non-coverable RR types must not be accepted as signable RRsets: " + nonCoverableType
    );
  }

  // IANA currently assigns DELEG=61440; 61441-65279 are unassigned,
  // 65280-65534 are private-use, and 65535 is reserved.
  for (const nonCoverableType of ["TYPE0", "TYPE249", "TYPE250", "TYPE251", "TYPE252", "TYPE253", "TYPE254", "TYPE255", "TYPE61441", "TYPE65279", "TYPE65535"]) {
    assert.throws(
      () => service.parseResponse({
        Status: 0,
        Question: [{ name: "cloudflare.com.", type: 1 }],
        Answer: [{
          name: "cloudflare.com.",
          type: 46,
          TTL: 300,
          data: nonCoverableType + " 13 2 300 20300101000000 20260101000000 12345 cloudflare.com. QUJD"
        }]
      }, "A", "cloudflare.com"),
      error => error.message === "DNS_RRSIG_DATA_INVALID",
      "Reserved and transaction meta RR types must not be accepted as covered data RRsets: " + nonCoverableType
    );
  }

  for (const privateType of ["TYPE65280", "TYPE65534"]) {
    const privateTypeCovered = service.parseResponse({
      Status: 0,
      Question: [{ name: "cloudflare.com.", type: 1 }],
      Answer: [{
        name: "cloudflare.com.",
        type: 46,
        TTL: 300,
        data: privateType + " 13 2 300 20300101000000 20260101000000 12345 cloudflare.com. QUJD"
      }]
    }, "A", "cloudflare.com");
    assert.equal(
      privateTypeCovered.dnssecRecords[0].type,
      "RRSIG",
      "RFC 6895 private-use RRTYPE values must remain representable: " + privateType
    );
  }

  const rrsigTtlVariation = service.parseResponse({
    Status: 0,
    Question: [{ name: "cloudflare.com.", type: 1 }],
    Answer: [
      { name: "cloudflare.com.", type: 1, TTL: 300, data: "192.0.2.24" },
      { name: "cloudflare.com.", type: 46, TTL: 300, data: "a 13 2 300 1795991714 1795811714 34505 cloudflare.com. QUJD REVG" },
      { name: "cloudflare.com.", type: 46, TTL: 120, data: "aaaa 13 2 120 1795991714 1795811714 34505 cloudflare.com. REVG" }
    ]
  }, "A", "cloudflare.com");
  assert.equal(rrsigTtlVariation.records.length, 1);
  assert.equal(
    rrsigTtlVariation.dnssecRecords.length,
    2,
    "RRSIGs covering different RRset types at one owner may have different TTLs."
  );

  const differingResolverTtls = service.parseResponse({
    Status: 0,
    Question: [{ name: "cloudflare.com.", type: 1 }],
    Answer: [
      { name: "cloudflare.com.", type: 46, TTL: 120, data: "a 13 2 300 1795991714 1795811714 34505 cloudflare.com. QUJD" },
      { name: "cloudflare.com.", type: 1, TTL: 300, data: "192.0.2.25" }
    ]
  }, "A", "cloudflare.com");
  assert.equal(differingResolverTtls.records[0].ttl, 300);
  assert.equal(differingResolverTtls.dnssecRecords[0].ttl, 120);
  assert.equal(differingResolverTtls.dnssecRecords[0].rrsigTypeCovered.originalTTL, 300);

  assert.throws(
    () => service.parseResponse({
      Status: 0,
      Question: [{ name: "cloudflare.com.", type: 1 }],
      Answer: [{ name: "cloudflare.com.", type: 46, TTL: 300, data: "A 8 2" }]
    }, "A", "cloudflare.com"),
    error => error.message === "DNS_RRSIG_DATA_INVALID",
    "Malformed RRSIG presentation data must be rejected."
  );

  assert.throws(
    () => service.parseResponse({
      Status: 0,
      Question: [{ name: "cloudflare.com.", type: 1 }],
      Answer: [
        { name: "cloudflare.com.", type: 1, TTL: 300, data: "192.0.2.22" },
        { name: "cloudflare.com.", type: 1, TTL: 300, data: "192.0.2.22" }
      ]
    }, "A", "cloudflare.com"),
    error => error.message === "DNS_RR_DUPLICATE",
    "Duplicate resource records must not be published as distinct answers."
  );

  const underscoreCname = service.parseResponse({
    Status: 0,
    Question: [{ name: "alias.cloudflare.com.", type: 1 }],
    Answer: [
      { name: "alias.cloudflare.com.", type: 5, TTL: 60, data: "_service.example.net." },
      { name: "_service.example.net.", type: 1, TTL: 60, data: "192.0.2.23" }
    ]
  }, "A", "alias.cloudflare.com");
  assert.equal(
    underscoreCname.records.length,
    2,
    "CNAME RDATA names may contain valid DNS labels that are not host labels, including underscore labels."
  );

  const supplementalDnssecTypes = [
    [24, "SIG"], [25, "KEY"], [30, "NXT"], [43, "DS"],
    [46, "RRSIG"], [47, "NSEC"], [48, "DNSKEY"], [50, "NSEC3"],
    [51, "NSEC3PARAM"], [59, "CDS"], [60, "CDNSKEY"],
    [32768, "TA"], [32769, "DLV"]
  ];
  const responseWithSupplementalDnssec = service.parseResponse({
    Status: 0,
    Question: [{ name: "cloudflare.com.", type: 1 }],
    Answer: supplementalDnssecTypes.map(([type]) => ({
      name: "cloudflare.com.",
      type,
      TTL: 300,
      data: type === 46
        ? "A 8 2 300 20300101000000 20260101000000 12345 cloudflare.com. QUJD"
        : "bounded opaque DNSSEC data"
    }))
  }, "A", "cloudflare.com");
  assert.equal(
    responseWithSupplementalDnssec.outcome,
    "no-data-candidate",
    "DNSSEC extras must not be misclassified as A answers."
  );
  assert.equal(responseWithSupplementalDnssec.records.length, 0);
  assert.equal(responseWithSupplementalDnssec.dnssecRecords.length, 13);
  assert.equal(
    JSON.stringify(responseWithSupplementalDnssec.dnssecRecords.map(record => record.type)),
    JSON.stringify(supplementalDnssecTypes.map(([, name]) => name)),
    "DNSSEC type metadata must preserve the resolver's record order."
  );
  assert.match(
    service.format({
      hostname: "cloudflare.com",
      records: [],
      results: [responseWithSupplementalDnssec],
      resolverErrors: [],
      negativeAnswers: [],
      noDataCandidates: [responseWithSupplementalDnssec],
      cnameFollowUps: [],
      dnssecRecords: responseWithSupplementalDnssec.dnssecRecords,
      complete: true
    }),
    /DNSSEC supplemental records \(unverified\): 13/
  );

  const validAAAAResponse = service.parseResponse({
    Status: 0,
    Question: [{ name: "cloudflare.com.", type: 28 }],
    Answer: [
      { name: "cloudflare.com.", type: 28, TTL: 60, data: "2001:db8::1" },
      { name: "cloudflare.com.", type: 28, TTL: 60, data: "::ffff:192.0.2.1" },
      { name: "cloudflare.com.", type: 28, TTL: 60, data: "2001:DB8:0:0:0:0:0:2" }
    ]
  }, "AAAA", "cloudflare.com");
  assert.equal(validAAAAResponse.outcome, "answer");
  assert.equal(validAAAAResponse.records.length, 3);

  for (const invalidAddress of [
    "256.0.0.1",
    "192.0.2",
    "192.0.2.1.5",
    "192.00.2.1",
    "192.0.2.1garbage",
    "999.999.999.999"
  ]) {
    assert.throws(
      () => service.parseResponse({
        Status: 0,
        Question: [{ name: "cloudflare.com.", type: 1 }],
        Answer: [{ name: "cloudflare.com.", type: 1, TTL: 60, data: invalidAddress }]
      }, "A", "cloudflare.com"),
      error => error.message === "DNS_RECORD_RDATA_INVALID",
      "Malformed A RDATA must be rejected rather than exposed as an address: " + invalidAddress
    );
  }

  for (const invalidAddress of [
    "2001:db8::g",
    "1:2:3",
    "192.0.2.1",
    "2001:db8::1%eth0",
    "[2001:db8::1]"
  ]) {
    assert.throws(
      () => service.parseResponse({
        Status: 0,
        Question: [{ name: "cloudflare.com.", type: 28 }],
        Answer: [{ name: "cloudflare.com.", type: 28, TTL: 60, data: invalidAddress }]
      }, "AAAA", "cloudflare.com"),
      error => error.message === "DNS_RECORD_RDATA_INVALID",
      "Malformed AAAA RDATA must be rejected rather than exposed as an address: " + invalidAddress
    );
  }

  const cnameChainResponse = service.parseResponse({
    Status: 0,
    Question: [{ name: "www.cloudflare.com.", type: 1 }],
    Answer: [
      { name: "edge.example.net.", type: 1, TTL: 30, data: "192.0.2.88" },
      { name: "www.cloudflare.com.", type: 5, TTL: 60, data: "edge.example.net." }
    ]
  }, "A", "www.cloudflare.com");
  assert.deepEqual(
    Array.from(cnameChainResponse.records, record => record.type),
    ["A", "CNAME"],
    "A response must accept records owned by a reachable CNAME target even when the answer array is not ordered."
  );


  const dnameRedirectResponse = service.parseResponse({
    Status: 0,
    Question: [{ name: "host.redirect.cloudflare.com.", type: 1 }],
    Answer: [
      {
        name: "redirect.cloudflare.com.",
        type: 39,
        TTL: 300,
        data: "new.cloudflare.net."
      },
      {
        name: "redirect.cloudflare.com.",
        type: 46,
        TTL: 300,
        data: "DNAME 13 3 300 1796169500 1795989500 34505 cloudflare.com. QUJD"
      },
      {
        name: "host.redirect.cloudflare.com.",
        type: 5,
        TTL: 300,
        data: "host.new.cloudflare.net."
      },
      {
        name: "host.new.cloudflare.net.",
        type: 1,
        TTL: 60,
        data: "192.0.2.140"
      }
    ]
  }, "A", "host.redirect.cloudflare.com");
  assert.equal(dnameRedirectResponse.outcome, "answer");
  assert.equal(dnameRedirectResponse.records.some(record =>
    record.type === "A" && record.name === "host.new.cloudflare.net"
  ), true);
  assert.equal(dnameRedirectResponse.dnameRecords.length, 1);
  assert.equal(dnameRedirectResponse.dnameRecords[0].name, "redirect.cloudflare.com");
  assert.equal(dnameRedirectResponse.dnssecRecords.length, 1);
  const dnameReport = service.format({
    hostname: "host.redirect.cloudflare.com",
    records: dnameRedirectResponse.records,
    results: [dnameRedirectResponse],
    dnameRecords: dnameRedirectResponse.dnameRecords,
    dnssecRecords: dnameRedirectResponse.dnssecRecords,
    resolverErrors: [],
    negativeAnswers: [],
    noDataCandidates: [],
    cnameFollowUps: [],
    aliasTargetNxdomain: [],
    complete: true
  });
  assert.match(dnameReport, /DNAME redirection records:/);
  assert.match(dnameReport, /redirect\.cloudflare\.com/);
  assert.match(dnameReport, /host\.new\.cloudflare\.net/);

  const rootTargetDname = service.parseResponse({
    Status: 0,
    Question: [{ name: "shortloop.x.", type: 1 }],
    Answer: [
      { name: "x.", type: 39, TTL: 60, data: "." },
      { name: "shortloop.x.", type: 5, TTL: 60, data: "shortloop." },
      { name: "shortloop.", type: 1, TTL: 30, data: "192.0.2.144" }
    ]
  }, "A", "shortloop.x");
  assert.equal(rootTargetDname.outcome, "answer");
  assert.equal(rootTargetDname.records.some(record =>
    record.type === "A" && record.name === "shortloop"
  ), true);
  assert.equal(rootTargetDname.dnameRecords[0].data, ".");
 
  const dnameCnameQuery = service.parseResponse({
    Status: 0,
    Question: [{ name: "host.redirect.cloudflare.com.", type: 5 }],
    Answer: [
      { name: "redirect.cloudflare.com.", type: 39, TTL: 300, data: "new.cloudflare.net." },
      { name: "redirect.cloudflare.com.", type: 46, TTL: 300, data: "DNAME 13 3 300 1796169500 1795989500 34505 cloudflare.com. QUJD" },
      { name: "host.redirect.cloudflare.com.", type: 5, TTL: 300, data: "host.new.cloudflare.net." }
    ]
  }, "CNAME", "host.redirect.cloudflare.com");
  assert.equal(dnameCnameQuery.records.length, 1);
  assert.equal(dnameCnameQuery.records[0].type, "CNAME");
  assert.equal(dnameCnameQuery.dnameRecords.length, 1);
  assert.equal(dnameCnameQuery.dnssecRecords.length, 1);

  const zeroTtlDnameCname = service.parseResponse({
    Status: 0,
    Question: [{ name: "host.redirect.cloudflare.com.", type: 1 }],
    Answer: [
      { name: "redirect.cloudflare.com.", type: 39, TTL: 300, data: "new.cloudflare.net." },
      { name: "host.redirect.cloudflare.com.", type: 5, TTL: 0, data: "host.new.cloudflare.net." },
      { name: "host.new.cloudflare.net.", type: 1, TTL: 60, data: "192.0.2.143" }
    ]
  }, "A", "host.redirect.cloudflare.com");
  assert.equal(zeroTtlDnameCname.outcome, "answer");
  assert.equal(
    zeroTtlDnameCname.records.find(record => record.type === "CNAME").ttl,
    0,
    "RFC 6672 requires resolvers to accept a synthesized CNAME with TTL zero."
  );

  assert.throws(
    () => service.parseResponse({
      Status: 0,
      Question: [{ name: "host.redirect.cloudflare.com.", type: 1 }],
      Answer: [
        { name: "redirect.cloudflare.com.", type: 39, TTL: 300, data: "new.cloudflare.net." },
        { name: "host.redirect.cloudflare.com.", type: 5, TTL: 60, data: "host.new.cloudflare.net." },
        { name: "host.new.cloudflare.net.", type: 1, TTL: 60, data: "192.0.2.142" }
      ]
    }, "A", "host.redirect.cloudflare.com"),
    error => error.message === "DNS_DNAME_TTL_MISMATCH",
    "A synthesized CNAME TTL must equal its DNAME TTL unless the synthesized TTL is zero."
  );


  const longDnameTarget = "a".repeat(63) + "." + "b".repeat(63) + "." + "c".repeat(2);
  const longDnamePrefix = "p".repeat(63) + "." + "q".repeat(63);
  const longDnameQuestion = longDnamePrefix + ".x.example";
  const longDnameSynthesized = longDnamePrefix + "." + longDnameTarget;
  assert.ok(longDnameQuestion.length <= 253);
  assert.ok(longDnameSynthesized.length > 253);
  assert.throws(
    () => service.parseResponse({
      Status: 0,
      Question: [{ name: longDnameQuestion + ".", type: 1 }],
      Answer: [
        { name: "x.example.", type: 39, TTL: 300, data: longDnameTarget + "." }
      ]
    }, "A", longDnameQuestion),
    error => error.message === "DNS_DNAME_SYNTHESIS_INVALID",
    "A DNAME substitution exceeding the DNS wire-name limit must be rejected."
  );

  assert.throws(
    () => service.parseResponse({
      Status: 0,
      Question: [{ name: "host.redirect.cloudflare.com.", type: 1 }],
      Answer: [
        { name: "redirect.cloudflare.com.", type: 39, TTL: 300, data: "new.cloudflare.net." },
        { name: "host.redirect.cloudflare.com.", type: 5, TTL: 300, data: "host.attacker.net." },
        { name: "host.attacker.net.", type: 1, TTL: 60, data: "192.0.2.141" }
      ]
    }, "A", "host.redirect.cloudflare.com"),
    error => error.message === "DNS_DNAME_SYNTHESIS_MISMATCH",
    "A synthesized CNAME must match the substitution defined by its DNAME RR."
  );

  assert.throws(
    () => service.parseResponse({
      Status: 0,
      Question: [{ name: "cloudflare.com.", type: 1 }],
      Answer: [{ name: "unrelated.example.net.", type: 1, TTL: 60, data: "192.0.2.90" }]
    }, "A", "cloudflare.com"),
    error => error.message === "DNS_ANSWER_OWNER_MISMATCH",
    "Answer records from unrelated owner names must not be attributed to the queried hostname."
  );

  assert.throws(
    () => service.parseResponse({
      Status: 0,
      Question: [{ name: "cloudflare.com.", type: 1 }],
      Answer: [{ name: "cloudflare.com.", type: 28, TTL: 60, data: "2001:db8::90" }]
    }, "A", "cloudflare.com"),
    error => error.message === "DNS_ANSWER_TYPE_MISMATCH",
    "An A query must not expose an unrelated AAAA record as an A-query answer."
  );
  assert.throws(
    () => service.parseResponse({
      Status: 0,
      Question: [{ name: "cloudflare.com.", type: 1 }],
      Answer: [{
        name: "unrelated.example.net.",
        type: 46,
        TTL: 60,
        data: "A 13 2 60 1796168736 1795988736 34505 example.net. QUJD"
      }]
    }, "A", "cloudflare.com"),
    error => error.message === "DNS_ANSWER_OWNER_MISMATCH",
    "DNSSEC auxiliary records from owners outside the queried name and reachable CNAME chain must not be attributed to this response."
  );


  assert.throws(
    () => service.parseResponse({
      Status: 0,
      Question: [{ name: "cloudflare.com.", type: 1 }],
      Answer: [
        { name: "cloudflare.com.", type: 5, TTL: 60, data: "one.example.net." },
        { name: "cloudflare.com.", type: 5, TTL: 60, data: "two.example.net." }
      ]
    }, "A", "cloudflare.com"),
    error => error.message === "DNS_CNAME_CONFLICT",
    "A CNAME owner cannot resolve to multiple canonical targets."
  );

  assert.throws(
    () => service.parseResponse({
      Status: 0,
      Question: [{ name: "cloudflare.com.", type: 1 }],
      Answer: [
        { name: "cloudflare.com.", type: 5, TTL: 60, data: "edge.example.net." },
        { name: "cloudflare.com.", type: 1, TTL: 60, data: "192.0.2.91" }
      ]
    }, "A", "cloudflare.com"),
    error => error.message === "DNS_CNAME_CONFLICT",
    "A CNAME owner must not also carry ordinary A data."
  );

  assert.throws(
    () => service.parseResponse({
      Status: 0,
      Question: [{ name: "cloudflare.com.", type: 1 }],
      Answer: [
        { name: "cloudflare.com.", type: 5, TTL: 60, data: "edge.example.net." },
        { name: "edge.example.net.", type: 5, TTL: 60, data: "cloudflare.com." }
      ]
    }, "A", "cloudflare.com"),
    error => error.message === "DNS_CNAME_LOOP",
    "CNAME loops must be reported instead of being accepted as a valid resolution chain."
  );

  assert.throws(
    () => service.parseResponse({
      Status: 0,
      Question: [{ name: "cloudflare.com.", type: 1 }],
      Answer: [{ name: "cloudflare.com.", type: 5, TTL: 60, data: "not a domain" }]
    }, "A", "cloudflare.com"),
    error => error.message === "DNS_CNAME_TARGET_INVALID",
    "CNAME RDATA must contain one valid DNS target name."
  );

  assert.throws(
    () => service.parseResponse({
      Status: 0,
      Question: [{ name: "cloudflare.com.", type: 1 }],
      Answer: [
        { name: "cloudflare.com.", type: 5, TTL: 60, data: "edge.example.net." },
        { name: "cloudflare.com.", type: 48, TTL: 300, data: "257 3 8 AwEAAQ==" }
      ]
    }, "A", "cloudflare.com"),
    error => error.message === "DNS_CNAME_CONFLICT",
    "DNSKEY is not a permissible CNAME companion RR."
  );

  const directCnameResponse = service.parseResponse({
    Status: 0,
    Question: [{ name: "alias.cloudflare.com.", type: 5 }],
    Answer: [{ name: "alias.cloudflare.com.", type: 5, TTL: 60, data: "target.example.net." }]
  }, "CNAME", "alias.cloudflare.com");
  assert.equal(directCnameResponse.records.length, 1);
  assert.equal(directCnameResponse.records[0].type, "CNAME");

  assert.throws(
    () => service.parseResponse({
      Status: 0,
      Question: [{ name: "alias.cloudflare.com.", type: 5 }],
      Answer: [
        { name: "alias.cloudflare.com.", type: 5, TTL: 60, data: "target.example.net." },
        { name: "target.example.net.", type: 5, TTL: 60, data: "final.example.net." }
      ]
    }, "CNAME", "alias.cloudflare.com"),
    error => error.message === "DNS_ANSWER_OWNER_MISMATCH",
    "A CNAME query asks for the alias RR itself and must not follow the target chain."
  );

  const longCnameAnswers = Array.from({ length: 17 }, (_, index) => ({
    name: "alias" + index + ".cloudflare.com.",
    type: 5,
    TTL: 60,
    data: "alias" + (index + 1) + ".cloudflare.com."
  }));
  longCnameAnswers.push({
    name: "alias17.cloudflare.com.",
    type: 1,
    TTL: 60,
    data: "192.0.2.117"
  });
  const longCnameChain = service.parseResponse({
    Status: 0,
    Question: [{ name: "alias0.cloudflare.com.", type: 1 }],
    Answer: longCnameAnswers
  }, "A", "alias0.cloudflare.com");
  assert.equal(
    longCnameChain.records.length,
    18,
    "A valid 17-hop CNAME chain present in the bounded answer must not be rejected by an arbitrary 16-hop ceiling."
  );
  assert.equal(longCnameChain.records.at(-1).data, "192.0.2.117");


  for (const [flag, invalidValue] of [
    ["TC", "false"],
    ["RD", 1],
    ["RA", null],
    ["AD", "true"],
    ["CD", 0]
  ]) {
    assert.throws(
      () => service.parseResponse({
        Status: 0,
        [flag]: invalidValue,
        Question: [{ name: "cloudflare.com.", type: 1 }],
        Answer: []
      }, "A", "cloudflare.com"),
      error => error.message === "DNS_RESPONSE_FLAG_INVALID",
      "Present DNS response flag " + flag + " must be a JSON boolean."
    );
  }

  assert.throws(
    () => service.parseResponse({
      Status: 0,
      TC: true,
      Question: [{ name: "cloudflare.com.", type: 1 }],
      Answer: [{ name: "cloudflare.com.", type: 1, TTL: 60, data: "192.0.2.118" }]
    }, "A", "cloudflare.com"),
    error => error.message === "DNS_RESPONSE_TRUNCATED",
    "A truncated DNS response must not be presented as a complete result."
  );

  const dnssecResponse = service.parseResponse({
    Status: 0,
    Question: [{ name: "cloudflare.com.", type: 1 }],
    Answer: [
      { name: "cloudflare.com.", type: 46, TTL: 300, data: "A 8 2 300 20300101000000 20260101000000 12345 cloudflare.com. QUJD" },
      { name: "cloudflare.com.", type: 50, TTL: 300, data: "1 0 0 1234 5678" }
    ]
  }, "A", "cloudflare.com");
  assert.equal(dnssecResponse.records.length, 0);
  assert.deepEqual(
    Array.from(dnssecResponse.dnssecRecords, record => record.type),
    ["RRSIG", "NSEC3"],
    "DNSSEC records returned by the resolver must be retained separately from ordinary answers."
  );

  assert.throws(
    () => service.parseResponse({ Status: 65535, Question: [{ name: "cloudflare.com.", type: 1 }] }, "A", "cloudflare.com"),
    error => error.message === "DNS_RESPONSE_STATUS_INVALID"
  );
  assert.throws(
    () => service.parseResponse({ Status: 65536, Question: [{ name: "cloudflare.com.", type: 1 }] }, "A", "cloudflare.com"),
    error => error.message === "DNS_RESPONSE_STATUS_INVALID"
  );
  assert.throws(
    () => service.parseResponse({ Status: 0, Answer: [] }, "A", "cloudflare.com"),
    error => error.message === "DNS_QUESTION_SECTION_INVALID"
  );
  const resolverCheckingDisabledResponse = service.parseResponse({
    Status: 0,
    CD: true,
    AD: false,
    Question: [{ name: "cloudflare.com.", type: 1 }],
    Answer: [{ name: "cloudflare.com.", type: 1, TTL: 60, data: "192.0.2.25" }]
  }, "A", "cloudflare.com");
  assert.equal(resolverCheckingDisabledResponse.outcome, "answer");
  assert.equal(resolverCheckingDisabledResponse.resolverCheckingDisabled, true);
  assert.equal(resolverCheckingDisabledResponse.resolverCheckingMode, "disabled");
  assert.equal(
    resolverCheckingDisabledResponse.resolverAuthenticatedData,
    false,
    "CD and AD describe different resolver flags and must not be conflated."
  );

  const resolverCheckingFlagMissing = service.parseResponse({
    Status: 0,
    Question: [{ name: "cloudflare.com.", type: 1 }],
    Answer: [{ name: "cloudflare.com.", type: 1, TTL: 60, data: "192.0.2.26" }]
  }, "A", "cloudflare.com");
  assert.equal(resolverCheckingFlagMissing.resolverCheckingMode, "not-reported");

  const edeDoesNotOverrideRcode = service.parseResponse({
    Status: 0,
    CD: false,
    Question: [{ name: "cloudflare.com.", type: 1 }],
    Answer: [{ name: "cloudflare.com.", type: 1, TTL: 60, data: "192.0.2.27" }],
    extended_dns_errors: [{ info_code: 3, extra_text: "Stale answer" }]
  }, "A", "cloudflare.com");
  assert.equal(
    edeDoesNotOverrideRcode.outcome,
    "answer",
    "EDE is diagnostic metadata; it must not change the DNS RCODE outcome."
  );
  assert.equal(edeDoesNotOverrideRcode.statusName, "NOERROR");
  assert.equal(edeDoesNotOverrideRcode.extendedDnsErrors[0].infoCode, 3);

  const resolverErrorDiagnostics = service.parseResponse({
    Status: 2,
    TC: false,
    Question: [{ name: "dnssec-failed.org.", type: 1 }],
    Answer: [],
    AD: false,
    RA: true,
    Comment: "DNSSEC validation failure.",
    extended_dns_errors: [{
      info_code: 9,
      extra_text: "No DNSKEY matches DS RRs of dnssec-failed.org"
    }]
  }, "A", "dnssec-failed.org");
  assert.equal(resolverErrorDiagnostics.statusName, "SERVFAIL");
  assert.equal(resolverErrorDiagnostics.comment, "DNSSEC validation failure.");
  assert.equal(resolverErrorDiagnostics.extendedDnsErrors.length, 1);
  assert.equal(resolverErrorDiagnostics.extendedDnsErrors[0].infoCode, 9);
  assert.equal(
    resolverErrorDiagnostics.extendedDnsErrors[0].extraText,
    "No DNSKEY matches DS RRs of dnssec-failed.org"
  );
  assert.equal(
    service.format({
      hostname: "dnssec-failed.org",
      records: [],
      results: [resolverErrorDiagnostics],
      complete: true
    }).includes("Resolver EDE 9: No DNSKEY matches DS RRs of dnssec-failed.org"),
    true,
    "Resolver EDE diagnostics must be visible in formatted output without being presented as local validation."
  );

  const diagnosticsWithUnsafeText = service.parseResponse({
    Status: 0,
    Question: [{ name: "cloudflare.com.", type: 1 }],
    Answer: [],
    Comment: "safe\u0000comment",
    extended_dns_errors: [
      { info_code: 65535, extra_text: "<script>alert(1)</script>" },
      { info_code: -1, extra_text: "invalid-code" },
      { info_code: 7, extra_text: "line\nbreak" }
    ]
  }, "A", "cloudflare.com");
  assert.equal(diagnosticsWithUnsafeText.comment, "safe comment");
  assert.equal(diagnosticsWithUnsafeText.extendedDnsErrors.length, 2);
  assert.deepEqual(
    Array.from(diagnosticsWithUnsafeText.diagnosticWarnings),
    ["DNS_COMMENT_SANITIZED", "DNS_EXTENDED_ERROR_ENTRY_INVALID", "DNS_EXTENDED_ERROR_TEXT_SANITIZED"]
  );
  assert.equal(
    service.format({
      hostname: "cloudflare.com",
      records: [],
      results: [diagnosticsWithUnsafeText],
      complete: true
    }).includes("<script>alert(1)</script>"),
    true,
    "Diagnostic strings remain plain text; rendering uses the text-only result service."
  );

  const extendedRcode = service.parseResponse({
    Status: 23,
    Question: [{ name: "cloudflare.com.", type: 1 }],
    Answer: []
  }, "A", "cloudflare.com");
  assert.equal(extendedRcode.statusName, "BADCOOKIE");
  const unassignedRcode = service.parseResponse({
    Status: 11,
    Question: [{ name: "cloudflare.com.", type: 1 }],
    Answer: []
  }, "A", "cloudflare.com");
  assert.equal(unassignedRcode.statusName, "DSOTYPENI");
  const maximumRepresentableRcode = service.parseResponse({
    Status: 4095,
    Question: [{ name: "cloudflare.com.", type: 1 }],
    Answer: []
  }, "A", "cloudflare.com");
  assert.equal(
    maximumRepresentableRcode.statusName,
    "RCODE_4095",
    "The complete 12-bit EDNS RCODE range must be representable."
  );
  for (const invalidRcode of [4096, 65534]) {
    assert.throws(
      () => service.parseResponse({
        Status: invalidRcode,
        Question: [{ name: "cloudflare.com.", type: 1 }],
        Answer: []
      }, "A", "cloudflare.com"),
      error => error.message === "DNS_RESPONSE_STATUS_INVALID",
      "Values outside the 12-bit DNS RCODE field must be rejected: " + invalidRcode
    );
  }
  assert.throws(
    () => service.parseResponse({
      Status: 0,
      Question: [{ name: "cloudflare.com.", type: 1 }],
      Answer: "bad"
    }, "A", "cloudflare.com"),
    error => error.message === "DNS_ANSWER_SECTION_INVALID"
  );
  assert.throws(
    () => service.parseResponse({
      Status: 0,
      Question: [{ name: "cloudflare.com.", type: 1 }],
      Answer: [],
      Authority: {}
    }, "A", "cloudflare.com"),
    error => error.message === "DNS_AUTHORITY_SECTION_INVALID"
  );

  assert.throws(
    () => service.parseResponse({
      Status: 0,
      Question: [{ name: "cloudflare.com.", type: 1 }],
      Answer: [{ name: "cloudflare.com.", type: 1, TTL: -1, data: "192.0.2.1" }]
    }, "A", "cloudflare.com"),
    error => error.message === "DNS_RECORD_INVALID"
  );
  assert.throws(
    () => service.parseResponse({
      Status: 0,
      Question: [{ name: "cloudflare.com.", type: 1 }],
      Answer: [{ name: "cloudflare.com.", type: 65000, TTL: 10, data: "opaque" }]
    }, "A", "cloudflare.com"),
    error => error.message === "DNS_ANSWER_TYPE_MISMATCH",
    "Unknown RR types must not be silently included as answers to an unrelated query type."
  );
  assert.throws(
    () => service.parseResponse({
      Status: 0,
      Question: [{ name: "cloudflare.com.", type: 1 }],
      Answer: [{ name: "cloudflare.com.", type: 65536, TTL: 10, data: "invalid" }]
    }, "A", "cloudflare.com"),
    error => error.message === "DNS_RECORD_INVALID"
  );
  assert.throws(
    () => service.parseResponse({
      Status: 0,
      Question: [{ name: "cloudflare.com.", type: 1 }],
      Answer: Array.from({ length: 129 }, () => ({
        name: "cloudflare.com.", type: 1, TTL: 10, data: "192.0.2.1"
      }))
    }, "A", "cloudflare.com"),
    error => error.message === "DNS_ANSWER_SECTION_INVALID"
  );

  for (const invalidTTL of [1.5, -1, 2147483648, 4294967296, NaN, Infinity]) {
    assert.throws(
      () => service.parseResponse({
        Status: 0,
        Question: [{ name: "cloudflare.com.", type: 1 }],
        Answer: [{ name: "cloudflare.com.", type: 1, TTL: invalidTTL, data: "192.0.2.1" }]
      }, "A", "cloudflare.com"),
      error => error.message === "DNS_RECORD_INVALID"
    );
  }
  const maximumTTL = service.parseResponse({
    Status: 0,
    Question: [{ name: "cloudflare.com.", type: 1 }],
    Answer: [{ name: "cloudflare.com.", type: 1, TTL: 2147483647, data: "192.0.2.1" }]
  }, "A", "cloudflare.com");
  assert.equal(maximumTTL.records[0].ttl, 2147483647);
  assert.throws(
    () => service.parseResponse({
      Status: 0,
      Question: [{ name: "cloudflare.com.", type: 1 }],
      Answer: [{ name: "cloudflare.com.", type: 1, TTL: 1, data: "line1\nline2" }]
    }, "A", "cloudflare.com"),
    error => error.message === "DNS_RECORD_DATA_INVALID"
  );
  assert.throws(
    () => service.parseResponse({
      Status: 0,
      Question: [{ name: "cloudflare.com.", type: 1 }],
      Answer: [{ name: "cloudflare.com.", type: 1, TTL: 1, data: "x".repeat(2049) }]
    }, "A", "cloudflare.com"),
    error => error.message === "DNS_RECORD_DATA_INVALID"
  );

  let calls = [];
  const successful = await service.lookup("https://cloudflare.com/path?secret=do-not-send", {
    types: ["A", "MX"],
    fetchImpl: async (url, options) => {
      calls.push({ url: new URL(url), options });
      const type = calls.at(-1).url.searchParams.get("type");
      return response({
        Status: 0,
        Question: [{ name: "cloudflare.com.", type: type === "A" ? 1 : 15 }],
        AD: true,
        CD: false,
        Answer: type === "A"
          ? [{ name: "cloudflare.com.", type: 1, TTL: 60, data: "192.0.2.10" }]
          : [{ name: "cloudflare.com.", type: 15, TTL: 120, data: "10 mail.cloudflare.com." }]
      });
    }
  });

  assert.equal(successful.hostname, "cloudflare.com");
  assert.equal(successful.provider, "Google Public DNS");
  assert.equal(successful.complete, true);
  assert.equal(successful.results[0].outcome, "answer");
  assert.equal(successful.results[1].outcome, "answer");
  assert.equal(successful.results[0].resolverAuthenticatedData, true);
  assert.equal(successful.results[0].resolverCheckingDisabled, false);
  assert.equal(successful.results[0].resolverCheckingMode, "not-disabled");
  assert.equal(successful.results[0].dnssecValidation, "not-performed");
  assert.equal(successful.resolverErrors.length, 0);
  assert.equal(successful.records.length, 2);
  assert.equal(successful.results[0].dnssecRecordsRequested, true);

  // DS and DNSKEY are first-class query answers, not merely supplemental
  // DNSSEC records. RRSIGs returned alongside them remain supplemental.
  const trustMaterialCalls = [];
  const trustMaterial = await service.lookup("cloudflare.com", {
    types: ["DS", "DNSKEY"],
    fetchImpl: async url => {
      const parsed = new URL(url);
      trustMaterialCalls.push(parsed);
      const type = parsed.searchParams.get("type");
      const typeCode = type === "DS" ? 43 : 48;
      const data = type === "DS"
        ? "12345 8 2 AABBCCDDEEFF00112233445566778899AABBCCDDEEFF00112233445566778899"
        : "257 3 8 AQIDBA==";
      return response({
        Status: 0,
        Question: [{ name: "cloudflare.com.", type: typeCode }],
        Answer: [
          { name: "cloudflare.com.", type: typeCode, TTL: 300, data },
          { name: "cloudflare.com.", type: 46, TTL: 300,
            data: type + " 8 2 300 20300101000000 20260101000000 12345 cloudflare.com. QUJD" }
        ]
      });
    }
  });
  assert.equal(trustMaterial.complete, true);
  assert.deepEqual(
    Array.from(trustMaterial.results, item => item.outcome),
    ["answer", "answer"]
  );
  assert.deepEqual(
    Array.from(trustMaterial.results, item => Array.from(item.records, record => record.type)),
    [["DS"], ["DNSKEY"]]
  );
  assert.deepEqual(
    Array.from(trustMaterial.results, item => Array.from(item.dnssecRecords, record => record.type)),
    [["RRSIG"], ["RRSIG"]]
  );
  assert.deepEqual(
    trustMaterialCalls.map(url => url.searchParams.get("type")),
    ["DS", "DNSKEY"]
  );
  assert.equal(
    trustMaterial.results.every(item => item.dnssecValidation === "not-performed"),
    true,
    "Parsing DS/DNSKEY as query answers must not imply cryptographic validation."
  );

  assert.equal(trustMaterial.dsDnskeyMatching.status, "no-candidate");
  assert.equal(trustMaterial.dsDnskeyMatching.trustEstablished, false);

  const rfc4034TrustMaterial = await service.lookup("dskey.example.com", {
    types: ["DS", "DNSKEY"],
    fetchImpl: async url => {
      const isDs = new URL(url).searchParams.get("type") === "DS";
      return response({
        Status: 0,
        AD: true,
        CD: false,
        Question: [{ name: "dskey.example.com.", type: isDs ? 43 : 48 }],
        Answer: [{
          name: "dskey.example.com.",
          type: isDs ? 43 : 48,
          TTL: 86400,
          data: isDs
            ? "60485 5 1 2BB183AF5F22588179A53B0A98631FAD1A292118"
            : "256 3 5 AQOeiiR0GOMYkDshWoSKz9XzfwJr1AYtsmx3TGkJaNXVbfi/2pHm822aJ5iI9BMzNXxeYCmZDRD99WYwYqUSdjMmmAphXdvxegXd/M5+X7OrzKBaMbCVdFLUUh6DhweJBjEVv5f2wwjM9XzcnOf+EPbtG9DMBmADjFDc2w/rljwvFw=="
        }]
      });
    }
  });
  assert.equal(rfc4034TrustMaterial.dsDnskeyMatching.status, "matched");
  assert.equal(rfc4034TrustMaterial.dsDnskeyMatching.dsDigestVerified, true);
  assert.equal(rfc4034TrustMaterial.dsDnskeyMatching.matchedPairs[0].keyTag, 60485);
  assert.equal(rfc4034TrustMaterial.dsDnskeyMatching.trustEstablished, false);
  assert.equal(rfc4034TrustMaterial.dsDnskeyMatching.rrsigValidated, false);
  assert.match(service.format(rfc4034TrustMaterial), /does not authenticate the DS RRset or establish a trust chain/);
  assert.match(service.format(rfc4034TrustMaterial), /Trust-anchor management: not-performed; RFC 5011 revocation assessment: not-performed/);
  assert.match(service.format(rfc4034TrustMaterial), /DNSKEY flags \| Zone Key: set \| SEP: not set \| REVOKE: not set/);

  const revokedTrustMaterial = await service.lookup("dskey.example.com", {
    types: ["DS", "DNSKEY"],
    fetchImpl: async url => {
      const isDs = new URL(url).searchParams.get("type") === "DS";
      return response({
        Status: 0,
        AD: true,
        CD: false,
        Question: [{ name: "dskey.example.com.", type: isDs ? 43 : 48 }],
        Answer: [{
          name: "dskey.example.com.",
          type: isDs ? 43 : 48,
          TTL: 86400,
          data: isDs
            ? "60613 5 1 D4EE89A6BA4481845C7C2FE5F4B6D897369970B2"
            : "384 3 5 AQOeiiR0GOMYkDshWoSKz9XzfwJr1AYtsmx3TGkJaNXVbfi/2pHm822aJ5iI9BMzNXxeYCmZDRD99WYwYqUSdjMmmAphXdvxegXd/M5+X7OrzKBaMbCVdFLUUh6DhweJBjEVv5f2wwjM9XzcnOf+EPbtG9DMBmADjFDc2w/rljwvFw=="
        }]
      });
    }
  });
  assert.equal(revokedTrustMaterial.dsDnskeyMatching.status, "matched");
  assert.equal(revokedTrustMaterial.dsDnskeyMatching.matchedPairs[0].revokeFlagSet, true);
  assert.equal(revokedTrustMaterial.dsDnskeyMatching.trustEstablished, false);
  const revokedReport = service.format(revokedTrustMaterial);
  assert.match(revokedReport, /DNSKEY flags \| Zone Key: set \| SEP: not set \| REVOKE: set/);
  assert.match(revokedReport, /RFC 5011 trust-anchor revocation state has not been validated/);
  assert.match(revokedReport, /Trust-anchor management: not-performed; RFC 5011 revocation assessment: not-performed/);

  assert.equal(calls.length, 2);

  for (const call of calls) {
    assert.equal(call.url.hostname, "dns.google");
    assert.equal(call.url.searchParams.get("name"), "cloudflare.com");
    assert.equal(call.options.credentials, "omit");
    assert.equal(call.options.referrerPolicy, "no-referrer");
    assert.equal(call.options.headers.Accept, "application/x-javascript, application/json");
    assert.equal(call.url.searchParams.get("ct"), "application/x-javascript");
    assert.equal(call.url.searchParams.get("do"), "true");
    assert.equal(call.url.searchParams.get("cd"), "false");
    assert.equal(call.url.searchParams.get("edns_client_subnet"), "0.0.0.0/0");
    assert.equal(call.options.mode, "cors");
    assert.equal(call.options.redirect, "error");
    assert.equal(call.options.method, "GET");
  }

  assert.equal(successful.results[0].dnssecOkRequested, true);
  assert.equal(successful.results[0].checkingDisabledRequested, false);
  assert.equal(successful.results[0].resolverCheckingRequestEcho, "matched");

  let customDnssecRequest = null;
  const customDnssecModes = await service.lookup("cloudflare.com", {
    types: ["A"],
    dnssec: { do: false, cd: true },
    fetchImpl: async (url, options) => {
      const parsedUrl = new URL(url);
      customDnssecRequest = parsedUrl;
      return response({
        Status: 0,
        CD: true,
        AD: true,
        Question: [{ name: "cloudflare.com.", type: 1 }],
        Answer: [{ name: "cloudflare.com.", type: 1, TTL: 60, data: "192.0.2.28" }]
      });
    }
  });
  assert.equal(customDnssecRequest.searchParams.get("do"), "false");
  assert.equal(customDnssecRequest.searchParams.get("cd"), "true");
  assert.equal(customDnssecModes.results[0].dnssecRecordsRequested, false);
  assert.equal(customDnssecModes.results[0].dnssecOkRequested, false);
  assert.equal(customDnssecModes.results[0].checkingDisabledRequested, true);
  assert.equal(customDnssecModes.results[0].resolverCheckingDisabled, true);
  assert.equal(customDnssecModes.results[0].resolverCheckingRequestEcho, "matched");
  assert.equal(customDnssecModes.results[0].resolverAuthenticatedData, true);
  assert.equal(customDnssecModes.results[0].dnssecValidation, "not-performed");

  let mismatchRequest = null;
  const dnssecEchoMismatch = await service.lookup("cloudflare.com", {
    types: ["A"],
    dnssec: { do: true, cd: true },
    fetchImpl: async url => {
      mismatchRequest = new URL(url);
      return response({
        Status: 0,
        CD: false,
        Question: [{ name: "cloudflare.com.", type: 1 }],
        Answer: [{ name: "cloudflare.com.", type: 1, TTL: 60, data: "192.0.2.29" }]
      });
    }
  });
  assert.equal(mismatchRequest.searchParams.get("do"), "true");
  assert.equal(mismatchRequest.searchParams.get("cd"), "true");
  assert.equal(dnssecEchoMismatch.results[0].checkingDisabledRequested, true);
  assert.equal(dnssecEchoMismatch.results[0].resolverCheckingMode, "not-disabled");
  assert.equal(dnssecEchoMismatch.results[0].resolverCheckingRequestEcho, "mismatch");
  assert.equal(dnssecEchoMismatch.complete, true);

  let missingEchoRequest = null;
  const dnssecEchoMissing = await service.lookup("cloudflare.com", {
    types: ["A"],
    dnssec: { do: false, cd: false },
    fetchImpl: async url => {
      missingEchoRequest = new URL(url);
      return response({
        Status: 0,
        Question: [{ name: "cloudflare.com.", type: 1 }],
        Answer: [{ name: "cloudflare.com.", type: 1, TTL: 60, data: "192.0.2.30" }]
      });
    }
  });
  assert.equal(missingEchoRequest.searchParams.get("do"), "false");
  assert.equal(missingEchoRequest.searchParams.get("cd"), "false");
  assert.equal(dnssecEchoMissing.results[0].resolverCheckingRequestEcho, "not-reported");
  assert.equal(dnssecEchoMissing.results[0].resolverCheckingMode, "not-reported");

  let invalidDnssecOptionCalls = 0;
  for (const invalidDnssec of [
    null,
    true,
    [],
    { do: "true" },
    { cd: 0 },
    { do: false, unexpected: true }
  ]) {
    await assert.rejects(
      service.lookup("cloudflare.com", {
        types: ["A"],
        dnssec: invalidDnssec,
        fetchImpl: async () => {
          invalidDnssecOptionCalls += 1;
          return response({
            Status: 0,
            Question: [{ name: "cloudflare.com.", type: 1 }],
            Answer: []
          });
        }
      }),
      error => error.message === (
        invalidDnssec === null || typeof invalidDnssec !== "object" ||
        Array.isArray(invalidDnssec) || Object.keys(invalidDnssec).some(key => !["do", "cd"].includes(key))
          ? "DNS_DNSSEC_OPTIONS_INVALID"
          : "DNS_DNSSEC_OPTION_INVALID"
      )
    );
  }
  assert.equal(invalidDnssecOptionCalls, 0);

  const report = service.format(successful);
  assert.match(report, /DNS Intelligence — Google Public DNS/);
  assert.match(report, /192\.0\.2\.10/);
  assert.match(report, /Resolver AD assertion:/);
  assert.match(report, /DO requested: yes/);
  assert.match(report, /CD requested: no/);
  assert.match(report, /Resolver CD response: not-disabled/);
  assert.match(report, /CD request echo: matched/);
  assert.match(report, /AD is resolver-provided, not independent DNSSEC validation/);

  const xJavascriptContentType = await service.lookup("cloudflare.com", {
    types: ["A"],
    fetchImpl: async () => response({
      Status: 0,
      Question: [{ name: "cloudflare.com.", type: 1 }],
      Answer: [{ name: "cloudflare.com.", type: 1, TTL: 30, data: "192.0.2.20" }]
    }, { contentType: "application/x-javascript; charset=UTF-8" })
  });
  assert.equal(
    xJavascriptContentType.complete,
    true,
    "The documented Google JSON response media type must be accepted."
  );

  const nxdomain = await service.lookup("cloudflare.com", {
    types: ["A"],
    fetchImpl: async () => response({
      Status: 3,
      Question: [{ name: "cloudflare.com.", type: 1 }]
    })
  });
  assert.equal(nxdomain.results[0].statusName, "NXDOMAIN");
  assert.equal(nxdomain.results[0].outcome, "nxdomain");
  assert.equal(nxdomain.records.length, 0);
  assert.equal(nxdomain.complete, true);
  assert.equal(nxdomain.failures.length, 0);
  assert.equal(nxdomain.resolverErrors.length, 0);
  assert.equal(nxdomain.negativeAnswers.length, 1);

  const nxdomainWithSoa = await service.lookup("www.cloudflare.com", {
    types: ["A"],
    fetchImpl: async () => response({
      Status: 3,
      Question: [{ name: "www.cloudflare.com.", type: 1 }],
      Authority: [{
        name: "cloudflare.com.",
        type: 6,
        TTL: 600,
        data: "ns.cloudflare.com. hostmaster.cloudflare.com. 1 3600 600 86400 300"
      }]
    })
  });
  assert.equal(nxdomainWithSoa.results[0].outcome, "nxdomain");
  assert.equal(nxdomainWithSoa.results[0].negativeEvidence.basis, "NXDOMAIN_RCODE_FROM_RESOLVER");
  assert.equal(
    nxdomainWithSoa.results[0].negativeEvidence.soaCache.negativeTtlCandidateSeconds,
    300,
    "NXDOMAIN SOA cache TTL candidate must use the lower SOA.MINIMUM value."
  );
  assert.equal(
    nxdomainWithSoa.results[0].negativeEvidence.soaCache.cryptographicallyValidated,
    false
  );
  const nsecCoveredNxdomain = await service.lookup("missing.example.com", {
    types: ["A"],
    fetchImpl: async () => response({
      Status: 3,
      Question: [{ name: "missing.example.com.", type: 1 }],
      Authority: [
        {
          name: "example.com.",
          type: 6,
          TTL: 300,
          data: "ns.example.com. hostmaster.example.com. 1 3600 600 86400 300"
        },
        {
          name: "a.example.com.",
          type: 47,
          TTL: 300,
          data: "z.example.com. A NS SOA RRSIG NSEC DNSKEY"
        }
      ]
    })
  });
  assert.equal(
    nsecCoveredNxdomain.results[0].outcome,
    "nxdomain",
    JSON.stringify(nsecCoveredNxdomain.results[0])
  );
  assert.equal(nsecCoveredNxdomain.results[0].nsecCoverage.status, "covered");
  assert.equal(nsecCoveredNxdomain.results[0].nsecCoverage.targetName, "missing.example.com");
  assert.equal(nsecCoveredNxdomain.results[0].nsecCoverage.matchedRecord.owner, "a.example.com");
  assert.equal(nsecCoveredNxdomain.results[0].nsecCoverage.cryptographicallyValidated, false);
  assert.equal(nsecCoveredNxdomain.results[0].nsecCoverage.proofComplete, false);
  assert.match(
    service.format(nsecCoveredNxdomain),
    /NSEC interval match \(structural, unverified\)/
  );

  // Cross-engine isolation: a valid-looking NSEC interval must not turn a
  // mismatched NSEC3 parameter chain into a DNSSEC trust decision.
  const mixedNsecNsec3ParameterConflict = await service.lookup("missing.example.com", {
    types: ["A"],
    fetchImpl: async () => response({
      Status: 3,
      AD: true,
      Question: [{ name: "missing.example.com.", type: 1 }],
      Authority: [
        {
          name: "example.com.",
          type: 6,
          TTL: 300,
          data: "ns.example.com. hostmaster.example.com. 1 3600 600 86400 300"
        },
        {
          name: "a.example.com.",
          type: 47,
          TTL: 300,
          data: "z.example.com. A NS SOA RRSIG NSEC DNSKEY"
        },
        {
          name: "example.com.",
          type: 51,
          TTL: 300,
          data: "1 0 13 AABBCCDD"
        },
        {
          name: "OOIS0F53AMKE3K6DNGIOS5KLBLT6IK7G.example.com.",
          type: 50,
          TTL: 300,
          data: "1 0 12 AABBCCDD OOIS0F53AMKE3K6DNGIOS5KLBLT6IK7G NS SOA RRSIG"
        }
      ]
    })
  });
  const mixedNsecNsec3Result = mixedNsecNsec3ParameterConflict.results[0];
  assert.equal(mixedNsecNsec3Result.nsecCoverage.status, "covered");
  assert.equal(mixedNsecNsec3Result.nsecCoverage.cryptographicallyValidated, false);
  assert.equal(mixedNsecNsec3Result.nsecCoverage.proofComplete, false);
  assert.equal(mixedNsecNsec3Result.nsec3ParameterConsistency.status, "nsec3param-mismatch");
  assert.equal(mixedNsecNsec3Result.nsec3StructuralAnalysisBlocked, true);
  assert.equal(mixedNsecNsec3Result.nsec3Coverage, null);
  assert.equal(mixedNsecNsec3Result.resolverAuthenticatedData, true);
  assert.equal(mixedNsecNsec3Result.dnssecValidation, "not-performed");
  assert.doesNotMatch(
    service.format(mixedNsecNsec3ParameterConflict),
    /DNSSEC validation: (?:valid|secure)|cryptographically validated: yes/i
  );

  // Cross-engine zone isolation: NSEC and NSEC3 evidence associated with
  // different SOA zones must not be combined into a denial-of-existence result.
  const mixedNsecNsec3ZoneConflict = await service.lookup("missing.example.com", {
    types: ["A"],
    fetchImpl: async () => response({
      Status: 3,
      AD: true,
      Question: [{ name: "missing.example.com.", type: 1 }],
      Authority: [
        {
          name: "example.com.",
          type: 6,
          TTL: 300,
          data: "ns.example.com. hostmaster.example.com. 1 3600 600 86400 300"
        },
        {
          name: "example.net.",
          type: 6,
          TTL: 300,
          data: "ns.example.net. hostmaster.example.net. 1 3600 600 86400 300"
        },
        {
          name: "a.example.com.",
          type: 47,
          TTL: 300,
          data: "z.example.com. A NS SOA RRSIG NSEC DNSKEY"
        },
        {
          name: "example.net.",
          type: 51,
          TTL: 300,
          data: "1 0 12 AABBCCDD"
        },
        {
          name: "OOIS0F53AMKE3K6DNGIOS5KLBLT6IK7G.example.net.",
          type: 50,
          TTL: 300,
          data: "1 0 12 AABBCCDD OOIS0F53AMKE3K6DNGIOS5KLBLT6IK7G NS SOA RRSIG"
        }
      ]
    })
  });
  const mixedNsecNsec3ZoneResult = mixedNsecNsec3ZoneConflict.results[0];
  assert.equal(mixedNsecNsec3ZoneResult.nsecCoverage.status, "ambiguous-zone-context");
  assert.equal(mixedNsecNsec3ZoneResult.nsecCoverage.reason, "SOA_ZONE_APEX_CONFLICT");
  assert.equal(mixedNsecNsec3ZoneResult.nsecCoverage.zoneApex, null);
  assert.equal(
    mixedNsecNsec3ZoneResult.nsec3ParameterConsistency.status,
    "ambiguous-zone-context"
  );
  assert.equal(
    mixedNsecNsec3ZoneResult.nsec3ParameterConsistency.parameterAgreement,
    "not-assessable"
  );
  assert.equal(
    mixedNsecNsec3ZoneResult.nsec3ParameterConsistency.reason,
    "SOA_ZONE_APEX_OR_RDATA_CONFLICT"
  );
  assert.equal(mixedNsecNsec3ZoneResult.nsec3StructuralAnalysisBlocked, true);
  assert.equal(mixedNsecNsec3ZoneResult.nsec3Coverage, null);
  assert.equal(mixedNsecNsec3ZoneResult.resolverAuthenticatedData, true);
  assert.equal(mixedNsecNsec3ZoneResult.dnssecValidation, "not-performed");
  assert.doesNotMatch(
    service.format(mixedNsecNsec3ZoneConflict),
    /DNSSEC validation: (?:valid|secure)|cryptographically validated: yes/i
  );

  const nsec3AmbiguousNextCloserNxdomain = await service.lookup("alpha.beta.example.com", {
    types: ["A"],
    fetchImpl: async () => response({
      Status: 3,
      AD: false,
      CD: false,
      Question: [{ name: "alpha.beta.example.com.", type: 1 }],
      Authority: [
        {
          name: "example.com.",
          type: 6,
          TTL: 300,
          data: "ns.example.com. hostmaster.example.com. 1 3600 600 86400 300"
        },
        {
          name: "example.com.",
          type: 51,
          TTL: 300,
          data: "1 0 12 AABBCCDD"
        },
        {
          name: "OOIS0F53AMKE3K6DNGIOS5KLBLT6IK7G.example.com.",
          type: 50,
          TTL: 300,
          data: "1 0 12 AABBCCDD OOIS0F53AMKE3K6DNGIOS5KLBLT6IK7G NS SOA RRSIG"
        },
        {
          name: "JQT0PEGOSSQP26113D12N11NJSUQUV8N.example.com.",
          type: 50,
          TTL: 300,
          data: "1 0 12 AABBCCDD JQT0PEGOSSQP26113D12N11NJSUQUV8R A RRSIG"
        }
      ]
    })
  });
  assert.equal(nsec3AmbiguousNextCloserNxdomain.results[0].outcome, "nxdomain");
  assert.equal(
    nsec3AmbiguousNextCloserNxdomain.results[0].nsec3ClosestEncloserProof.status,
    "ambiguous-evidence"
  );
  assert.equal(
    nsec3AmbiguousNextCloserNxdomain.results[0].nsec3ClosestEncloserProof.reason,
    "MULTIPLE_NSEC3_INTERVALS_COVER_NEXT_CLOSER"
  );
  assert.equal(
    nsec3AmbiguousNextCloserNxdomain.results[0].nsec3NameErrorProof.status,
    "closest-encloser-proof-unavailable"
  );
  assert.equal(
    nsec3AmbiguousNextCloserNxdomain.results[0].nsec3NameErrorProof.wildcardCoverage,
    null
  );
  assert.equal(nsec3AmbiguousNextCloserNxdomain.results[0].nsec3StructuralAnalysisBlocked, false);
  assert.equal(
    nsec3AmbiguousNextCloserNxdomain.results[0].nsec3NameErrorProof.closestEncloserProof.status,
    "ambiguous-evidence"
  );
  assert.equal(
    nsec3AmbiguousNextCloserNxdomain.results[0].nsec3Coverage.status,
    "covered"
  );
  assert.equal(
    nsec3AmbiguousNextCloserNxdomain.results[0].nsec3NameErrorProof.cryptographicallyValidated,
    false
  );
  assert.equal(
    nsec3AmbiguousNextCloserNxdomain.results[0].nsec3NameErrorProof.proofComplete,
    false
  );

  const nsec3WildcardOverlappingIntervals = await service.lookup("alpha.beta.example.com", {
    types: ["A"],
    fetchImpl: async () => response({
      Status: 3,
      AD: false,
      CD: false,
      Question: [{ name: "alpha.beta.example.com.", type: 1 }],
      Authority: [
        {
          name: "example.com.",
          type: 6,
          TTL: 300,
          data: "ns.example.com. hostmaster.example.com. 1 3600 600 86400 300"
        },
        {
          name: "example.com.",
          type: 51,
          TTL: 300,
          data: "1 0 12 AABBCCDD"
        },
        {
          name: "OOIS0F53AMKE3K6DNGIOS5KLBLT6IK7G.example.com.",
          type: 50,
          TTL: 300,
          data: "1 0 12 AABBCCDD OOIS0F53AMKE3K6DNGIOS5KLBLT6IK7H NS SOA RRSIG"
        },
        {
          name: "JQT0PEGOSSQP26113D12N11NJSUQUV8O.example.com.",
          type: 50,
          TTL: 300,
          data: "1 0 12 AABBCCDD JQT0PEGOSSQP26113D12N11NJSUQUV8Q A RRSIG"
        },
        {
          name: "OJRC4PR5PQSJIFQVAM390A7A6MPS5LCB.example.com.",
          type: 50,
          TTL: 300,
          data: "1 0 12 AABBCCDD OJRC4PR5PQSJIFQVAM390A7A6MPS5LCD A RRSIG"
        },
        {
          name: "OJRC4PR5PQSJIFQVAM390A7A6MPS5LCA.example.com.",
          type: 50,
          TTL: 300,
          data: "1 0 12 AABBCCDD OJRC4PR5PQSJIFQVAM390A7A6MPS5LCE A RRSIG"
        }
      ]
    })
  });
  assert.equal(
    nsec3WildcardOverlappingIntervals.results[0].nsec3NameErrorProof.status,
    "wildcard-evidence-unavailable"
  );
  assert.equal(
    nsec3WildcardOverlappingIntervals.results[0].nsec3NameErrorProof.wildcardCoverage.status,
    "ambiguous-evidence"
  );
  assert.equal(
    nsec3WildcardOverlappingIntervals.results[0].nsec3NameErrorProof.wildcardCoverage.reason,
    "MULTIPLE_NSEC3_INTERVALS_COVER_TARGET_HASH"
  );
  assert.equal(
    nsec3WildcardOverlappingIntervals.results[0].nsec3NameErrorProof.cryptographicallyValidated,
    false
  );
  assert.equal(
    nsec3WildcardOverlappingIntervals.results[0].nsec3NameErrorProof.proofComplete,
    false
  );

  const nsec3WildcardExactOwnerOverlap = await service.lookup("alpha.beta.example.com", {
    types: ["A"],
    fetchImpl: async () => response({
      Status: 3,
      AD: false,
      CD: false,
      Question: [{ name: "alpha.beta.example.com.", type: 1 }],
      Authority: [
        {
          name: "example.com.",
          type: 6,
          TTL: 300,
          data: "ns.example.com. hostmaster.example.com. 1 3600 600 86400 300"
        },
        {
          name: "example.com.",
          type: 51,
          TTL: 300,
          data: "1 0 12 AABBCCDD"
        },
        {
          name: "OOIS0F53AMKE3K6DNGIOS5KLBLT6IK7G.example.com.",
          type: 50,
          TTL: 300,
          data: "1 0 12 AABBCCDD OOIS0F53AMKE3K6DNGIOS5KLBLT6IK7H NS SOA RRSIG"
        },
        {
          name: "JQT0PEGOSSQP26113D12N11NJSUQUV8O.example.com.",
          type: 50,
          TTL: 300,
          data: "1 0 12 AABBCCDD JQT0PEGOSSQP26113D12N11NJSUQUV8Q A RRSIG"
        },
        {
          name: "JQT0PEGOSSQP26113D12N11NJSUQUV8O.example.com.",
          type: 50,
          TTL: 300,
          data: "1 0 12 AABBCCDD JQT0PEGOSSQP26113D12N11NJSUQUV8Q A RRSIG"
        },
        {
          name: "OJRC4PR5PQSJIFQVAM390A7A6MPS5LCC.example.com.",
          type: 50,
          TTL: 300,
          data: "1 0 12 AABBCCDD OJRC4PR5PQSJIFQVAM390A7A6MPS5LCD A RRSIG"
        },
        {
          name: "OJRC4PR5PQSJIFQVAM390A7A6MPS5LCB.example.com.",
          type: 50,
          TTL: 300,
          data: "1 1 12 AABBCCDD OJRC4PR5PQSJIFQVAM390A7A6MPS5LCD A RRSIG"
        }
      ]
    })
  });
  assert.equal(
    nsec3WildcardExactOwnerOverlap.results[0].nsec3NameErrorProof.status,
    "wildcard-evidence-unavailable"
  );
  assert.equal(
    nsec3WildcardExactOwnerOverlap.results[0].nsec3NameErrorProof.wildcardCoverage.status,
    "ambiguous-evidence"
  );
  assert.equal(
    nsec3WildcardExactOwnerOverlap.results[0].nsec3NameErrorProof.wildcardCoverage.reason,
    "NSEC3_EXACT_OWNER_OVERLAPPED_BY_INTERVAL"
  );
  assert.equal(
    nsec3WildcardExactOwnerOverlap.results[0].nsec3NameErrorProof.cryptographicallyValidated,
    false
  );
  assert.equal(
    nsec3WildcardExactOwnerOverlap.results[0].nsec3NameErrorProof.proofComplete,
    false
  );

  const nsec3CoveredNxdomain = await service.lookup("alpha.beta.example.com", {
    types: ["A"],
    fetchImpl: async () => response({
      Status: 3,
      AD: true,
      CD: false,
      Question: [{ name: "alpha.beta.example.com.", type: 1 }],
      Authority: [
        {
          name: "example.com.",
          type: 6,
          TTL: 300,
          data: "ns.example.com. hostmaster.example.com. 1 3600 600 86400 300"
        },
        {
          name: "example.com.",
          type: 51,
          TTL: 300,
          data: "1 0 12 AABBCCDD"
        },
        {
          name: "OOIS0F53AMKE3K6DNGIOS5KLBLT6IK7G.example.com.",
          type: 50,
          TTL: 300,
          data: "1 0 12 AABBCCDD OOIS0F53AMKE3K6DNGIOS5KLBLT6IK7G NS SOA RRSIG"
        }
      ]
    })
  });
  assert.equal(nsec3CoveredNxdomain.results[0].outcome, "nxdomain");
  assert.equal(nsec3CoveredNxdomain.results[0].resolverAuthenticatedData, true);
  assert.equal(nsec3CoveredNxdomain.results[0].resolverAdPolicyStatus, "not-independently-assessed");
  assert.equal(nsec3CoveredNxdomain.results[0].resolverCheckingMode, "not-disabled");
  assert.equal(nsec3CoveredNxdomain.results[0].dnssecValidation, "not-performed");
  assert.equal(nsec3CoveredNxdomain.results[0].nsec3Coverage.status, "covered");
  assert.equal(
    nsec3CoveredNxdomain.results[0].nsec3ClosestEncloserProof.status,
    "structural-proof-candidate"
  );
  assert.equal(
    nsec3CoveredNxdomain.results[0].nsec3ClosestEncloserProof.closestEncloser,
    "example.com"
  );
  assert.equal(
    nsec3CoveredNxdomain.results[0].nsec3ClosestEncloserProof.nextCloserName,
    "beta.example.com"
  );
  assert.equal(
    nsec3CoveredNxdomain.results[0].nsec3ClosestEncloserProof.cryptographicallyValidated,
    false
  );
  assert.equal(
    nsec3CoveredNxdomain.results[0].nsec3ClosestEncloserProof.proofComplete,
    false
  );
  assert.equal(nsec3CoveredNxdomain.results[0].nsec3NameErrorProof.status,
    "structural-name-error-proof-candidate");
  assert.equal(nsec3CoveredNxdomain.results[0].nsec3NameErrorProof.wildcardName,
    "*.example.com");
  assert.equal(nsec3CoveredNxdomain.results[0].nsec3NameErrorProof.proofComplete, false);
  assert.equal(nsec3CoveredNxdomain.results[0].nsec3Coverage.cryptographicallyValidated, false);
  assert.equal(nsec3CoveredNxdomain.results[0].nsec3Coverage.proofComplete, false);
  assert.equal(
    nsec3CoveredNxdomain.results[0].nsec3ParameterConsistency.status,
    "consistent"
  );
  assert.equal(
    nsec3CoveredNxdomain.results[0].nsec3ParameterConsistency.parameterAgreement,
    "matched"
  );
  assert.equal(
    nsec3CoveredNxdomain.results[0].nsec3ParameterConsistency.cryptographicallyValidated,
    false
  );
  assert.match(
    service.format(nsec3CoveredNxdomain),
    /NSEC3 closest-encloser \(structural, unverified\): example.com/
  );
  assert.match(
    service.format(nsec3CoveredNxdomain),
    /NSEC3 parameter consistency \(configuration metadata, unverified\): consistent/
  );
  const nsec3ResolverAdReport = service.format(nsec3CoveredNxdomain);
  assert.match(nsec3ResolverAdReport, /Resolver AD assertion: set/);
  assert.match(nsec3ResolverAdReport, /Local DNSSEC validation: not performed/);
  assert.match(
    nsec3ResolverAdReport,
    /NSEC3 name-error proof is not cryptographically validated; NXDOMAIN has not been independently authenticated\./
  );
  assert.doesNotMatch(
    nsec3ResolverAdReport,
    /DNSSEC validation: secure|cryptographically validated: true|proofComplete: true/i,
    "A resolver AD assertion must not be promoted into local DNSSEC validation."
  );

  // RFC 5155 §§8.3-8.4: when an Opt-Out span covers the next-closer name,
  // the response can establish only a closest provable encloser. The
  // wildcard denial must still be covered by an NSEC3 RR.
  const nsec3OptOutNxdomain = await service.lookup("alpha.beta.example.com", {
    types: ["A"],
    fetchImpl: async () => response({
      Status: 3,
      AD: false,
      CD: false,
      Question: [{ name: "alpha.beta.example.com.", type: 1 }],
      Authority: [
        {
          name: "example.com.",
          type: 6,
          TTL: 300,
          data: "ns.example.com. hostmaster.example.com. 1 3600 600 86400 300"
        },
        {
          name: "example.com.",
          type: 51,
          TTL: 300,
          data: "1 0 12 AABBCCDD"
        },
        {
          name: "OOIS0F53AMKE3K6DNGIOS5KLBLT6IK7G.example.com.",
          type: 50,
          TTL: 300,
          data: "1 0 12 AABBCCDD OOIS0F53AMKE3K6DNGIOS5KLBLT6IK7H NS SOA RRSIG"
        },
        {
          name: "JQT0PEGOSSQP26113D12N11NJSUQUV8O.example.com.",
          type: 50,
          TTL: 300,
          data: "1 1 12 AABBCCDD JQT0PEGOSSQP26113D12N11NJSUQUV8Q A RRSIG"
        },
        {
          name: "OJRC4PR5PQSJIFQVAM390A7A6MPS5LCB.example.com.",
          type: 50,
          TTL: 300,
          data: "1 0 12 AABBCCDD OJRC4PR5PQSJIFQVAM390A7A6MPS5LCD A RRSIG"
        }
      ]
    })
  });
  assert.equal(nsec3OptOutNxdomain.results[0].outcome, "nxdomain");
  assert.equal(nsec3OptOutNxdomain.results[0].resolverAuthenticatedData, false);
  assert.equal(nsec3OptOutNxdomain.results[0].resolverAdPolicyStatus, "not-asserted");
  assert.equal(
    nsec3OptOutNxdomain.results[0].nsec3ParameterConsistency.parameterAgreement,
    "matched"
  );
  assert.equal(
    nsec3OptOutNxdomain.results[0].nsec3ClosestEncloserProof.status,
    "structural-proof-candidate"
  );
  assert.equal(
    nsec3OptOutNxdomain.results[0].nsec3ClosestEncloserProof.closestEncloser,
    null
  );
  assert.equal(
    nsec3OptOutNxdomain.results[0].nsec3ClosestEncloserProof.closestProvableEncloser,
    "example.com"
  );
  assert.equal(nsec3OptOutNxdomain.results[0].nsec3ClosestEncloserProof.optOut, true);
  assert.equal(
    nsec3OptOutNxdomain.results[0].nsec3NameErrorProof.status,
    "structural-name-error-proof-candidate"
  );
  assert.equal(
    nsec3OptOutNxdomain.results[0].nsec3NameErrorProof.wildcardCoverage.status,
    "covered"
  );
  assert.equal(
    nsec3OptOutNxdomain.results[0].nsec3NameErrorProof.wildcardCoverage.matchedRecord.optOut,
    false
  );
  assert.equal(nsec3OptOutNxdomain.results[0].nsec3NameErrorProof.cryptographicallyValidated, false);
  assert.equal(nsec3OptOutNxdomain.results[0].nsec3NameErrorProof.proofComplete, false);
  assert.match(
    service.format(nsec3OptOutNxdomain),
    /NSEC3 next-closer coverage has Opt-Out set: an insecure delegation may exist/
  );
  assert.match(
    service.format(nsec3OptOutNxdomain),
    /NSEC3 name-error proof is not cryptographically validated/
  );

  // Separate the RFC 5155 §9.2 trigger (next-closer Opt-Out) from
  // a wildcard-denial record that independently carries the Opt-Out bit.
  const nsec3WildcardOptOutOnlyAd = await service.lookup("alpha.beta.example.com", {
    types: ["A"],
    fetchImpl: async () => response({
      Status: 3,
      AD: true,
      CD: false,
      Question: [{ name: "alpha.beta.example.com.", type: 1 }],
      Authority: [
        {
          name: "example.com.",
          type: 6,
          TTL: 300,
          data: "ns.example.com. hostmaster.example.com. 1 3600 600 86400 300"
        },
        {
          name: "example.com.",
          type: 51,
          TTL: 300,
          data: "1 0 12 AABBCCDD"
        },
        {
          name: "OOIS0F53AMKE3K6DNGIOS5KLBLT6IK7G.example.com.",
          type: 50,
          TTL: 300,
          data: "1 0 12 AABBCCDD OOIS0F53AMKE3K6DNGIOS5KLBLT6IK7H NS SOA RRSIG"
        },
        {
          name: "JQT0PEGOSSQP26113D12N11NJSUQUV8O.example.com.",
          type: 50,
          TTL: 300,
          data: "1 0 12 AABBCCDD JQT0PEGOSSQP26113D12N11NJSUQUV8Q A RRSIG"
        },
        {
          name: "OJRC4PR5PQSJIFQVAM390A7A6MPS5LCB.example.com.",
          type: 50,
          TTL: 300,
          data: "1 1 12 AABBCCDD OJRC4PR5PQSJIFQVAM390A7A6MPS5LCD A RRSIG"
        }
      ]
    })
  });
  assert.equal(nsec3WildcardOptOutOnlyAd.results[0].outcome, "nxdomain");
  assert.equal(nsec3WildcardOptOutOnlyAd.results[0].resolverAuthenticatedData, true);
  assert.equal(
    nsec3WildcardOptOutOnlyAd.results[0].nsec3ClosestEncloserProof.status,
    "structural-proof-candidate"
  );
  assert.equal(nsec3WildcardOptOutOnlyAd.results[0].nsec3ClosestEncloserProof.optOut, false);
  assert.equal(
    nsec3WildcardOptOutOnlyAd.results[0].nsec3NameErrorProof.status,
    "wildcard-denial-inconclusive-opt-out"
  );
  assert.equal(
    nsec3WildcardOptOutOnlyAd.results[0].nsec3NameErrorProof.wildcardCoverage.status,
    "covered"
  );
  assert.equal(
    nsec3WildcardOptOutOnlyAd.results[0].nsec3NameErrorProof.wildcardCoverage.matchedRecord.optOut,
    true
  );
  assert.equal(
    nsec3WildcardOptOutOnlyAd.results[0].resolverAdPolicyStatus,
    "not-independently-assessed"
  );
  assert.equal(nsec3WildcardOptOutOnlyAd.results[0].nsec3NameErrorProof.cryptographicallyValidated, false);
  assert.equal(nsec3WildcardOptOutOnlyAd.results[0].nsec3NameErrorProof.proofComplete, false);
  assert.match(
    service.format(nsec3WildcardOptOutOnlyAd),
    /NSEC3 wildcard denial inconclusive/
  );
  assert.doesNotMatch(
    service.format(nsec3WildcardOptOutOnlyAd),
    /conflict-with-rfc5155-section-9\.2/
  );

  const nsec3CombinedOptOutAd = await service.lookup("alpha.beta.example.com", {
    types: ["A"],
    fetchImpl: async () => response({
      Status: 3,
      AD: true,
      CD: false,
      Question: [{ name: "alpha.beta.example.com.", type: 1 }],
      Authority: [
        {
          name: "example.com.",
          type: 6,
          TTL: 300,
          data: "ns.example.com. hostmaster.example.com. 1 3600 600 86400 300"
        },
        {
          name: "example.com.",
          type: 51,
          TTL: 300,
          data: "1 0 12 AABBCCDD"
        },
        {
          name: "OOIS0F53AMKE3K6DNGIOS5KLBLT6IK7G.example.com.",
          type: 50,
          TTL: 300,
          data: "1 0 12 AABBCCDD OOIS0F53AMKE3K6DNGIOS5KLBLT6IK7H NS SOA RRSIG"
        },
        {
          name: "JQT0PEGOSSQP26113D12N11NJSUQUV8O.example.com.",
          type: 50,
          TTL: 300,
          data: "1 1 12 AABBCCDD JQT0PEGOSSQP26113D12N11NJSUQUV8Q A RRSIG"
        },
        {
          name: "OJRC4PR5PQSJIFQVAM390A7A6MPS5LCB.example.com.",
          type: 50,
          TTL: 300,
          data: "1 1 12 AABBCCDD OJRC4PR5PQSJIFQVAM390A7A6MPS5LCD A RRSIG"
        }
      ]
    })
  });
  assert.equal(nsec3CombinedOptOutAd.results[0].outcome, "nxdomain");
  assert.equal(nsec3CombinedOptOutAd.results[0].resolverAuthenticatedData, true);
  assert.equal(
    nsec3CombinedOptOutAd.results[0].resolverAdPolicyStatus,
    "conflict-with-rfc5155-section-9.2"
  );
  assert.equal(
    nsec3CombinedOptOutAd.results[0].nsec3ClosestEncloserProof.status,
    "structural-proof-candidate"
  );
  assert.equal(nsec3CombinedOptOutAd.results[0].nsec3ClosestEncloserProof.optOut, true);
  assert.equal(
    nsec3CombinedOptOutAd.results[0].nsec3NameErrorProof.status,
    "wildcard-denial-inconclusive-opt-out"
  );
  assert.equal(
    nsec3CombinedOptOutAd.results[0].nsec3NameErrorProof.wildcardCoverage.status,
    "covered"
  );
  assert.equal(
    nsec3CombinedOptOutAd.results[0].nsec3NameErrorProof.wildcardCoverage.matchedRecord.optOut,
    true
  );
  assert.equal(nsec3CombinedOptOutAd.results[0].nsec3NameErrorProof.cryptographicallyValidated, false);
  assert.equal(nsec3CombinedOptOutAd.results[0].nsec3NameErrorProof.proofComplete, false);
  assert.match(
    service.format(nsec3CombinedOptOutAd),
    /Resolver AD \/ NSEC3 policy consistency: conflict-with-rfc5155-section-9\.2/
  );
  assert.match(
    service.format(nsec3CombinedOptOutAd),
    /NSEC3 wildcard denial inconclusive/
  );

  const nsec3ParamNotObserved = await service.lookup("alpha.beta.example.com", {
    types: ["A"],
    fetchImpl: async () => response({
      Status: 3,
      Question: [{ name: "alpha.beta.example.com.", type: 1 }],
      Authority: [
        {
          name: "example.com.",
          type: 6,
          TTL: 300,
          data: "ns.example.com. hostmaster.example.com. 1 3600 600 86400 300"
        },
        {
          name: "OOIS0F53AMKE3K6DNGIOS5KLBLT6IK7G.example.com.",
          type: 50,
          TTL: 300,
          data: "1 0 12 AABBCCDD OOIS0F53AMKE3K6DNGIOS5KLBLT6IK7G NS SOA RRSIG"
        }
      ]
    })
  });
  assert.equal(
    nsec3ParamNotObserved.results[0].nsec3ParameterConsistency.status,
    "nsec3param-not-observed"
  );
  assert.equal(
    nsec3ParamNotObserved.results[0].nsec3ParameterConsistency.parameterAgreement,
    "not-observed"
  );
  assert.equal(nsec3ParamNotObserved.results[0].nsec3StructuralAnalysisBlocked, false);
  assert.equal(nsec3ParamNotObserved.results[0].nsec3Coverage.status, "covered");
  assert.equal(
    nsec3ParamNotObserved.results[0].nsec3ClosestEncloserProof.status,
    "structural-proof-candidate"
  );
  assert.equal(
    nsec3ParamNotObserved.results[0].nsec3ClosestEncloserProof.cryptographicallyValidated,
    false
  );

  // RFC 5155 §4.1.2: every non-zero NSEC3PARAM Flags value MUST be ignored.
  // Use reserved-bit value 2 to distinguish this from NSEC3's Opt-Out flag.
  // Ignored configuration metadata must not block response-local analysis.
  const nsec3ParamIgnoredAtIntegration = await service.lookup("alpha.beta.example.com", {
    types: ["A"],
    fetchImpl: async () => response({
      Status: 3,
      Question: [{ name: "alpha.beta.example.com.", type: 1 }],
      Authority: [
        {
          name: "example.com.",
          type: 6,
          TTL: 300,
          data: "ns.example.com. hostmaster.example.com. 1 3600 600 86400 300"
        },
        {
          name: "example.com.",
          type: 51,
          TTL: 300,
          data: "1 2 12 AABBCCDD"
        },
        {
          name: "OOIS0F53AMKE3K6DNGIOS5KLBLT6IK7G.example.com.",
          type: 50,
          TTL: 300,
          data: "1 0 12 AABBCCDD OOIS0F53AMKE3K6DNGIOS5KLBLT6IK7G NS SOA RRSIG"
        }
      ]
    })
  });
  assert.equal(
    nsec3ParamIgnoredAtIntegration.results[0].nsec3ParameterConsistency.status,
    "nsec3param-ignored"
  );
  assert.equal(
    nsec3ParamIgnoredAtIntegration.results[0].nsec3ParameterConsistency.parameterAgreement,
    "ignored"
  );
  assert.equal(
    nsec3ParamIgnoredAtIntegration.results[0].nsec3ParameterConsistency.ignoredNsec3paramCount,
    1
  );
  assert.equal(
    nsec3ParamIgnoredAtIntegration.results[0].nsec3StructuralAnalysisBlocked,
    false
  );
  assert.equal(
    nsec3ParamIgnoredAtIntegration.results[0].nsec3Coverage.status,
    "covered"
  );
  assert.equal(
    nsec3ParamIgnoredAtIntegration.results[0].nsec3Coverage.cryptographicallyValidated,
    false
  );

  // RFC 5155 §7.2: an NSEC3 RR with undefined flag bits is ignored.
  // The response must not manufacture structural coverage from ignored records.
  const nsec3UnknownFlagsAtIntegration = await service.lookup("alpha.beta.example.com", {
    types: ["A"],
    fetchImpl: async () => response({
      Status: 3,
      Question: [{ name: "alpha.beta.example.com.", type: 1 }],
      Authority: [
        {
          name: "example.com.",
          type: 6,
          TTL: 300,
          data: "ns.example.com. hostmaster.example.com. 1 3600 600 86400 300"
        },
        {
          name: "example.com.",
          type: 51,
          TTL: 300,
          data: "1 0 12 AABBCCDD"
        },
        {
          name: "OOIS0F53AMKE3K6DNGIOS5KLBLT6IK7G.example.com.",
          type: 50,
          TTL: 300,
          data: "1 2 12 AABBCCDD OOIS0F53AMKE3K6DNGIOS5KLBLT6IK7G NS SOA RRSIG"
        }
      ]
    })
  });
  assert.equal(
    nsec3UnknownFlagsAtIntegration.results[0].nsec3ParameterConsistency.status,
    "nsec3-records-not-observed"
  );
  assert.equal(
    nsec3UnknownFlagsAtIntegration.results[0].nsec3ParameterConsistency.ignoredNsec3RecordCount,
    1
  );
  assert.equal(
    nsec3UnknownFlagsAtIntegration.results[0].nsec3ParameterConsistency.reason,
    "NSEC3_RECORDS_IGNORED_FOR_UNKNOWN_FLAGS"
  );
  assert.equal(
    nsec3UnknownFlagsAtIntegration.results[0].nsec3StructuralAnalysisBlocked,
    true
  );
  assert.equal(nsec3UnknownFlagsAtIntegration.results[0].nsec3Coverage, null);
  assert.equal(nsec3UnknownFlagsAtIntegration.results[0].nsec3ClosestEncloserProof, undefined);
  assert.equal(nsec3UnknownFlagsAtIntegration.results[0].nsec3NameErrorProof, undefined);

  const nsec3ParamOnlyAuthority = await service.lookup("alpha.beta.example.com", {
    types: ["A"],
    fetchImpl: async () => response({
      Status: 3,
      Question: [{ name: "alpha.beta.example.com.", type: 1 }],
      Authority: [
        {
          name: "example.com.",
          type: 6,
          TTL: 300,
          data: "ns.example.com. hostmaster.example.com. 1 3600 600 86400 300"
        },
        {
          name: "example.com.",
          type: 51,
          TTL: 300,
          data: "1 0 12 AABBCCDD"
        }
      ]
    })
  });
  assert.equal(
    nsec3ParamOnlyAuthority.results[0].nsec3ParameterConsistency.status,
    "nsec3-records-not-observed"
  );
  assert.equal(
    nsec3ParamOnlyAuthority.results[0].nsec3ParameterConsistency.parameterAgreement,
    "not-assessable"
  );
  assert.equal(nsec3ParamOnlyAuthority.results[0].nsec3Coverage, null);
  assert.equal(nsec3ParamOnlyAuthority.results[0].nsec3ClosestEncloserProof, undefined);
  assert.equal(nsec3ParamOnlyAuthority.results[0].nsec3NameErrorProof, undefined);

  const nsec3ParamRollover = await service.lookup("alpha.beta.example.com", {
    types: ["A"],
    fetchImpl: async () => response({
      Status: 3,
      Question: [{ name: "alpha.beta.example.com.", type: 1 }],
      Authority: [
        {
          name: "example.com.",
          type: 6,
          TTL: 300,
          data: "ns.example.com. hostmaster.example.com. 1 3600 600 86400 300"
        },
        { name: "example.com.", type: 51, TTL: 300, data: "1 0 10 1122" },
        { name: "example.com.", type: 51, TTL: 300, data: "1 0 12 AABBCCDD" },
        {
          name: "OOIS0F53AMKE3K6DNGIOS5KLBLT6IK7G.example.com.",
          type: 50,
          TTL: 300,
          data: "1 0 12 AABBCCDD OOIS0F53AMKE3K6DNGIOS5KLBLT6IK7G NS SOA RRSIG"
        }
      ]
    })
  });
  assert.equal(nsec3ParamRollover.results[0].nsec3ParameterConsistency.status, "consistent");
  assert.equal(nsec3ParamRollover.results[0].nsec3ParameterConsistency.advertisedParameterSetCount, 2);
  assert.equal(nsec3ParamRollover.results[0].nsec3ParameterConsistency.matchingParameterCount, 1);
  assert.equal(nsec3ParamRollover.results[0].nsec3Coverage.status, "covered");
  assert.equal(nsec3ParamRollover.results[0].nsec3StructuralAnalysisBlocked, false);

  const nsec3ParamMismatch = await service.lookup("alpha.beta.example.com", {
    types: ["A"],
    fetchImpl: async () => response({
      Status: 3,
      Question: [{ name: "alpha.beta.example.com.", type: 1 }],
      Authority: [
        {
          name: "example.com.",
          type: 6,
          TTL: 300,
          data: "ns.example.com. hostmaster.example.com. 1 3600 600 86400 300"
        },
        {
          name: "example.com.",
          type: 51,
          TTL: 300,
          data: "1 0 13 AABBCCDD"
        },
        {
          name: "OOIS0F53AMKE3K6DNGIOS5KLBLT6IK7G.example.com.",
          type: 50,
          TTL: 300,
          data: "1 0 12 AABBCCDD OOIS0F53AMKE3K6DNGIOS5KLBLT6IK7G NS SOA RRSIG"
        }
      ]
    })
  });
  assert.equal(
    nsec3ParamMismatch.results[0].nsec3ParameterConsistency.status,
    "nsec3param-mismatch"
  );
  assert.equal(
    nsec3ParamMismatch.results[0].nsec3ParameterConsistency.chainConsistent,
    true
  );
  assert.equal(nsec3ParamMismatch.results[0].nsec3StructuralAnalysisBlocked, true);
  assert.equal(nsec3ParamMismatch.results[0].nsec3Coverage, null);
  assert.equal(nsec3ParamMismatch.results[0].nsec3ClosestEncloserProof, undefined);
  assert.equal(nsec3ParamMismatch.results[0].nsec3NameErrorProof, undefined);
  assert.match(
    service.format(nsec3ParamMismatch),
    /NSEC3 structural analysis BLOCKED: parameter consistency is mismatched or not assessable/
  );

  // Exercise the parser -> parameter engine -> structural-analysis gate for
  // every member of the NSEC3 parameter tuple, not only Iterations.
  for (const mismatch of [
    { label: "Hash Algorithm", data: "2 0 12 AABBCCDD" },
    { label: "Salt", data: "1 0 12 AABBCCDE" }
  ]) {
    const result = await service.lookup("alpha.beta.example.com", {
      types: ["A"],
      fetchImpl: async () => response({
        Status: 3,
        Question: [{ name: "alpha.beta.example.com.", type: 1 }],
        Authority: [
          {
            name: "example.com.",
            type: 6,
            TTL: 300,
            data: "ns.example.com. hostmaster.example.com. 1 3600 600 86400 300"
          },
          {
            name: "example.com.",
            type: 51,
            TTL: 300,
            data: mismatch.data
          },
          {
            name: "OOIS0F53AMKE3K6DNGIOS5KLBLT6IK7G.example.com.",
            type: 50,
            TTL: 300,
            data: "1 0 12 AABBCCDD OOIS0F53AMKE3K6DNGIOS5KLBLT6IK7G NS SOA RRSIG"
          }
        ]
      })
    });

    assert.equal(
      result.results[0].nsec3ParameterConsistency.status,
      "nsec3param-mismatch",
      mismatch.label + " mismatch must be detected after DNS parsing."
    );
    assert.equal(
      result.results[0].nsec3ParameterConsistency.parameterAgreement,
      "mismatch"
    );
    assert.equal(result.results[0].nsec3StructuralAnalysisBlocked, true);
    assert.equal(result.results[0].nsec3Coverage, null);
    assert.equal(result.results[0].nsec3ClosestEncloserProof, undefined);
    assert.equal(result.results[0].nsec3NameErrorProof, undefined);
  }

  const nsec3MixedChainResponse = await service.lookup("alpha.beta.example.com", {
    types: ["A"],
    fetchImpl: async () => response({
      Status: 3,
      Question: [{ name: "alpha.beta.example.com.", type: 1 }],
      Authority: [
        {
          name: "example.com.",
          type: 6,
          TTL: 300,
          data: "ns.example.com. hostmaster.example.com. 1 3600 600 86400 300"
        },
        { name: "example.com.", type: 51, TTL: 300, data: "1 0 12 AABBCCDD" },
        {
          name: "OOIS0F53AMKE3K6DNGIOS5KLBLT6IK7G.example.com.",
          type: 50,
          TTL: 300,
          data: "1 0 12 AABBCCDD OOIS0F53AMKE3K6DNGIOS5KLBLT6IK7G NS SOA RRSIG"
        },
        {
          name: "11111111111111111111111111111111.example.com.",
          type: 50,
          TTL: 300,
          data: "1 0 12 AABBCCDE 11111111111111111111111111111111 NS SOA RRSIG"
        }
      ]
    })
  });
  assert.equal(
    nsec3MixedChainResponse.results[0].nsec3ParameterConsistency.status,
    "inconsistent-nsec3-parameters"
  );
  assert.equal(nsec3MixedChainResponse.results[0].nsec3ParameterConsistency.chainConsistent, false);
  assert.equal(nsec3MixedChainResponse.results[0].nsec3ParameterConsistency.parameterAgreement, "blocked");
  assert.equal(nsec3MixedChainResponse.results[0].nsec3StructuralAnalysisBlocked, true);
  assert.equal(nsec3MixedChainResponse.results[0].nsec3Coverage, null);

  const nsec3PerResponseChainIsolation = await service.lookup("alpha.beta.example.com", {
    types: ["A", "AAAA"],
    fetchImpl: async requestUrl => {
      const requestedType = new URL(requestUrl).searchParams.get("type");
      if (requestedType === "A") {
        return response({
          Status: 3,
          Question: [{ name: "alpha.beta.example.com.", type: 1 }],
          Authority: [
            {
              name: "example.com.",
              type: 6,
              TTL: 300,
              data: "ns.example.com. hostmaster.example.com. 1 3600 600 86400 300"
            },
            { name: "example.com.", type: 51, TTL: 300, data: "1 0 12 AABBCCDD" },
            {
              name: "OOIS0F53AMKE3K6DNGIOS5KLBLT6IK7G.example.com.",
              type: 50,
              TTL: 300,
              data: "1 0 12 AABBCCDD OOIS0F53AMKE3K6DNGIOS5KLBLT6IK7G NS SOA RRSIG"
            },
            {
              name: "11111111111111111111111111111111.example.com.",
              type: 50,
              TTL: 300,
              data: "1 0 12 AABBCCDE 11111111111111111111111111111111 NS SOA RRSIG"
            }
          ]
        });
      }
      if (requestedType === "AAAA") {
        return response({
          Status: 3,
          Question: [{ name: "alpha.beta.example.com.", type: 28 }],
          Authority: [
            {
              name: "example.com.",
              type: 6,
              TTL: 300,
              data: "ns.example.com. hostmaster.example.com. 1 3600 600 86400 300"
            },
            { name: "example.com.", type: 51, TTL: 300, data: "1 0 0 -" },
            {
              name: "00000000000000000000000000000000.example.com.",
              type: 50,
              TTL: 300,
              data: "1 0 0 - VVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVV NS SOA RRSIG"
            }
          ]
        });
      }
      throw new Error("UNEXPECTED_DNS_QUERY_TYPE");
    }
  });
  assert.equal(nsec3PerResponseChainIsolation.complete, true);
  assert.deepEqual(
    nsec3PerResponseChainIsolation.results.map(result => result.requestedType),
    ["A", "AAAA"]
  );
  assert.equal(nsec3PerResponseChainIsolation.results[0].nsec3ParameterConsistency.status,
    "inconsistent-nsec3-parameters");
  assert.equal(nsec3PerResponseChainIsolation.results[0].nsec3StructuralAnalysisBlocked, true);
  assert.equal(nsec3PerResponseChainIsolation.results[0].nsec3Coverage, null);
  assert.equal(nsec3PerResponseChainIsolation.results[1].nsec3ParameterConsistency.status,
    "consistent");
  assert.equal(nsec3PerResponseChainIsolation.results[1].nsec3ParameterConsistency.parameterAgreement,
    "matched");
  assert.equal(nsec3PerResponseChainIsolation.results[1].nsec3ParameterConsistency.chainParameters.saltHex,
    null);
  assert.equal(nsec3PerResponseChainIsolation.results[1].nsec3StructuralAnalysisBlocked, false);
  assert.equal(nsec3PerResponseChainIsolation.results[1].nsec3Coverage.status, "covered");
  assert.equal(nsec3PerResponseChainIsolation.failures.length, 0);

  const nsec3MisplacedParam = await service.lookup("alpha.beta.example.com", {
    types: ["A"],
    fetchImpl: async () => response({
      Status: 3,
      Question: [{ name: "alpha.beta.example.com.", type: 1 }],
      Authority: [
        {
          name: "example.com.",
          type: 6,
          TTL: 300,
          data: "ns.example.com. hostmaster.example.com. 1 3600 600 86400 300"
        },
        {
          name: "example.com.",
          type: 51,
          TTL: 300,
          data: "1 0 12 AABBCCDD"
        },
        {
          name: "child.example.com.",
          type: 51,
          TTL: 300,
          data: "1 0 12 AABBCCDD"
        },
        {
          name: "OOIS0F53AMKE3K6DNGIOS5KLBLT6IK7G.example.com.",
          type: 50,
          TTL: 300,
          data: "1 0 12 AABBCCDD OOIS0F53AMKE3K6DNGIOS5KLBLT6IK7G NS SOA RRSIG"
        }
      ]
    })
  });
  assert.equal(
    nsec3MisplacedParam.results[0].nsec3ParameterConsistency.status,
    "nsec3param-owner-mismatch"
  );
  assert.equal(
    nsec3MisplacedParam.results[0].nsec3ParameterConsistency.misplacedNsec3paramCount,
    1
  );
  assert.equal(nsec3MisplacedParam.results[0].nsec3StructuralAnalysisBlocked, true);
  assert.equal(nsec3MisplacedParam.results[0].nsec3Coverage, null);

  const aliasTargetNxdomain = await service.lookup("cloudflare.com", {
    types: ["A"],
    fetchImpl: async () => response({
      Status: 3,
      Question: [{ name: "cloudflare.com.", type: 1 }],
      Answer: [{
        name: "cloudflare.com.",
        type: 5,
        TTL: 120,
        data: "missing-target.example.net."
      }]
    })
  });
  assert.equal(aliasTargetNxdomain.results[0].outcome, "alias-target-nxdomain");
  assert.equal(aliasTargetNxdomain.results[0].negativeEvidence.terminalName, "missing-target.example.net");
  assert.equal(aliasTargetNxdomain.records.length, 1);
  assert.equal(aliasTargetNxdomain.negativeAnswers.length, 0);
  assert.equal(aliasTargetNxdomain.aliasTargetNxdomain.length, 1);

  const aliasTargetNxdomainReport = service.format(aliasTargetNxdomain);
  assert.match(
    aliasTargetNxdomainReport,
    /terminal target missing-target\.example\.net was reported nonexistent by the resolver \(not independently validated\)/
  );
  assert.doesNotMatch(
    aliasTargetNxdomainReport,
    /terminal target missing-target\.example\.net does not exist/,
    "A resolver RCODE must not be presented as an independently verified existence proof."
  );

  const liveNsec3AliasNxDomain = service.parseResponse({
    Status: 3,
    TC: false,
    RD: true,
    RA: true,
    AD: true,
    CD: false,
    Question: [{ name: "nxd-rhs-cname.nsec3.uk.", type: 1 }],
    Answer: [
      {
        name: "nxd-rhs-cname.nsec3.uk.",
        type: 5,
        TTL: 300,
        data: "this.does.not.exist.nsec3.uk."
      },
      {
        name: "nxd-rhs-cname.nsec3.uk.",
        type: 46,
        TTL: 300,
        data: "cname 14 3 300 1798650825 1795625361 50209 nsec3.uk. OqL/YEQQFPjmx0en8pYVekkU7J/ifvjgbFlvVkGsd5Pr3mD8jNcn1B2vjmEgfOLTAyKG6wdxlfYwEhD9WXZcOspeAXYDyn6fMrawLHg/1fJwifLjCzNeAD7Qu78QU/nz"
      }
    ],
    Authority: [
      {
        name: "nsec3.uk.",
        type: 6,
        TTL: 900,
        data: "ns.junesta.net.uk. hostmaster.junesta.com. 1795667765 14400 900 2419200 900"
      },
      {
        name: "nsec3.uk.",
        type: 46,
        TTL: 900,
        data: "soa 14 2 86400 1798691765 1795664165 50209 nsec3.uk. 06+YnCycgfMWSG7fYqDqRJquT6FyMNLCeIFc8rZSLK2LVOoxsKbyTtb36rM4IOHjNo6pP6sNY7ed5ciSCjFeVMg+ONmopJKkqZOj4h8+loeB2+Pfvyb3ZT73L0mJhmfh"
      },
      {
        name: "TE876MNU8R2NQR74E1MINODE9L14859Q.nsec3.uk.",
        type: 50,
        TTL: 900,
        data: "1 0 0 - TH1V6CUSEPI102LC8GUGUHOMNU9OJDNR A NS SOA MX TXT AAAA RRSIG DNSKEY NSEC3PARAM CDS CDNSKEY CAA"
      },
      {
        name: "TE876MNU8R2NQR74E1MINODE9L14859Q.nsec3.uk.",
        type: 46,
        TTL: 900,
        data: "nsec3 14 3 900 1798680284 1795655616 50209 nsec3.uk. anMH7CZ603XrY1McA8O4tOAqiDpwD55HGnhhUZawaC5cx3HNPkSiu85E5ejBn1tkl5YZDd8un4ZzMky7nzPuYT87iKoWI2hk5i7xspkgtbmaK82qVRW0ZGcDEx90sskl"
      },
      {
        name: "ACBUQA046EOUI103ES8D7RRF93IMIESS.nsec3.uk.",
        type: 50,
        TTL: 900,
        data: "1 0 0 - BGVAU48QF8MIP7D1LK6T714PN3PMH5D9"
      },
      {
        name: "ACBUQA046EOUI103ES8D7RRF93IMIESS.nsec3.uk.",
        type: 46,
        TTL: 900,
        data: "nsec3 14 3 900 1798659014 1795632051 50209 nsec3.uk. QialRBNAOrxMpFsCCSKMG1jTVRNZm/9g9qlY0EqFmDCSpUiVaoQhsLnTArXnEXni+s3NWgHtxkMR71zLRXzpg0pyJN40WFUbaxvsuW5KCIX5YE0f/D6xdx8mftdVlJzH"
      },
      {
        name: "SIIVF9CB0GUDEEVU8VNDLR7RVHF9USL5.nsec3.uk.",
        type: 50,
        TTL: 900,
        data: "1 0 0 - T26RQBM0NG4ICUQUORUO3U0PP797EE52 TXT RRSIG"
      },
      {
        name: "SIIVF9CB0GUDEEVU8VNDLR7RVHF9USL5.nsec3.uk.",
        type: 46,
        TTL: 900,
        data: "nsec3 14 3 900 1798689928 1795664165 50209 nsec3.uk. 01RBu145e8DiffE7sEPd7s/Id380k+XzN/EDKhiJHCCmSDin2BA0m9EtZ5D/9qbHQSTug+prlSdatZ2n/f4VaA8QZmXfHrpG8g7n74ARGRdoX2NXkIPXdGGTYkm1JFIl"
      }
    ]
  }, "A", "nxd-rhs-cname.nsec3.uk");
  assert.equal(liveNsec3AliasNxDomain.outcome, "alias-target-nxdomain");
  assert.equal(liveNsec3AliasNxDomain.resolverAuthenticatedData, true);
  assert.equal(liveNsec3AliasNxDomain.records.length, 1);
  assert.equal(liveNsec3AliasNxDomain.dnssecRecords.length, 1);
  assert.equal(liveNsec3AliasNxDomain.authorityRecords.length, 8);
  assert.equal(
    liveNsec3AliasNxDomain.authorityRecords.filter(record => record.type === "NSEC3").length,
    3
  );
  const firstNsec3 = liveNsec3AliasNxDomain.authorityRecords.find(record => record.type === "NSEC3");
  assert.equal(firstNsec3.nsec3.hashAlgorithm, 1);
  assert.equal(firstNsec3.nsec3.hashAlgorithmSupported, true);
  assert.equal(firstNsec3.nsec3.flags, 0);
  assert.equal(firstNsec3.nsec3.optOut, false);
  assert.equal(firstNsec3.nsec3.iterations, 0);
  assert.equal(firstNsec3.nsec3.saltHex, null);
  assert.equal(firstNsec3.nsec3.nextHashedOwner.length, 32);
  assert.equal(firstNsec3.nsec3.cryptographicallyValidated, false);
  assert.equal(firstNsec3.nsec3.usable, true);
  assert.equal(firstNsec3.nsec3.ignored, false);
  assert.ok(firstNsec3.nsec3.types.includes("A"));
  const emptyBitmapNsec3 = liveNsec3AliasNxDomain.authorityRecords
    .find(record => record.type === "NSEC3" && record.nsec3.types.length === 0);
  assert.ok(emptyBitmapNsec3, "An empty NSEC3 bitmap must be retained for empty non-terminals.");
  assert.equal(
    liveNsec3AliasNxDomain.authorityRecords.filter(record => record.type === "RRSIG").length,
    4
  );
  assert.match(
    service.format({
      hostname: "nxd-rhs-cname.nsec3.uk",
      records: liveNsec3AliasNxDomain.records,
      results: [liveNsec3AliasNxDomain],
      resolverErrors: [],
      negativeAnswers: [],
      aliasTargetNxdomain: [liveNsec3AliasNxDomain],
      noDataCandidates: [],
      cnameFollowUps: [],
      dnameRecords: [],
      dnssecRecords: liveNsec3AliasNxDomain.dnssecRecords,
      complete: true
    }),
    /Authority-section evidence \(unverified\): 8 records \[SOA, RRSIG, NSEC3\]/
  );


  const liveNsecNxDomain = service.parseResponse({
    Status: 3,
    TC: false,
    RD: true,
    RA: true,
    AD: true,
    CD: false,
    Question: [{ name: "missing.nsec-a.nsec3.uk.", type: 1 }],
    Authority: [
      {
        name: "nsec-a.nsec3.uk.",
        type: 6,
        TTL: 900,
        data: "ns.junesta.net.uk. hostmaster.junesta.com. 2022022874 14400 900 2419200 900"
      },
      {
        name: "nsec-a.nsec3.uk.",
        type: 46,
        TTL: 900,
        data: "soa 8 3 86400 1798525124 1795497524 22055 nsec-a.nsec3.uk. xAiklZmM5CRR8R3fHfXECBJjEJ7D5GWZQi70NgPRT8XInfh1ZE4WPzDtAJr7Zt0SETwdASg04LDs1MEEDtZw7N2dleCfZxh1hMtkKaV0nbmxDbNVeDqQZlRCJJgzsH9W"
      },
      {
        name: "nsec-a.nsec3.uk.",
        type: 47,
        TTL: 900,
        data: "a.nsec-a.nsec3.uk. NS SOA RRSIG NSEC DNSKEY CDS CDNSKEY"
      },
      {
        name: "nsec-a.nsec3.uk.",
        type: 46,
        TTL: 900,
        data: "nsec 8 3 900 1798523190 1795497524 22055 nsec-a.nsec3.uk. xe/nCIPugJHrbKGtjMfAkm45lBg+Svi/ZC52eF9W6C7KoBM9KSCItPIJTeQKg00oYcDCFdBz9qxazcAH5NsYDsaoBZSdg3AtSjrZ7y+WQxnp0Eraa0V7nfCT8DDRUHLC"
      },
      {
        name: "m.nsec-a.nsec3.uk.",
        type: 47,
        TTL: 900,
        data: "z.nsec-a.nsec3.uk. NS DS RRSIG NSEC"
      },
      {
        name: "m.nsec-a.nsec3.uk.",
        type: 46,
        TTL: 900,
        data: "nsec 8 4 900 1798523190 1795497524 22055 nsec-a.nsec3.uk. Kj3A4V+j9ueYWeMH2gR3Jm2odtwSwLnAXheTFtF98pU1tw7D4M+BJs6ht4UHXfXEmi9i0noOCKehSnHkqLUSYm657K+ecMByivn1GPei19T6rzaQP3l+vXAq7XoTeBnO"
      }
    ]
  }, "A", "missing.nsec-a.nsec3.uk");
  assert.equal(liveNsecNxDomain.outcome, "nxdomain");
  assert.equal(liveNsecNxDomain.resolverAuthenticatedData, true);
  assert.equal(liveNsecNxDomain.authorityRecords.length, 6);
  assert.equal(
    liveNsecNxDomain.authorityRecords.filter(record => record.type === "NSEC").length,
    2
  );
  const firstNsec = liveNsecNxDomain.authorityRecords.find(record => record.type === "NSEC");
  assert.equal(firstNsec.nsec.nextDomainName, "a.nsec-a.nsec3.uk");
  assert.ok(firstNsec.nsec.types.includes("NS"));
  assert.ok(firstNsec.nsec.types.includes("NSEC"));
  assert.equal(
    liveNsecNxDomain.authorityRecords.filter(record => record.type === "RRSIG").length,
    3
  );

  assert.throws(
    () => service.parseResponse({
      Status: 3,
      Question: [{ name: "missing.example.net.", type: 1 }],
      Authority: [{ name: "example.net.", type: 47, TTL: 900, data: "bad..name NS SOA" }]
    }, "A", "missing.example.net"),
    error => error.message === "DNS_NSEC_RDATA_INVALID",
    "Malformed NSEC next-domain names must be rejected."
  );
  assert.throws(
    () => service.parseResponse({
      Status: 3,
      Question: [{ name: "missing.example.net.", type: 1 }],
      Authority: [{ name: "example.net.", type: 47, TTL: 900, data: "next.example.net. NS ns" }]
    }, "A", "missing.example.net"),
    error => error.message === "DNS_NSEC_RDATA_INVALID",
    "Duplicate NSEC type bitmap entries must be rejected."
  );
  const nsec3Param = service.parseResponse({
    Status: 3,
    Question: [{ name: "missing.example.net.", type: 1 }],
    Authority: [{
      name: "example.net.",
      type: 51,
      TTL: 900,
      data: "1 0 0 -"
    }]
  }, "A", "missing.example.net");
  assert.equal(nsec3Param.authorityRecords[0].nsec3param.hashAlgorithm, 1);
  assert.equal(nsec3Param.authorityRecords[0].nsec3param.flags, 0);
  assert.equal(nsec3Param.authorityRecords[0].nsec3param.iterations, 0);
  assert.equal(nsec3Param.authorityRecords[0].nsec3param.saltHex, null);
  assert.equal(nsec3Param.authorityRecords[0].nsec3, null);
  assert.equal(nsec3Param.authorityRecords[0].nsec3param.usable, true);
  assert.equal(nsec3Param.authorityRecords[0].nsec3param.ignored, false);

  const ignoredNsec3Param = service.parseResponse({
    Status: 3,
    Question: [{ name: "missing.example.net.", type: 1 }],
    Authority: [{
      name: "example.net.",
      type: 51,
      TTL: 900,
      data: "1 1 0 -"
    }]
  }, "A", "missing.example.net");
  assert.equal(ignoredNsec3Param.authorityRecords[0].nsec3param.flags, 1);
  assert.equal(ignoredNsec3Param.authorityRecords[0].nsec3param.usable, false);
  assert.equal(ignoredNsec3Param.authorityRecords[0].nsec3param.ignored, true);
  assert.equal(
    ignoredNsec3Param.authorityRecords[0].nsec3param.ignoreReason,
    "NSEC3PARAM_FLAGS_NONZERO_IGNORED"
  );

  assert.throws(
    () => service.parseResponse({
      Status: 3,
      Question: [{ name: "missing.example.net.", type: 1 }],
      Authority: [{
        name: "example.net.",
        type: 51,
        TTL: 900,
        data: "1 256 0 -"
      }]
    }, "A", "missing.example.net"),
    error => error.message === "DNS_NSEC3PARAM_RDATA_INVALID",
    "NSEC3PARAM Flags is an unsigned 8-bit field."
  );

  assert.throws(
    () => service.parseResponse({
      Status: 3,
      Question: [{ name: "missing.example.net.", type: 1 }],
      Authority: [{
        name: "example.net.",
        type: 51,
        TTL: 900,
        data: "1 0 0 ABC"
      }]
    }, "A", "missing.example.net"),
    error => error.message === "DNS_NSEC3PARAM_RDATA_INVALID",
    "NSEC3PARAM salt must be even-length hexadecimal or '-'."
  );

  assert.throws(
    () => service.parseResponse({
      Status: 3,
      Question: [{ name: "missing.example.net.", type: 1 }],
      Authority: [{
        name: "example.net.",
        type: 51,
        TTL: 900,
        data: "1 0 0 - extra"
      }]
    }, "A", "missing.example.net"),
    error => error.message === "DNS_NSEC3PARAM_RDATA_INVALID",
    "NSEC3PARAM presentation must contain exactly four fields."
  );

  assert.throws(
    () => service.parseResponse({
      Status: 3,
      Question: [{ name: "missing.example.net.", type: 1 }],
      Authority: [{
        name: "0123456789ABCDEFGHIJKLMNOPQRSTUV.example.net.",
        type: 50, TTL: 900,
        data: "1 0 0 - 0123456789ABCDEFGHIJKLMNOPQRSTUV A NSEC3 RRSIG"
      }]
    }, "A", "missing.example.net"),
    error => error.message === "DNS_NSEC3_RDATA_INVALID",
    "RFC 5155 §7.1 forbids NSEC3 in its own Type Bit Maps."
  );

  const nsec3OptOut = service.parseResponse({
    Status: 3,
    Question: [{ name: "missing.example.net.", type: 1 }],
    Authority: [{
      name: "0123456789ABCDEFGHIJKLMNOPQRSTUV.example.net.",
      type: 50,
      TTL: 900,
      data: "1 1 0 - 0123456789ABCDEFGHIJKLMNOPQRSTUV A NS"
    }]
  }, "A", "missing.example.net");
  assert.equal(nsec3OptOut.authorityRecords[0].nsec3.optOut, true);
  assert.equal(nsec3OptOut.authorityRecords[0].nsec3.flags, 1);
  assert.equal(nsec3OptOut.authorityRecords[0].nsec3.cryptographicallyValidated, false);

  const nsec3UnknownAlgorithm = service.parseResponse({
    Status: 3,
    Question: [{ name: "missing.example.net.", type: 1 }],
    Authority: [{
      name: "0123456789ABCDEFGHIJKLMNOPQRSTUV.example.net.",
      type: 50,
      TTL: 900,
      data: "2 0 0 - ABCG A NS"
    }]
  }, "A", "missing.example.net");
  assert.equal(nsec3UnknownAlgorithm.authorityRecords[0].nsec3.hashAlgorithm, 2);
  assert.equal(nsec3UnknownAlgorithm.authorityRecords[0].nsec3.hashAlgorithmSupported, false);
  assert.equal(nsec3UnknownAlgorithm.authorityRecords[0].nsec3.cryptographicallyValidated, false);

  const ignoredNsec3Flags = service.parseResponse({
    Status: 3,
    Question: [{ name: "missing.example.net.", type: 1 }],
    Authority: [{
      name: "0123456789ABCDEFGHIJKLMNOPQRSTUV.example.net.",
      type: 50,
      TTL: 900,
      data: "1 2 0 - 0123456789ABCDEFGHIJKLMNOPQRSTUV A NS"
    }]
  }, "A", "missing.example.net");
  const ignoredNsec3Record = ignoredNsec3Flags.authorityRecords[0].nsec3;
  assert.equal(ignoredNsec3Record.flags, 2);
  assert.equal(ignoredNsec3Record.optOut, false);
  assert.equal(ignoredNsec3Record.usable, false);
  assert.equal(ignoredNsec3Record.ignored, true);
  assert.equal(ignoredNsec3Record.ignoreReason, "NSEC3_UNKNOWN_FLAGS_IGNORED");
  assert.throws(
    () => service.parseResponse({
      Status: 3,
      Question: [{ name: "missing.example.net.", type: 1 }],
      Authority: [{ name: "0123456789ABCDEFGHIJKLMNOPQRSTUV.example.net.", type: 50, TTL: 900, data: "1 0 0 A 0123456789ABCDEFGHIJKLMNOPQRSTUV A NS" }]
    }, "A", "missing.example.net"),
    error => error.message === "DNS_NSEC3_RDATA_INVALID",
    "Odd-length NSEC3 salt hex must be rejected."
  );
  assert.throws(
    () => service.parseResponse({
      Status: 3,
      Question: [{ name: "missing.example.net.", type: 1 }],
      Authority: [{ name: "0123456789ABCDEFGHIJKLMNOPQRSTUV.example.net.", type: 50, TTL: 900, data: "1 0 0 - 0123456789ABCDEFGHIJKLMNOPQRSTU! A NS" }]
    }, "A", "missing.example.net"),
    error => error.message === "DNS_NSEC3_RDATA_INVALID",
    "Non-base32hex NSEC3 next hashes must be rejected."
  );

  assert.throws(
    () => service.parseResponse({
      Status: 3,
      Question: [{ name: "missing.example.net.", type: 1 }],
      Authority: [{ name: "example.net.", type: 47, TTL: 900, data: "next.example.net. A TYPE1" }]
    }, "A", "missing.example.net"),
    error => error.message === "DNS_NSEC_RDATA_INVALID",
    "NSEC type bitmap aliases must not duplicate the same RR type."
  );

  assert.throws(
    () => service.parseResponse({
      Status: 3,
      Question: [{ name: "missing.example.net.", type: 1 }],
      Authority: [{ name: "example.net.", type: 47, TTL: 900, data: "next.example.net. TYPE0" }]
    }, "A", "missing.example.net"),
    error => error.message === "DNS_NSEC_RDATA_INVALID",
    "Reserved DNS RR type zero must not appear in an NSEC bitmap."
  );

  assert.throws(
    () => service.parseResponse({
      Status: 3,
      Question: [{ name: "missing.example.net.", type: 1 }],
      Authority: [{
        name: "0123456789ABCDEFGHIJKLMNOPQRSTUV.example.net.",
        type: 50,
        TTL: 900,
        data: "2 0 0 - AB"
      }]
    }, "A", "missing.example.net"),
    error => error.message === "DNS_NSEC3_RDATA_INVALID",
    "Base32hex encodings with non-zero unused padding bits must be rejected."
  );

  assert.throws(
    () => service.parseResponse({
      Status: 3,
      Question: [{ name: "missing.example.net.", type: 1 }],
      Authority: [{
        name: "0123456789ABCDEFGHIJKLMNOPQRSTUV.example.net.",
        type: 50,
        TTL: 900,
        data: "2 0 0 - A"
      }]
    }, "A", "missing.example.net"),
    error => error.message === "DNS_NSEC3_RDATA_INVALID",
    "An unpadded Base32hex hash shorter than one encoded octet must be rejected."
  );

  const maxLengthNsec3Hash = "A".repeat(408);
  const maxLengthNsec3 = service.parseResponse({
    Status: 3,
    Question: [{ name: "missing.example.net.", type: 1 }],
    Authority: [{
      name: "0123456789ABCDEFGHIJKLMNOPQRSTUV.example.net.",
      type: 50,
      TTL: 900,
      data: "2 0 0 - " + maxLengthNsec3Hash
    }]
  }, "A", "missing.example.net");
  assert.equal(
    maxLengthNsec3.authorityRecords[0].nsec3.nextHashedOwner.length,
    408,
    "A 255-octet next hash has a 408-character unpadded Base32hex representation."
  );

  assert.throws(
    () => service.parseResponse({
      Status: 3,
      Question: [{ name: "missing.example.net.", type: 1 }],
      Authority: [{
        name: "0123456789ABCDEFGHIJKLMNOPQRSTUV.example.net.",
        type: 50,
        TTL: 900,
        data: "2 0 0 - " + "A".repeat(409)
      }]
    }, "A", "missing.example.net"),
    error => error.message === "DNS_NSEC3_RDATA_INVALID",
    "A Base32hex representation longer than the 255-octet field limit must be rejected."
  );

  assert.throws(
    () => service.parseResponse({
      Status: 3,
      Question: [{ name: "missing.example.net.", type: 1 }],
      Authority: [{
        name: "0123456789ABCDEFGHIJKLMNOPQRSTUV.example.net.",
        type: 50,
        TTL: 900,
        data: "2 0 0 - AB"
      }]
    }, "A", "missing.example.net"),
    error => error.message === "DNS_NSEC3_RDATA_INVALID",
    "Non-zero Base32hex padding bits must be rejected as a non-canonical encoding."
  );

  const authorityRrsigTtlBeforeRrset = service.parseResponse({
    Status: 3,
    Question: [{ name: "missing.example.net.", type: 1 }],
    Authority: [
      { name: "example.net.", type: 6, TTL: 900, data: "ns.example.net. hostmaster.example.net. 1 3600 600 86400 300" },
      { name: "example.net.", type: 46, TTL: 800, data: "SOA 13 2 900 20300101000000 20260101000000 12345 example.net. QUJD" }
    ]
  }, "A", "missing.example.net");
  const authorityRrsigTtlBeforeRrsetReversed = service.parseResponse({
    Status: 3,
    Question: [{ name: "missing.example.net.", type: 1 }],
    Authority: [
      { name: "example.net.", type: 46, TTL: 800, data: "SOA 13 2 900 20300101000000 20260101000000 12345 example.net. QUJD" },
      { name: "example.net.", type: 6, TTL: 900, data: "ns.example.net. hostmaster.example.net. 1 3600 600 86400 300" }
    ]
  }, "A", "missing.example.net");
  assert.equal(authorityRrsigTtlBeforeRrset.authorityRecords[1].ttl, 800);
  assert.equal(authorityRrsigTtlBeforeRrsetReversed.authorityRecords[0].ttl, 800);
  assert.equal(authorityRrsigTtlBeforeRrset.authorityRecords[1].rrsigTypeCovered.originalTTL, 900);

  assert.throws(
    () => service.parseResponse({
      Status: 3,
      Question: [{ name: "missing.example.net.", type: 1 }],
      Authority: [{ name: "example.net.", type: 6, TTL: -1, data: "ns.example.net. hostmaster.example.net. 1 3600 600 86400 300" }]
    }, "A", "missing.example.net"),
    error => error.message === "DNS_AUTHORITY_RECORD_INVALID",
    "Malformed Authority TTL values must be rejected."
  );



  assert.throws(
    () => service.parseResponse({
      Status: 3,
      Question: [{ name: "cloudflare.com.", type: 1 }],
      Answer: [{ name: "cloudflare.com.", type: 1, TTL: 60, data: "192.0.2.143" }]
    }, "A", "cloudflare.com"),
    error => error.message === "DNS_NXDOMAIN_ANSWER_CONFLICT",
    "NXDOMAIN must not be combined with an ordinary requested RRset for the same terminal name."
  );



  const servfail = await service.lookup("cloudflare.com", {
    types: ["A"],
    fetchImpl: async () => response({
      Status: 2,
      Question: [{ name: "cloudflare.com.", type: 1 }],
      Answer: [],
      Comment: "Resolver could not complete the query."
    })
  });
  assert.equal(servfail.complete, true, "A valid SERVFAIL response completed at the transport/protocol layer.");
  assert.equal(servfail.failures.length, 0, "SERVFAIL is not a transport or parser failure.");
  assert.equal(servfail.results[0].outcome, "resolver-error");
  assert.equal(servfail.resolverErrors.length, 1);
  assert.equal(servfail.resolverErrors[0].statusName, "SERVFAIL");
  assert.match(service.format(servfail), /Resolver errors: 1/);
  assert.match(service.format(servfail), /Outcome: resolver-error/);

  const refused = await service.lookup("cloudflare.com", {
    types: ["A"],
    fetchImpl: async () => response({
      Status: 5,
      Question: [{ name: "cloudflare.com.", type: 1 }],
      Answer: []
    })
  });
  assert.equal(refused.complete, true);
  assert.equal(refused.results[0].outcome, "resolver-error");
  assert.equal(refused.resolverErrors[0].statusName, "REFUSED");

  const noData = await service.lookup("cloudflare.com", {
    types: ["A"],
    fetchImpl: async () => response({
      Status: 0,
      Question: [{ name: "cloudflare.com.", type: 1 }],
      Answer: []
    })
  });
  assert.equal(noData.results[0].outcome, "no-data-candidate");
  assert.equal(noData.noDataCandidates.length, 1);
  assert.equal(noData.resolverErrors.length, 0);
  assert.equal(noData.results[0].negativeEvidence.basis, "NOERROR_WITHOUT_REQUESTED_RRSET_IN_ANSWER");
  assert.equal(noData.results[0].negativeEvidence.authoritySection, "empty-or-absent");
  assert.equal(noData.results[0].authorityRecordCount, 0);
  assert.equal(noData.results[0].negativeEvidence.definitive, false);
  assert.match(
    service.format(noData),
    /NODATA candidate: NOERROR with no requested RRset in Answer; Authority records: 0/
  );
  assert.match(
    service.format(noData),
    /NODATA candidates \(not proven by this client\): 1/
  );

  const noDataWithAuthority = await service.lookup("www.cloudflare.com", {
    types: ["CNAME"],
    fetchImpl: async () => response({
      Status: 0,
      Question: [{ name: "www.cloudflare.com.", type: 5 }],
      Answer: [],
      Authority: [
        { name: "www.cloudflare.com.", type: 6, TTL: 300, data: "ns.example.net. hostmaster.example.net. 1 3600 600 86400 300" },
        { name: "www.cloudflare.com.", type: 46, TTL: 300, data: "soa 13 3 300 1796168494 1795988494 34505 www.cloudflare.com. QUJD" },
        { name: "www.cloudflare.com.", type: 47, TTL: 300, data: "next.example.net. A NS SOA RRSIG NSEC" }
      ]
    })
  });
  assert.equal(noDataWithAuthority.results[0].outcome, "no-data-candidate");
  assert.equal(noDataWithAuthority.results[0].authorityRecordCount, 3);
  assert.equal(
    noDataWithAuthority.results[0].negativeEvidence.authoritySection,
    "present-soa-parsed-other-records-uninterpreted"
  );
  assert.equal(noDataWithAuthority.results[0].negativeEvidence.definitive, false);
  assert.match(service.format(noDataWithAuthority), /Authority records: 3/);

  const nsecNoDataProof = await service.lookup("missing.example.com", {
    types: ["A"],
    fetchImpl: async () => response({
      Status: 0,
      Question: [{ name: "missing.example.com.", type: 1 }],
      Answer: [],
      Authority: [
        {
          name: "example.com.",
          type: 6,
          TTL: 300,
          data: "ns.example.com. hostmaster.example.com. 1 3600 600 86400 300"
        },
        {
          name: "missing.example.com.",
          type: 47,
          TTL: 300,
          data: "z.example.com. AAAA RRSIG"
        }
      ]
    })
  });
  assert.equal(nsecNoDataProof.results[0].outcome, "no-data-candidate");
  assert.equal(
    nsecNoDataProof.results[0].nsecNoDataProof.status,
    "structural-nodata-proof-candidate"
  );
  assert.equal(nsecNoDataProof.results[0].nsecNoDataProof.cryptographicallyValidated, false);
  assert.equal(nsecNoDataProof.results[0].nsecNoDataProof.proofComplete, false);
  assert.equal(nsecNoDataProof.nsecNoDataProofResults.length, 1);
  assert.match(
    service.format(nsecNoDataProof),
    /NSEC NODATA analysis \(structural, unverified\): structural-nodata-proof-candidate/
  );

  const nsec3NoDataProof = await service.lookup("missing.example.com", {
    types: ["A"],
    fetchImpl: async () => response({
      Status: 0,
      Question: [{ name: "missing.example.com.", type: 1 }],
      Answer: [],
      Authority: [
        {
          name: "example.com.",
          type: 6,
          TTL: 300,
          data: "ns.example.com. hostmaster.example.com. 1 3600 600 86400 300"
        },
        {
          name: "example.com.",
          type: 51,
          TTL: 300,
          data: "1 0 12 AABBCCDD"
        },
        {
          name: "RJOOEFEU1H0LMIV3J2K04F36HB5FDA9K.example.com.",
          type: 50,
          TTL: 300,
          data: "1 0 12 AABBCCDD RJOOEFEU1H0LMIV3J2K04F36HB5FDA9L AAAA RRSIG"
        }
      ]
    })
  });
  assert.equal(nsec3NoDataProof.results[0].outcome, "no-data-candidate");
  assert.equal(
    nsec3NoDataProof.results[0].nsec3NoDataProof.status,
    "structural-nodata-proof-candidate"
  );
  assert.equal(
    nsec3NoDataProof.results[0].nsec3NoDataProof.proofKind,
    "exact-qname-type-bitmap"
  );
  assert.equal(
    nsec3NoDataProof.results[0].nsec3NoDataProof.cryptographicallyValidated,
    false
  );
  assert.equal(nsec3NoDataProof.results[0].nsec3NoDataProof.proofComplete, false);
  assert.equal(nsec3NoDataProof.nsec3NoDataProofResults.length, 1);
  assert.match(
    service.format(nsec3NoDataProof),
    /NSEC3 NODATA analysis \(structural, unverified\): structural-nodata-proof-candidate/
  );

  const nsecDsChildZoneResponse = await service.lookup("ds-child.example.com", {
    types: ["DS"],
    fetchImpl: async () => response({
      Status: 0,
      Question: [{ name: "ds-child.example.com.", type: 43 }],
      Answer: [],
      Authority: [
        {
          name: "example.com.",
          type: 6,
          TTL: 300,
          data: "ns.example.com. hostmaster.example.com. 1 3600 600 86400 300"
        },
        {
          name: "ds-child.example.com.",
          type: 47,
          TTL: 300,
          data: "z.example.com. NS SOA RRSIG"
        }
      ]
    })
  });
  assert.equal(nsecDsChildZoneResponse.results[0].requestedType, "DS");
  assert.equal(nsecDsChildZoneResponse.results[0].nsecNoDataProof.status, "ds-child-zone-response");
  assert.equal(
    nsecDsChildZoneResponse.results[0].nsecNoDataProof.reason,
    "NSEC_DS_RESPONSE_FROM_CHILD_ZONE"
  );
  assert.equal(
    nsecDsChildZoneResponse.results[0].nsecNoDataProof.delegationStatus,
    "child-zone-response"
  );

  const nsec3DsChildZoneResponse = await service.lookup("ds-child.example.com", {
    types: ["DS"],
    fetchImpl: async () => response({
      Status: 0,
      Question: [{ name: "ds-child.example.com.", type: 43 }],
      Answer: [],
      Authority: [
        {
          name: "example.com.",
          type: 6,
          TTL: 300,
          data: "ns.example.com. hostmaster.example.com. 1 3600 600 86400 300"
        },
        {
          name: "example.com.",
          type: 51,
          TTL: 300,
          data: "1 0 12 AABBCCDD"
        },
        {
          name: "T5CBTFS023TSKQQSQ2TCB9NPVP6AN9QC.example.com.",
          type: 50,
          TTL: 300,
          data: "1 0 12 AABBCCDD 00000000000000000000000000000000 NS SOA RRSIG"
        }
      ]
    })
  });
  assert.equal(nsec3DsChildZoneResponse.results[0].requestedType, "DS");
  assert.equal(nsec3DsChildZoneResponse.results[0].nsec3NoDataProof.status, "ds-child-zone-response");
  assert.equal(
    nsec3DsChildZoneResponse.results[0].nsec3NoDataProof.reason,
    "NSEC3_DS_RESPONSE_FROM_CHILD_ZONE"
  );

  const nsecDsParentDelegation = await service.lookup("ds-child.example.com", {
    types: ["DS"],
    fetchImpl: async () => response({
      Status: 0,
      Question: [{ name: "ds-child.example.com.", type: 43 }],
      Answer: [],
      Authority: [
        {
          name: "example.com.",
          type: 6,
          TTL: 300,
          data: "ns.example.com. hostmaster.example.com. 1 3600 600 86400 300"
        },
        {
          name: "ds-child.example.com.",
          type: 47,
          TTL: 300,
          data: "z.example.com. NS RRSIG"
        }
      ]
    })
  });
  assert.equal(nsecDsParentDelegation.results[0].nsecNoDataProof.status, "structural-nodata-proof-candidate");
  assert.equal(nsecDsParentDelegation.results[0].nsecNoDataProof.delegationStatus, "insecure-delegation-candidate");
  assert.match(service.format(nsecDsParentDelegation), /delegation status insecure-delegation-candidate/);

  const nsec3DsParentDelegation = await service.lookup("ds-child.example.com", {
    types: ["DS"],
    fetchImpl: async () => response({
      Status: 0,
      Question: [{ name: "ds-child.example.com.", type: 43 }],
      Answer: [],
      Authority: [
        {
          name: "example.com.",
          type: 6,
          TTL: 300,
          data: "ns.example.com. hostmaster.example.com. 1 3600 600 86400 300"
        },
        {
          name: "example.com.",
          type: 51,
          TTL: 300,
          data: "1 0 12 AABBCCDD"
        },
        {
          name: "T5CBTFS023TSKQQSQ2TCB9NPVP6AN9QC.example.com.",
          type: 50,
          TTL: 300,
          data: "1 0 12 AABBCCDD 00000000000000000000000000000000 NS RRSIG"
        }
      ]
    })
  });
  assert.equal(nsec3DsParentDelegation.results[0].nsec3NoDataProof.status, "structural-nodata-proof-candidate");
  assert.equal(nsec3DsParentDelegation.results[0].nsec3NoDataProof.delegationStatus, "insecure-delegation-candidate");
  assert.match(service.format(nsec3DsParentDelegation), /delegation status insecure-delegation-candidate/);

  // RFC 5155 §8.6: without an exact NSEC3 match for the DS QNAME,
  // the next-closer covering record must have Opt-Out set.
  const nsec3DsOptOutParentDelegation = await service.lookup("ds-child.example.com", {
    types: ["DS"],
    fetchImpl: async () => response({
      Status: 0,
      Question: [{ name: "ds-child.example.com.", type: 43 }],
      Answer: [],
      Authority: [
        {
          name: "example.com.",
          type: 6,
          TTL: 300,
          data: "ns.example.com. hostmaster.example.com. 1 3600 600 86400 300"
        },
        {
          name: "example.com.",
          type: 51,
          TTL: 300,
          data: "1 0 12 AABBCCDD"
        },
        {
          name: "OOIS0F53AMKE3K6DNGIOS5KLBLT6IK7G.example.com.",
          type: 50,
          TTL: 300,
          data: "1 0 12 AABBCCDD OOIS0F53AMKE3K6DNGIOS5KLBLT6IK7H NS SOA RRSIG"
        },
        {
          name: "T5CBTFS023TSKQQSQ2TCB9NPVP6AN9QB.example.com.",
          type: 50,
          TTL: 300,
          data: "1 1 12 AABBCCDD T5CBTFS023TSKQQSQ2TCB9NPVP6AN9QD A RRSIG"
        }
      ]
    })
  });
  assert.equal(nsec3DsOptOutParentDelegation.results[0].outcome, "no-data-candidate");
  assert.equal(
    nsec3DsOptOutParentDelegation.results[0].nsec3ParameterConsistency.parameterAgreement,
    "matched"
  );
  assert.equal(nsec3DsOptOutParentDelegation.results[0].nsec3NoDataProof.status,
    "structural-nodata-proof-candidate");
  assert.equal(
    nsec3DsOptOutParentDelegation.results[0].nsec3NoDataProof.proofKind,
    "ds-opt-out-next-closer"
  );
  assert.equal(
    nsec3DsOptOutParentDelegation.results[0].nsec3NoDataProof.delegationStatus,
    "existence-not-established"
  );
  assert.equal(
    nsec3DsOptOutParentDelegation.results[0].nsec3NoDataProof.closestEncloserProof.closestProvableEncloser,
    "example.com"
  );
  assert.equal(
    nsec3DsOptOutParentDelegation.results[0].nsec3NoDataProof.closestEncloserProof.optOut,
    true
  );
  assert.equal(nsec3DsOptOutParentDelegation.results[0].nsec3NoDataProof.cryptographicallyValidated, false);
  assert.equal(nsec3DsOptOutParentDelegation.results[0].nsec3NoDataProof.proofComplete, false);
  assert.equal(nsec3DsOptOutParentDelegation.results[0].resolverAdPolicyStatus, "not-asserted");
  assert.match(
    service.format(nsec3DsOptOutParentDelegation),
    /delegation status existence-not-established/
  );

  // RFC 5155 §9.2 also applies when the closest-provable-encloser proof
  // is carried by the DS NODATA path, not only by NXDOMAIN name-error.
  const nsec3DsOptOutAdConflict = await service.lookup("ds-child.example.com", {
    types: ["DS"],
    fetchImpl: async () => response({
      Status: 0,
      AD: true,
      CD: false,
      Question: [{ name: "ds-child.example.com.", type: 43 }],
      Answer: [],
      Authority: [
        {
          name: "example.com.",
          type: 6,
          TTL: 300,
          data: "ns.example.com. hostmaster.example.com. 1 3600 600 86400 300"
        },
        {
          name: "example.com.",
          type: 51,
          TTL: 300,
          data: "1 0 12 AABBCCDD"
        },
        {
          name: "OOIS0F53AMKE3K6DNGIOS5KLBLT6IK7G.example.com.",
          type: 50,
          TTL: 300,
          data: "1 0 12 AABBCCDD OOIS0F53AMKE3K6DNGIOS5KLBLT6IK7H NS SOA RRSIG"
        },
        {
          name: "T5CBTFS023TSKQQSQ2TCB9NPVP6AN9QB.example.com.",
          type: 50,
          TTL: 300,
          data: "1 1 12 AABBCCDD T5CBTFS023TSKQQSQ2TCB9NPVP6AN9QD A RRSIG"
        }
      ]
    })
  });
  assert.equal(nsec3DsOptOutAdConflict.results[0].requestedType, "DS");
  assert.equal(nsec3DsOptOutAdConflict.results[0].resolverAuthenticatedData, true);
  assert.equal(
    nsec3DsOptOutAdConflict.results[0].resolverAdPolicyStatus,
    "conflict-with-rfc5155-section-9.2"
  );
  assert.equal(
    nsec3DsOptOutAdConflict.results[0].nsec3NoDataProof.status,
    "structural-nodata-proof-candidate"
  );
  assert.equal(
    nsec3DsOptOutAdConflict.results[0].nsec3NoDataProof.closestEncloserProof.optOut,
    true
  );
  assert.equal(nsec3DsOptOutAdConflict.results[0].nsec3NoDataProof.cryptographicallyValidated, false);
  assert.equal(nsec3DsOptOutAdConflict.results[0].nsec3NoDataProof.proofComplete, false);
  assert.match(
    service.format(nsec3DsOptOutAdConflict),
    /Resolver AD \/ NSEC3 policy consistency: conflict-with-rfc5155-section-9\.2/
  );

  const nsec3OptOutAdConflict = await service.lookup("alpha.beta.example.com", {
    types: ["A"],
    fetchImpl: async () => response({
      Status: 3,
      AD: true,
      CD: false,
      Question: [{ name: "alpha.beta.example.com.", type: 1 }],
      Authority: [
        {
          name: "example.com.",
          type: 6,
          TTL: 300,
          data: "ns.example.com. hostmaster.example.com. 1 3600 600 86400 300"
        },
        {
          name: "example.com.",
          type: 51,
          TTL: 300,
          data: "1 0 12 AABBCCDD"
        },
        {
          name: "OOIS0F53AMKE3K6DNGIOS5KLBLT6IK7G.example.com.",
          type: 50,
          TTL: 300,
          data: "1 0 12 AABBCCDD OOIS0F53AMKE3K6DNGIOS5KLBLT6IK7H NS SOA RRSIG"
        },
        {
          name: "JQT0PEGOSSQP26113D12N11NJSUQUV8O.example.com.",
          type: 50,
          TTL: 300,
          data: "1 1 12 AABBCCDD JQT0PEGOSSQP26113D12N11NJSUQUV8Q A RRSIG"
        },
        {
          name: "OJRC4PR5PQSJIFQVAM390A7A6MPS5LCB.example.com.",
          type: 50,
          TTL: 300,
          data: "1 0 12 AABBCCDD OJRC4PR5PQSJIFQVAM390A7A6MPS5LCD A RRSIG"
        }
      ]
    })
  });
  assert.equal(nsec3OptOutAdConflict.results[0].resolverAuthenticatedData, true);
  assert.equal(
    nsec3OptOutAdConflict.results[0].resolverAdPolicyStatus,
    "conflict-with-rfc5155-section-9.2"
  );
  assert.equal(
    nsec3OptOutAdConflict.results[0].nsec3ClosestEncloserProof.optOut,
    true
  );
  assert.equal(
    nsec3OptOutAdConflict.results[0].nsec3NameErrorProof.cryptographicallyValidated,
    false
  );
  assert.equal(
    nsec3OptOutAdConflict.results[0].nsec3NameErrorProof.proofComplete,
    false
  );
  assert.match(
    service.format(nsec3OptOutAdConflict),
    /Resolver AD \/ NSEC3 policy consistency: conflict-with-rfc5155-section-9\.2/
  );

  const noDataWithSoa = await service.lookup("www.cloudflare.com", {
    types: ["TXT"],
    fetchImpl: async () => response({
      Status: 0,
      Question: [{ name: "www.cloudflare.com.", type: 16 }],
      Authority: [{
        name: "cloudflare.com.",
        type: 6,
        TTL: 120,
        data: "ns.cloudflare.com. hostmaster.cloudflare.com. 1 3600 600 86400 300"
      }]
    })
  });
  assert.equal(noDataWithSoa.results[0].outcome, "no-data-candidate");
  assert.deepEqual(
    { ...noDataWithSoa.results[0].negativeEvidence.soaCache },
    {
      owner: "cloudflare.com",
      ttl: 120,
      minimum: 300,
      negativeTtlCandidateSeconds: 120,
      basis: "RFC2308_MINIMUM_OF_SOA_TTL_AND_MINIMUM",
      cryptographicallyValidated: false
    },
    "Negative cache TTL candidate must be min(SOA RR TTL, SOA.MINIMUM), explicitly unvalidated."
  );
  assert.match(
    service.format(noDataWithSoa),
    /SOA negative-cache TTL candidate: min\(SOA TTL 120s, SOA\.MINIMUM 300s\) = 120s; candidate zone owner cloudflare\.com/
  );

  assert.throws(
    () => service.parseResponse({
      Status: 0,
      Question: [{ name: "www.cloudflare.com.", type: 16 }],
      Authority: [{
        name: "cloudflare.com.",
        type: 6,
        TTL: 120,
        data: "ns.cloudflare.com. hostmaster.cloudflare.com. 1 3600 600 86400"
      }]
    }, "TXT", "www.cloudflare.com"),
    error => error.message === "DNS_SOA_RDATA_INVALID",
    "Malformed SOA numeric fields must not be accepted as negative-cache evidence."
  );

  const noDataWithOutOfZoneSoa = await service.lookup("www.cloudflare.com", {
    types: ["TXT"],
    fetchImpl: async () => response({
      Status: 0,
      Question: [{ name: "www.cloudflare.com.", type: 16 }],
      Authority: [{
        name: "attacker.example.net.",
        type: 6,
        TTL: 120,
        data: "ns.example.net. hostmaster.example.net. 1 3600 600 86400 300"
      }]
    })
  });
  assert.equal(noDataWithOutOfZoneSoa.results[0].outcome, "no-data-candidate");
  assert.equal(
    noDataWithOutOfZoneSoa.results[0].negativeEvidence.soaCache,
    null,
    "An out-of-zone SOA must not be used to derive a negative cache TTL candidate."
  );

  const cnameFollowUp = await service.lookup("alias.cloudflare.com", {
    types: ["A"],
    fetchImpl: async () => response({
      Status: 0,
      Question: [{ name: "alias.cloudflare.com.", type: 1 }],
      Answer: [{
        name: "alias.cloudflare.com.",
        type: 5,
        TTL: 60,
        data: "edge.example.net."
      }]
    })
  });
  assert.equal(
    cnameFollowUp.results[0].outcome,
    "cname-follow-up-required",
    "A CNAME-only NOERROR response must not be classified as NODATA."
  );
  assert.equal(cnameFollowUp.cnameFollowUps.length, 1);
  assert.equal(cnameFollowUp.cnameFollowUps[0].cnameFollowUp.target, "edge.example.net");
  assert.equal(cnameFollowUp.noDataCandidates.length, 0);
  assert.equal(cnameFollowUp.results[0].negativeEvidence, null);
  assert.match(
    service.format(cnameFollowUp),
    /CNAME follow-up required: query edge\.example\.net for the requested A RRset/
  );
  assert.match(service.format(cnameFollowUp), /CNAME follow-ups required: 1/);
  assert.equal(cnameFollowUp.results[0].cnameFollowUp.definitive, false);
  assert.equal(
    cnameFollowUp.results[0].cnameFollowUp.basis,
    "CNAME_TARGET_NOT_RESOLVED_IN_ANSWER"
  );
  assert.equal(
    cnameFollowUp.records[0].type,
    "CNAME",
    "A CNAME-only answer must preserve the alias record as evidence."
  );


  // The DNS root is a valid CNAME target. It must not collapse into
  // the absence of a target when the follow-up state is classified.
  const rootCnameFollowUp = await service.lookup("cloudflare.com", {
    types: ["A"],
    fetchImpl: async () => response({
      Status: 0,
      Question: [{ name: "cloudflare.com.", type: 1 }],
      Answer: [{
        name: "cloudflare.com.",
        type: 5,
        TTL: 60,
        data: "."
      }]
    })
  });
  assert.equal(
    rootCnameFollowUp.results[0].outcome,
    "cname-follow-up-required",
    "A CNAME target of the DNS root must remain a follow-up state, not be classified as a NODATA candidate."
  );
  assert.equal(
    rootCnameFollowUp.results[0].cnameFollowUp.target,
    ".",
    "The DNS root target must be represented by its presentation name."
  );
  assert.equal(rootCnameFollowUp.noDataCandidates.length, 0);

  const rootAliasTargetNxdomain = await service.lookup("cloudflare.com", {
    types: ["A"],
    fetchImpl: async () => response({
      Status: 3,
      Question: [{ name: "cloudflare.com.", type: 1 }],
      Answer: [{
        name: "cloudflare.com.",
        type: 5,
        TTL: 60,
        data: "."
      }]
    })
  });
  assert.equal(
    rootAliasTargetNxdomain.results[0].outcome,
    "alias-target-nxdomain"
  );
  assert.equal(
    rootAliasTargetNxdomain.results[0].negativeEvidence.terminalName,
    ".",
    "NXDOMAIN diagnostics must preserve the root target rather than rendering an empty hostname."
  );
  const rootAliasTargetNxdomainReport = service.format(rootAliasTargetNxdomain);
  assert.match(
    rootAliasTargetNxdomainReport,
    /terminal target \. was reported nonexistent by the resolver \(not independently validated\)/
  );
  assert.doesNotMatch(
    rootAliasTargetNxdomainReport,
    /terminal target \. does not exist/,
    "A resolver-reported NXDOMAIN must not be presented as independent proof."
  );

  const badContentType = await service.lookup("cloudflare.com", {
    types: ["A"],
    fetchImpl: async () => response({
      Status: 0,
      Question: [{ name: "cloudflare.com.", type: 1 }]
    }, {
      contentType: "text/html"
    })
  });
  assert.equal(badContentType.complete, false);
  assert.equal(badContentType.failures[0].error, "DNS_CONTENT_TYPE_INVALID");

  let rejectedContentTypeBodyCancelled = 0;
  const rejectedContentType = await service.lookup("cloudflare.com", {
    types: ["A"],
    fetchImpl: async () => response({
      Status: 0,
      Question: [{ name: "cloudflare.com.", type: 1 }]
    }, {
      contentType: "text/html",
      onBodyCancel() {
        rejectedContentTypeBodyCancelled += 1;
      }
    })
  });
  assert.equal(rejectedContentType.failures[0].error, "DNS_CONTENT_TYPE_INVALID");
  assert.equal(rejectedContentTypeBodyCancelled, 1);

  const httpFailure = await service.lookup("cloudflare.com", {
    types: ["A"],
    fetchImpl: async () => response({
      Status: 0,
      Question: [{ name: "cloudflare.com.", type: 1 }]
    }, { ok: false })
  });
  assert.equal(httpFailure.failures[0].error, "DNS_HTTP_ERROR");

  const malformedContentLength = await service.lookup("cloudflare.com", {
    types: ["A"],
    fetchImpl: async () => response({
      Status: 0,
      Question: [{ name: "cloudflare.com.", type: 1 }]
    }, { contentLength: "1e6" })
  });
  assert.equal(
    malformedContentLength.failures[0].error,
    "DNS_CONTENT_LENGTH_INVALID",
    "Content-Length must use the HTTP decimal integer grammar, not permissive Number() syntax."
  );

  let oversizedHeaderBodyCancelled = 0;
  const oversizedHeaderBody = await service.lookup("cloudflare.com", {
    types: ["A"],
    fetchImpl: async () => response({
      Status: 0,
      Question: [{ name: "cloudflare.com.", type: 1 }]
    }, {
      contentLength: "300000",
      onBodyCancel() {
        oversizedHeaderBodyCancelled += 1;
      }
    })
  });
  assert.equal(oversizedHeaderBody.failures[0].error, "DNS_RESPONSE_TOO_LARGE");
  assert.equal(oversizedHeaderBodyCancelled, 1);

  const leadingZeroContentLength = await service.lookup("cloudflare.com", {
    types: ["A"],
    fetchImpl: async () => response({
      Status: 0,
      Question: [{ name: "cloudflare.com.", type: 1 }],
      Answer: [{ name: "cloudflare.com.", type: 1, TTL: 60, data: "192.0.2.92" }]
    }, { contentLength: "000128" })
  });
  assert.equal(
    leadingZeroContentLength.complete,
    true,
    "HTTP Content-Length uses 1*DIGIT; leading zeroes are valid decimal syntax."
  );

  const negativeContentLength = await service.lookup("cloudflare.com", {
    types: ["A"],
    fetchImpl: async () => response({
      Status: 0,
      Question: [{ name: "cloudflare.com.", type: 1 }]
    }, { contentLength: "-1" })
  });
  assert.equal(negativeContentLength.failures[0].error, "DNS_CONTENT_LENGTH_INVALID");

  const tooLarge = await service.lookup("cloudflare.com", {
    types: ["A"],
    fetchImpl: async () => response({
      Status: 0,
      Question: [{ name: "cloudflare.com.", type: 1 }]
    }, {
      contentLength: "300000"
    })
  });
  assert.equal(tooLarge.failures[0].error, "DNS_RESPONSE_TOO_LARGE");
  let neverSettlingCancelReleaseCount = 0;
  let neverSettlingCancelCallCount = 0;
  const oversizedWithNeverSettlingCancel = await service.lookup("cloudflare.com", {
    types: ["A"],
    fetchImpl: async () => responseFromChunks(
      [new Uint8Array(262145)],
      {
        contentLength: null,
        cancelNeverResolves: true,
        onReaderCancel() {
          neverSettlingCancelCallCount += 1;
        },
        onReaderReleaseCount() {
          return neverSettlingCancelReleaseCount;
        },
        onReaderRelease() {
          neverSettlingCancelReleaseCount += 1;
        }
      }
    )
  });
  assert.equal(oversizedWithNeverSettlingCancel.failures[0].error, "DNS_RESPONSE_TOO_LARGE");
  assert.equal(neverSettlingCancelCallCount, 1);
  assert.equal(
    neverSettlingCancelReleaseCount,
    1,
    "A settled read must release its reader lock without waiting for a never-settling cancellation promise."
  );

  const oversizedStream = await service.lookup("cloudflare.com", {
    types: ["A"],
    fetchImpl: async () => responseFromChunks(
      [new Uint8Array(262145)],
      { contentLength: null, cancelError: true }
    )
  });
  assert.equal(
    oversizedStream.failures[0].error,
    "DNS_RESPONSE_TOO_LARGE",
    "An oversized streamed body must remain classified as oversized even if stream cancellation fails."
  );
  const oversizedCancellationOutcome = await Promise.race([
    service.lookup("cloudflare.com", {
      types: ["A"],
      timeoutMs: 500,
      fetchImpl: async () => responseFromChunks(
        [new Uint8Array(262145)],
        { contentLength: null, cancelNeverResolves: true }
      )
    }).then(
      result => result.failures[0]?.error || "UNEXPECTED_SUCCESS",
      error => error.message
    ),
    new Promise(resolve => setTimeout(() => resolve("CLEANUP_BLOCKED_RESULT"), 150))
  ]);
  assert.equal(
    oversizedCancellationOutcome,
    "DNS_RESPONSE_TOO_LARGE",
    "The primary oversized-response error must not wait indefinitely for stream cancellation."
  );


  let unboundedJSONFallbackCalled = false;
  const missingStream = await service.lookup("cloudflare.com", {
    types: ["A"],
    fetchImpl: async () => ({
      ok: true,
      headers: {
        get(name) {
          if (name.toLowerCase() === "content-type") return "application/dns-json";
          return null;
        }
      },
      json: async () => {
        unboundedJSONFallbackCalled = true;
        return {
          Status: 0,
          Question: [{ name: "cloudflare.com.", type: 1 }],
          Answer: []
        };
      }
    })
  });
  assert.equal(missingStream.complete, false);
  assert.equal(missingStream.failures[0].error, "DNS_RESPONSE_STREAM_UNAVAILABLE");
  assert.equal(
    unboundedJSONFallbackCalled,
    false,
    "The JSON convenience method must not bypass streamed response size limits."
  );

  const partialResult = await service.lookup("cloudflare.com", {
    types: ["A", "MX"],
    fetchImpl: async requestUrl => {
      const requestedType = new URL(requestUrl).searchParams.get("type");
      if (requestedType === "MX") {
        return response({
          Status: 0,
          Question: [{ name: "cloudflare.com.", type: 15 }]
        }, { contentType: "text/html" });
      }
      return response({
        Status: 0,
        Question: [{ name: "cloudflare.com.", type: 1 }],
        Answer: [{ name: "cloudflare.com.", type: 1, TTL: 60, data: "192.0.2.33" }]
      });
    }
  });
  assert.equal(partialResult.complete, false);
  assert.equal(partialResult.results.length, 2);
  assert.equal(partialResult.records.length, 1);
  assert.equal(partialResult.records[0].data, "192.0.2.33");
  assert.equal(partialResult.failures.length, 1);
  assert.equal(partialResult.failures[0].requestedType, "MX");
  assert.equal(partialResult.failures[0].error, "DNS_CONTENT_TYPE_INVALID");

  let notifyBodyRead;
  const bodyReadStarted = new Promise(resolve => {
    notifyBodyRead = resolve;
  });
  const bodyAbortController = new AbortController();
  let callerAbortReaderReleaseCount = 0;
  const pendingBodyLookup = service.lookup("cloudflare.com", {
    types: ["A"],
    signal: bodyAbortController.signal,
    fetchImpl: async (requestUrl, options) => ({
      ok: true,
      headers: {
        get(name) {
          if (name.toLowerCase() === "content-type") return "application/dns-json";
          if (name.toLowerCase() === "content-length") return "128";
          return null;
        }
      },
      body: {
        getReader() {
          return {
            read() {
              notifyBodyRead();
              return new Promise((resolve, reject) => {
                options.signal.addEventListener("abort", () => {
                  const error = new Error("stream read aborted");
                  error.name = "AbortError";
                  reject(error);
                }, { once: true });
              });
            },
            async cancel() {},
            releaseLock() {
              callerAbortReaderReleaseCount += 1;
            }
          };
        }
      }
    })
  });
  await bodyReadStarted;
  bodyAbortController.abort();
  await assert.rejects(
    pendingBodyLookup,
    error => error.message === "DNS_LOOKUP_CANCELLED",
    "Caller cancellation must remain observable while the response body is being consumed."
  );
  assert.equal(
    callerAbortReaderReleaseCount,
    1,
    "The response reader lock must be released after caller cancellation."
  );

  let timeoutBodyReadStarted;
  const timeoutBodyRead = new Promise(resolve => {
    timeoutBodyReadStarted = resolve;
  });
  let timeoutBodySignal;
  let timeoutBodyReaderReleaseCount = 0;
  const timeoutDuringBody = await service.lookup("cloudflare.com", {
    types: ["A"],
    timeoutMs: 500,
    fetchImpl: async (requestUrl, options) => {
      timeoutBodySignal = options.signal;
      return {
        ok: true,
        headers: {
          get(name) {
            if (name.toLowerCase() === "content-type") return "application/dns-json";
            if (name.toLowerCase() === "content-length") return "128";
            return null;
          }
        },
        body: {
          getReader() {
            return {
              read() {
                timeoutBodyReadStarted();
                return new Promise((resolve, reject) => {
                  options.signal.addEventListener("abort", () => {
                    const error = new Error("stream read timed out");
                    error.name = "AbortError";
                    reject(error);
                  }, { once: true });
                });
              },
              async cancel() {},
              releaseLock() {
                timeoutBodyReaderReleaseCount += 1;
              }
            };
          }
        }
      };
    }
  });
  await timeoutBodyRead;
  assert.equal(timeoutDuringBody.complete, false);
  assert.equal(timeoutDuringBody.failures[0].error, "DNS_TIMEOUT");
  assert.equal(timeoutBodySignal.aborted, true);
  assert.equal(
    timeoutBodyReaderReleaseCount,
    1,
    "The response reader lock must be released when the request timeout aborts body consumption."
  );

  let invalidSignalTimerStarts = 0;
  const signalValidationService = createService({
    setTimeout(callback, timeout) {
      invalidSignalTimerStarts += 1;
      return setTimeout(callback, timeout);
    },
    clearTimeout
  });
  let invalidSignalFetchCalls = 0;
  await assert.rejects(
    signalValidationService.lookup("cloudflare.com", {
      types: ["A"],
      signal: 17,
      fetchImpl: async () => {
        invalidSignalFetchCalls += 1;
        return response({ Status: 0, Question: [{ name: "cloudflare.com.", type: 1 }] });
      }
    }),
    error => error.message === "DNS_ABORT_SIGNAL_INVALID",
    "Malformed AbortSignal inputs must be rejected explicitly before query resources are allocated."
  );
  assert.equal(invalidSignalTimerStarts, 0);
  assert.equal(invalidSignalFetchCalls, 0);

  for (const invalidOptions of [null, 17, "invalid", []]) {
    await assert.rejects(
      service.lookup("cloudflare.com", invalidOptions),
      error => error.message === "DNS_OPTIONS_INVALID",
      "Non-object or array options must be rejected with a stable DNS contract error."
    );
  }
  await assert.rejects(
    signalValidationService.lookup("cloudflare.com", null),
    error => error.message === "DNS_OPTIONS_INVALID"
  );
  assert.equal(
    invalidSignalTimerStarts,
    0,
    "Invalid lookup options must be rejected before timeout resources are allocated."
  );


  // Explicit falsy values are not an omitted types option. They must not
  // silently expand into the default eight DNS queries.
  for (const invalidTypes of [null, false, "", 0]) {
    let invalidTypeFetchCalls = 0;
    await assert.rejects(
      service.lookup("cloudflare.com", {
        types: invalidTypes,
        fetchImpl: async () => {
          invalidTypeFetchCalls += 1;
          return response({
            Status: 0,
            Question: [{ name: "cloudflare.com.", type: 1 }],
            Answer: []
          });
        }
      }),
      error => error.message === "DNS_RECORD_TYPES_INVALID",
      "Explicit falsy record-type options must be rejected, not replaced by the default query set."
    );
    assert.equal(
      invalidTypeFetchCalls,
      0,
      "Invalid record-type options must be rejected before any DNS request is dispatched."
    );
  }

  await assert.rejects(
    service.lookup("cloudflare.com", { types: ["ANY"], fetchImpl: async () => response({
      Status: 0,
      Question: [{ name: "cloudflare.com.", type: 1 }]
    }) }),
    error => error.message === "DNS_RECORD_TYPE_UNSUPPORTED"
  );
  await assert.rejects(
    service.lookup("cloudflare.com", { types: ["A", "A"], fetchImpl: async () => response({ Status: 0 }) }),
    error => error.message === "DNS_RECORD_TYPE_UNSUPPORTED"
  );
  await assert.rejects(
    service.lookup("cloudflare.com", { types: [], fetchImpl: async () => response({ Status: 0 }) }),
    error => error.message === "DNS_RECORD_TYPES_INVALID"
  );
  await assert.rejects(
    service.lookup("cloudflare.com", {
      types: ["A"],
      timeoutMs: 200,
      fetchImpl: async () => response({
        Status: 0,
        Question: [{ name: "cloudflare.com.", type: 1 }]
      })
    }),
    error => error.message === "DNS_TIMEOUT_INVALID"
  );

  const alreadyAborted = new AbortController();
  alreadyAborted.abort();
  await assert.rejects(
    service.lookup("cloudflare.com", {
      types: ["A"],
      signal: alreadyAborted.signal,
      fetchImpl: async () => response({ Status: 0 })
    }),
    error => error.message === "DNS_LOOKUP_CANCELLED"
  );

  const timeoutResult = await service.lookup("cloudflare.com", {
    types: ["A"],
    timeoutMs: 500,
    fetchImpl: async (url, options) => new Promise((resolve, reject) => {
      options.signal.addEventListener("abort", () => {
        const error = new Error("aborted");
        error.name = "AbortError";
        reject(error);
      }, { once: true });
    })
  });
  assert.equal(timeoutResult.failures[0].error, "DNS_TIMEOUT");

  // A fetch implementation that ignores AbortSignal must not publish a response after timeout.
  let delayedFetchTimeout;
  let delayedFetchStarted;
  let resolveDelayedFetch;
  const delayedFetchStartedPromise = new Promise(resolve => {
    delayedFetchStarted = resolve;
  });
  const delayedFetchService = createService({
    setTimeout(callback, timeoutMs) {
      assert.equal(timeoutMs, 500);
      delayedFetchTimeout = callback;
      return "delayed-fetch-timeout";
    },
    clearTimeout(timerId) {
      assert.equal(timerId, "delayed-fetch-timeout");
    }
  });
  const delayedFetchLookup = delayedFetchService.lookup("cloudflare.com", {
    types: ["A"],
    timeoutMs: 500,
    fetchImpl: async () => {
      delayedFetchStarted();
      return new Promise(resolve => {
        resolveDelayedFetch = resolve;
      });
    }
  });
  await delayedFetchStartedPromise;
  delayedFetchTimeout();
  resolveDelayedFetch(response({
    Status: 0,
    Question: [{ name: "cloudflare.com.", type: 1 }],
    Answer: [{ name: "cloudflare.com.", type: 1, TTL: 30, data: "192.0.2.90" }]
  }));
  const delayedFetchResult = await delayedFetchLookup;
  assert.equal(
    delayedFetchResult.failures[0].error,
    "DNS_TIMEOUT",
    "A fetch response arriving after the deadline must not be accepted, even if the fetcher ignores AbortSignal."
  );
  assert.equal(delayedFetchResult.records.length, 0);

  // If an injected fetcher ignores abort and later yields a Response, its
  // unused body must still be cancelled to avoid retaining transport resources.
  let lateResponseTimeout;
  let lateResponseFetchStarted;
  let resolveLateResponse;
  let lateResponseBodyCancelCalls = 0;
  let resolveLateResponseBodyCancelled;
  const lateResponseBodyCancelled = new Promise(resolve => {
    resolveLateResponseBodyCancelled = resolve;
  });
  const lateResponseFetchStartedPromise = new Promise(resolve => {
    lateResponseFetchStarted = resolve;
  });
  const lateResponseService = createService({
    setTimeout(callback, timeoutMs) {
      assert.equal(timeoutMs, 500);
      lateResponseTimeout = callback;
      return "late-response-timeout";
    },
    clearTimeout(timerId) {
      assert.equal(timerId, "late-response-timeout");
    }
  });
  const lateResponseLookup = lateResponseService.lookup("cloudflare.com", {
    types: ["A"],
    timeoutMs: 500,
    fetchImpl: async () => {
      lateResponseFetchStarted();
      return new Promise(resolve => {
        resolveLateResponse = resolve;
      });
    }
  });
  await lateResponseFetchStartedPromise;
  lateResponseTimeout();
  const lateResponseResult = await lateResponseLookup;
  assert.equal(lateResponseResult.failures[0].error, "DNS_TIMEOUT");
  resolveLateResponse({
    ok: true,
    headers: { get: () => "application/dns-json" },
    body: {
      cancel() {
        lateResponseBodyCancelCalls += 1;
        resolveLateResponseBodyCancelled();
        return Promise.resolve();
      }
    }
  });
  const lateResponseCleanupObserved = await Promise.race([
    lateResponseBodyCancelled.then(() => true),
    new Promise(resolve => setTimeout(() => resolve(false), 100))
  ]);
  assert.equal(
    lateResponseCleanupObserved,
    true,
    "A Response arriving after abort must eventually have its unread body cancelled."
  );
  assert.equal(
    lateResponseBodyCancelCalls,
    1,
    "A Response arriving after abort must have its unread body cancelled exactly once."
  );

  // A response body that ignores abort must not be accepted after the deadline either.
  let delayedBodyTimeout;
  let delayedBodyReadStarted;
  let resolveDelayedBodyRead;
  let delayedBodyCancelCalls = 0;
  let delayedBodyReleaseCalls = 0;
  const delayedBodyReadStartedPromise = new Promise(resolve => {
    delayedBodyReadStarted = resolve;
  });
  const delayedBodyService = createService({
    setTimeout(callback, timeoutMs) {
      assert.equal(timeoutMs, 500);
      delayedBodyTimeout = callback;
      return "delayed-body-timeout";
    },
    clearTimeout(timerId) {
      assert.equal(timerId, "delayed-body-timeout");
    }
  });
  const delayedBodyLookup = delayedBodyService.lookup("cloudflare.com", {
    types: ["A"],
    timeoutMs: 500,
    fetchImpl: async () => ({
      ok: true,
      headers: {
        get(name) {
          if (name.toLowerCase() === "content-type") return "application/dns-json";
          if (name.toLowerCase() === "content-length") return "128";
          return null;
        }
      },
      body: {
        getReader() {
          let firstRead = true;
          return {
            read() {
              if (!firstRead) return Promise.resolve({ done: true });
              firstRead = false;
              delayedBodyReadStarted();
              return new Promise(resolve => {
                resolveDelayedBodyRead = resolve;
              });
            },
            cancel() {
              delayedBodyCancelCalls += 1;
              return Promise.resolve();
            },
            releaseLock() {
              delayedBodyReleaseCalls += 1;
            }
          };
        }
      }
    })
  });
  await delayedBodyReadStartedPromise;
  delayedBodyTimeout();
  const delayedBodyResult = await delayedBodyLookup;
  assert.equal(
    delayedBodyResult.failures[0].error,
    "DNS_TIMEOUT",
    "A response body completing after the deadline must not be accepted."
  );
  assert.equal(delayedBodyResult.records.length, 0);
  assert.equal(delayedBodyCancelCalls, 1, "Timed-out body reads must cancel their reader.");
  assert.equal(delayedBodyReleaseCalls, 1, "Timed-out body reads must release their reader lock.");

  // Caller cancellation must settle even when the injected fetcher ignores its signal.
  const ignoredAbortController = new AbortController();
  let ignoredAbortFetchCount = 0;
  const ignoredAbortSignals = [];
  const ignoredAbortLookup = service.lookup("cloudflare.com", {
    types: ["A", "MX", "TXT"],
    signal: ignoredAbortController.signal,
    fetchImpl: async (requestUrl, options) => {
      ignoredAbortFetchCount += 1;
      ignoredAbortSignals.push(options.signal);
      return new Promise(() => {});
    }
  });
  assert.equal(ignoredAbortFetchCount, 3, "All record queries must start concurrently.");
  ignoredAbortController.abort();
  await assert.rejects(
    ignoredAbortLookup,
    error => error.message === "DNS_LOOKUP_CANCELLED",
    "Caller cancellation must settle the lookup even if a custom fetcher ignores AbortSignal."
  );
  assert.equal(ignoredAbortSignals.every(signal => signal.aborted), true);

  // Abort can happen in the gap between lookup's initial check and listener registration.
  let registrationRaceAborted = false;
  let registrationRaceFetchCalls = 0;
  const registrationRaceSignal = {
    get aborted() {
      return registrationRaceAborted;
    },
    addEventListener(type, listener) {
      if (type === "abort") {
        // Simulate an abort immediately before the listener is attached.
        registrationRaceAborted = true;
      }
    },
    removeEventListener() {}
  };
  await assert.rejects(
    service.lookup("cloudflare.com", {
      types: ["A"],
      signal: registrationRaceSignal,
      fetchImpl: async () => {
        registrationRaceFetchCalls += 1;
        return response({
          Status: 0,
          Question: [{ name: "cloudflare.com.", type: 1 }]
        });
      }
    }),
    error => error.message === "DNS_LOOKUP_CANCELLED",
    "An AbortSignal that becomes aborted during listener registration must cancel before transport starts."
  );
  assert.equal(
    registrationRaceFetchCalls,
    0,
    "No DNS network request may start after caller cancellation wins the registration race."
  );

  // Completion order must not change requested query order or discard independent successes.
  const concurrentStarted = [];
  const concurrentResolvers = {};
  const concurrentLookup = service.lookup("cloudflare.com", {
    types: ["A", "MX", "TXT"],
    fetchImpl: requestUrl => {
      const type = new URL(requestUrl).searchParams.get("type");
      concurrentStarted.push(type);
      return new Promise(resolve => {
        concurrentResolvers[type] = resolve;
      });
    }
  });
  assert.deepEqual(concurrentStarted, ["A", "MX", "TXT"]);
  concurrentResolvers.TXT(response({
    Status: 0,
    Question: [{ name: "cloudflare.com.", type: 16 }],
    Answer: [{ name: "cloudflare.com.", type: 16, TTL: 60, data: "\"v=spf1 -all\"" }]
  }));
  concurrentResolvers.MX(response({
    Status: 0,
    Question: [{ name: "cloudflare.com.", type: 15 }]
  }, { ok: false }));
  concurrentResolvers.A(response({
    Status: 0,
    Question: [{ name: "cloudflare.com.", type: 1 }],
    Answer: [{ name: "cloudflare.com.", type: 1, TTL: 60, data: "192.0.2.91" }]
  }));
  const concurrentResult = await concurrentLookup;
  assert.deepEqual(
    Array.from(concurrentResult.results, result => result.requestedType),
    ["A", "MX", "TXT"],
    "Results must preserve request order regardless of completion order."
  );
  assert.deepEqual(
    Array.from(concurrentResult.results, result => result.error || "SUCCESS"),
    ["SUCCESS", "DNS_HTTP_ERROR", "SUCCESS"]
  );
  assert.equal(concurrentResult.complete, false);
  assert.deepEqual(
    Array.from(concurrentResult.records, record => record.data),
    ["192.0.2.91", "\"v=spf1 -all\""],
    "Independent successful records must survive a sibling query failure."
  );

  console.log("DNS Intelligence regression test: PASS");
})().catch(error => {
  console.error(error);
  process.exitCode = 1;
});
