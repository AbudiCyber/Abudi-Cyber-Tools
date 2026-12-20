// Abudi DNS Intelligence Service v1.0
// Uses Google Public DNS JSON API. DNS queries are opt-in and disclose the
// queried hostname to the resolver; this service never sends page paths,
// query strings, fragments, cookies, or URL credentials.
(() => {
  "use strict";

  const ENDPOINT = "https://dns.google/resolve";
  // Google Public DNS JSON responses are queried through the IN-class interface.
  const DNS_CLASS_IN = 1;
  const DEFAULT_TYPES = Object.freeze([
    "A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "CAA"
  ]);
  // DNSKEY and DS are first-class query RRsets for future chain-of-trust
  // analysis. RRSIG remains supplemental material returned with signed RRsets.
  const SUPPORTED_TYPES = Object.freeze([...DEFAULT_TYPES, "DS", "DNSKEY"]);
  // IANA Resource Record Type registry snapshot. This dictionary is for
  // response identity and DNSSEC type-bitmap normalization only; query support
  // remains intentionally constrained by SUPPORTED_TYPES above.
  const TYPE_CODES = Object.freeze({
    1: "A", 2: "NS", 3: "MD", 4: "MF", 5: "CNAME", 6: "SOA",
    7: "MB", 8: "MG", 9: "MR", 10: "NULL", 11: "WKS", 12: "PTR",
    13: "HINFO", 14: "MINFO", 15: "MX", 16: "TXT", 17: "RP",
    18: "AFSDB", 19: "X25", 20: "ISDN", 21: "RT", 22: "NSAP",
    23: "NSAP-PTR", 24: "SIG", 25: "KEY", 26: "PX", 27: "GPOS",
    28: "AAAA", 29: "LOC", 30: "NXT", 31: "EID", 32: "NIMLOC",
    33: "SRV", 34: "ATMA", 35: "NAPTR", 36: "KX", 37: "CERT",
    38: "A6", 39: "DNAME", 40: "SINK", 41: "OPT", 42: "APL",
    43: "DS", 44: "SSHFP", 45: "IPSECKEY", 46: "RRSIG",
    47: "NSEC", 48: "DNSKEY", 49: "DHCID", 50: "NSEC3",
    51: "NSEC3PARAM", 52: "TLSA", 53: "SMIMEA", 54: "DELEGPARAM",
    55: "HIP", 56: "NINFO", 57: "RKEY", 58: "TALINK",
    59: "CDS", 60: "CDNSKEY", 61: "OPENPGPKEY", 62: "CSYNC",
    63: "ZONEMD", 64: "SVCB", 65: "HTTPS", 66: "DSYNC",
    67: "HHIT", 68: "BRID", 69: "UNECE", 70: "ISO",
    99: "SPF", 100: "UINFO", 101: "UID", 102: "GID", 103: "UNSPEC",
    104: "NID", 105: "L32", 106: "L64", 107: "LP", 108: "EUI48",
    109: "EUI64", 128: "NXNAME",
    249: "TKEY", 250: "TSIG", 251: "IXFR", 252: "AXFR",
    253: "MAILB", 254: "MAILA", 256: "URI", 257: "CAA",
    258: "AVC", 259: "DOA", 260: "AMTRELAY", 261: "RESINFO",
    262: "WALLET", 263: "CLA", 264: "IPN",
    32768: "TA", 32769: "DLV", 61440: "DELEG"
  });
  const TYPE_NUMBERS = Object.freeze(Object.fromEntries(
    Object.entries(TYPE_CODES).map(([number, name]) => [name, Number(number)])
  ));
  const ALLOWED_TYPES = new Set(SUPPORTED_TYPES);

  function normalizeDnssecOptions(value) {
    if (value === undefined) {
      return Object.freeze({ do: true, cd: false });
    }
    if (!value || typeof value !== "object" || Array.isArray(value)) {
      throw new Error("DNS_DNSSEC_OPTIONS_INVALID");
    }
    if (Object.keys(value).some(key => key !== "do" && key !== "cd")) {
      throw new Error("DNS_DNSSEC_OPTIONS_INVALID");
    }
    const doFlag = value.do === undefined ? true : value.do;
    const cdFlag = value.cd === undefined ? false : value.cd;
    if (typeof doFlag !== "boolean" || typeof cdFlag !== "boolean") {
      throw new Error("DNS_DNSSEC_OPTION_INVALID");
    }
    return Object.freeze({ do: doFlag, cd: cdFlag });
  }
  const STATUS_NAMES = Object.freeze({
    0: "NOERROR",
    1: "FORMERR",
    2: "SERVFAIL",
    3: "NXDOMAIN",
    4: "NOTIMP",
    5: "REFUSED",
    6: "YXDOMAIN",
    7: "YXRRSET",
    8: "NXRRSET",
    9: "NOTAUTH",
    10: "NOTZONE",
    11: "DSOTYPENI",
    16: "BADVERS",
    17: "BADKEY",
    18: "BADTIME",
    19: "BADMODE",
    20: "BADNAME",
    21: "BADALG",
    22: "BADTRUNC",
    23: "BADCOOKIE"
  });
  // IANA special-use namespaces must not be disclosed to a public resolver.
  // IANA specifies that special-use status also applies to subdomains.
  // RFC 6761 §6.5: example names must be treated as ordinary DNS names.
  // They are deliberately exempt from the public-suffix registrability gate.
  const RFC6761_EXAMPLE_SUFFIXES = Object.freeze([
    "example",
    "example.com",
    "example.net",
    "example.org"
  ]);
  const SPECIAL_USE_SUFFIXES = Object.freeze([
    "localhost",
    "local",
    "invalid",
    "test",
    "home.arpa",
    "onion",
    "alt",
    "6tisch.arpa",
    "eap.arpa",
    "eap-noob.arpa",
    "10.in-addr.arpa",
    "254.169.in-addr.arpa",
    "16.172.in-addr.arpa",
    "17.172.in-addr.arpa",
    "18.172.in-addr.arpa",
    "19.172.in-addr.arpa",
    "20.172.in-addr.arpa",
    "21.172.in-addr.arpa",
    "22.172.in-addr.arpa",
    "23.172.in-addr.arpa",
    "24.172.in-addr.arpa",
    "25.172.in-addr.arpa",
    "26.172.in-addr.arpa",
    "27.172.in-addr.arpa",
    "28.172.in-addr.arpa",
    "29.172.in-addr.arpa",
    "30.172.in-addr.arpa",
    "31.172.in-addr.arpa",
    "170.0.0.192.in-addr.arpa",
    "171.0.0.192.in-addr.arpa",
    "168.192.in-addr.arpa",
    "8.e.f.ip6.arpa",
    "9.e.f.ip6.arpa",
    "a.e.f.ip6.arpa",
    "b.e.f.ip6.arpa",
    "ipv4only.arpa",
    "resolver.arpa",
    "service.arpa"
  ]);
  const MAX_ANSWERS = 128;
  const MAX_DATA_LENGTH = 2048;
  const MAX_CONTENT_LENGTH = 262144;
  // DNS RCODE is 12 bits with EDNS(0): 4 header bits + 8 extended bits.
  // Google serializes Status as a JSON integer; that does not widen the DNS RCODE field.
  const MAX_RCODE = 0x0FFF;
  const DEFAULT_TIMEOUT_MS = 7000;

  function validateAbortSignal(signal) {
    if (signal === undefined || signal === null) return;

    if (
      typeof signal !== "object" ||
      typeof signal.aborted !== "boolean" ||
      typeof signal.addEventListener !== "function" ||
      typeof signal.removeEventListener !== "function"
    ) {
      throw new Error("DNS_ABORT_SIGNAL_INVALID");
    }
  }

  function normalizeHostname(input) {
    if (typeof input !== "string") throw new Error("INVALID_INPUT_TYPE");
    const raw = input.trim();
    if (!raw) throw new Error("EMPTY_INPUT");
    if (/[\x00-\x20\x7f]/.test(raw) || raw.includes("\\")) {
      throw new Error("INVALID_DNS_HOSTNAME");
    }

    let url;
    try {
      url = new URL(/^https?:\/\//i.test(raw) ? raw : "https://" + raw);
    } catch {
      throw new Error("INVALID_DNS_HOSTNAME");
    }

    if (
      !/^https?:$/.test(url.protocol) ||
      url.username ||
      url.password ||
      url.port ||
      url.hostname.startsWith("[") ||
      /^(?:\d{1,3}\.){3}\d{1,3}$/.test(url.hostname) ||
      url.hostname === "localhost" ||
      !url.hostname.includes(".")
    ) {
      throw new Error("DNS_REQUIRES_PUBLIC_DOMAIN");
    }

    const hostname = url.hostname.toLowerCase().replace(/\.$/, "");
    if (SPECIAL_USE_SUFFIXES.some(suffix =>
      hostname === suffix || hostname.endsWith("." + suffix)
    )) {
      throw new Error("DNS_SPECIAL_USE_DOMAIN");
    }

    const labels = hostname.split(".");
    if (
      hostname.length > 253 ||
      labels.some(label =>
        label.length < 1 ||
        label.length > 63 ||
        !/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(label)
      )
    ) {
      throw new Error("INVALID_DNS_HOSTNAME");
    }

    const isRfc6761ExampleName = RFC6761_EXAMPLE_SUFFIXES.some(suffix =>
      hostname === suffix || hostname.endsWith("." + suffix)
    );
    const intelligence = window.AbudiPublicSuffixService?.analyze(hostname);
    if (
      !isRfc6761ExampleName &&
      (!intelligence || intelligence.registrableDomain === "none")
    ) {
      throw new Error("DNS_REQUIRES_REGISTRABLE_DOMAIN");
    }

    return hostname;
  }

  function normalizeTypes(types) {
    if (!Array.isArray(types) || types.length === 0 || types.length > 8) {
      throw new Error("DNS_RECORD_TYPES_INVALID");
    }

    const normalized = [...new Set(types.map(type =>
      typeof type === "string" ? type.toUpperCase() : ""
    ))];

    if (
      normalized.length !== types.length ||
      normalized.some(type => !ALLOWED_TYPES.has(type))
    ) {
      throw new Error("DNS_RECORD_TYPE_UNSUPPORTED");
    }

    return normalized;
  }

  function validateAddressRdata(typeCode, value) {
    if (typeCode === 1) {
      const octets = value.split(".");
      if (
        octets.length !== 4 ||
        octets.some(octet =>
          !/^(?:0|[1-9][0-9]{0,2})$/.test(octet) ||
          Number(octet) > 255
        )
      ) {
        throw new Error("DNS_RECORD_RDATA_INVALID");
      }
      return;
    }

    if (typeCode === 28) {
      // Use the platform URL IPv6 parser, but require an actual bracketed
      // IPv6 host. Zone identifiers and IPv4-only literals are not AAAA RDATA.
      try {
        const parsed = new URL("http://[" + value + "]/");
        if (
          !parsed.hostname.startsWith("[") ||
          !parsed.hostname.endsWith("]") ||
          parsed.username ||
          parsed.password ||
          parsed.port
        ) {
          throw new Error("DNS_RECORD_RDATA_INVALID");
        }
      } catch {
        throw new Error("DNS_RECORD_RDATA_INVALID");
      }
    }
  }

  function validateRecordText(value) {
    if (
      typeof value !== "string" ||
      value.length === 0 ||
      value.length > MAX_DATA_LENGTH ||
      /[\x00-\x1f\x7f\u2028\u2029]/.test(value)
    ) {
      throw new Error("DNS_RECORD_DATA_INVALID");
    }
    return value;
  }

  // RRSIG Type Covered uses RR type mnemonics from the IANA registry;
  // unknown/unassigned values use RFC 3597's TYPE<number> representation.
  // This table is separate from query support: signatures can cover types
  // that this client does not itself query.
  const RRSIG_TYPE_CODES = Object.freeze({
    ...TYPE_NUMBERS,
    MD: 3, MF: 4, MB: 7, MG: 8, MR: 9, NULL: 10, WKS: 11,
    HINFO: 13, MINFO: 14, RP: 17, AFSDB: 18, X25: 19, ISDN: 20,
    RT: 21, NSAP: 22, "NSAP-PTR": 23, PX: 26, GPOS: 27, LOC: 29,
    EID: 31, NIMLOC: 32, ATMA: 34, NAPTR: 35, KX: 36, CERT: 37,
    A6: 38, DNAME: 39, SINK: 40, APL: 42, SSHFP: 44,
    IPSECKEY: 45, DHCID: 49, TLSA: 52, SMIMEA: 53,
    DELEGPARAM: 54, HIP: 55, NINFO: 56, RKEY: 57, TALINK: 58,
    OPENPGPKEY: 61, CSYNC: 62, ZONEMD: 63, SVCB: 64,
    HTTPS: 65, DSYNC: 66, HHIT: 67, BRID: 68, UNECE: 69,
    ISO: 70, DELEG: 61440, SPF: 99,
    UINFO: 100, UID: 101, GID: 102, UNSPEC: 103, NID: 104,
    L32: 105, L64: 106, LP: 107, EUI48: 108, EUI64: 109,
    NXNAME: 128, URI: 256, AVC: 258, DOA: 259, AMTRELAY: 260,
    RESINFO: 261, WALLET: 262, CLA: 263, IPN: 264,
    TA: 32768
  });


  // These values identify reserved or transaction-control pseudo types,
  // not signable DNS data RRsets (RFC 4034 / RFC 6891 / RFC 8945).
  const NON_COVERABLE_RR_TYPES = new Set([0, 41, 46, 249, 250, 251, 252, 253, 254, 255, 65535]);

  const RRSIG_ALGORITHM_CODES = Object.freeze({
    RSAMD5: 1, DH: 2, DSA: 3, RSASHA1: 5,
    "DSA-NSEC3-SHA1": 6, "RSASHA1-NSEC3-SHA1": 7,
    RSASHA256: 8, RSASHA512: 10, "ECC-GOST": 12,
    ECDSAP256SHA256: 13, ECDSAP384SHA384: 14,
    ED25519: 15, ED448: 16, SM2SM3: 17,
    "ECC-GOST12": 23, INDIRECT: 252,
    PRIVATEDNS: 253, PRIVATEOID: 254
  });

  function isValidRrsigTime(value) {
    if (/^[0-9]{1,10}$/.test(value)) {
      return Number(value) <= 0xFFFFFFFF;
    }
    if (!/^[0-9]{14}$/.test(value)) return false;

    const year = Number(value.slice(0, 4));
    const month = Number(value.slice(4, 6));
    const day = Number(value.slice(6, 8));
    const hour = Number(value.slice(8, 10));
    const minute = Number(value.slice(10, 12));
    const second = Number(value.slice(12, 14));
    if (
      year < 1 || month < 1 || month > 12 ||
      hour > 23 || minute > 59 || second > 59
    ) return false;
    const leap = year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0);
    const days = [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    return day >= 1 && day <= days[month - 1];
  }

  function normalizeRrsigTypeCovered(data, ownerName) {
    const fields = data.trim().split(/\s+/);
    if (fields.length < 9) throw new Error("DNS_RRSIG_DATA_INVALID");
    const name = fields[0].toUpperCase();
    let code;

    if (Object.prototype.hasOwnProperty.call(RRSIG_TYPE_CODES, name)) {
      code = RRSIG_TYPE_CODES[name];
    } else {
      const generic = /^TYPE([0-9]{1,5})$/.exec(name);
      if (!generic) throw new Error("DNS_RRSIG_DATA_INVALID");
      code = Number(generic[1]);
    }

    if (
      !Number.isInteger(code) ||
      code < 0 ||
      code > 65535 ||
      (code >= 61440 && code <= 65279 && code !== 61440) ||
      NON_COVERABLE_RR_TYPES.has(code)
    ) {
      throw new Error("DNS_RRSIG_DATA_INVALID");
    }

    const algorithmToken = fields[1].toUpperCase();
    const algorithm = /^[0-9]{1,3}$/.test(algorithmToken)
      ? Number(algorithmToken)
      : RRSIG_ALGORITHM_CODES[algorithmToken];
    const labels = fields[2];
    const originalTtl = fields[3];
    const expiration = fields[4];
    const inception = fields[5];
    const keyTag = fields[6];
    const signerName = fields[7];
    const signature = fields.slice(8).join("");

    if (
      !Number.isInteger(algorithm) ||
      algorithm < 0 ||
      algorithm > 255 ||
      !/^[0-9]{1,3}$/.test(labels) ||
      Number(labels) > ownerName.split(".").length - (ownerName.startsWith("*.") ? 1 : 0) ||
      !/^[0-9]{1,10}$/.test(originalTtl) ||
      Number(originalTtl) > 0x7FFFFFFF ||
      !isValidRrsigTime(expiration) ||
      !isValidRrsigTime(inception) ||
      !/^[0-9]{1,5}$/.test(keyTag) ||
      Number(keyTag) > 65535
    ) {
      throw new Error("DNS_RRSIG_DATA_INVALID");
    }

    let normalizedSigner;
    try {
      normalizedSigner = normalizeAnswerName(signerName, "DNS_RRSIG_DATA_INVALID");
    } catch {
      throw new Error("DNS_RRSIG_DATA_INVALID");
    }
    if (
      ownerName !== normalizedSigner &&
      !ownerName.endsWith("." + normalizedSigner)
    ) {
      throw new Error("DNS_RRSIG_DATA_INVALID");
    }

    const compactSignature = signature.replace(/\\s+/g, "");
    if (
      !compactSignature ||
      compactSignature.length % 4 !== 0 ||
      !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(compactSignature)
    ) {
      throw new Error("DNS_RRSIG_DATA_INVALID");
    }

    return Object.freeze({ name, code, originalTTL: Number(originalTtl), labels: Number(labels) });
  }

  // Google documents that clients must tolerate DNSSEC RRs in JSON even
  // when DO=false. Keep known DNSSEC RRs separate from the requested answer.
  const DNSSEC_AUXILIARY_TYPES = new Set([
    24, 25, 30, 43, 46, 47, 48, 50, 51, 59, 60, 32768, 32769
  ]);
  // DNSSEC companions permitted at a CNAME owner under RFC 2181/modern
  // DNSSEC semantics. Other DNSSEC metadata cannot legitimize CNAME coexistence.
  const DNSSEC_CNAME_COMPANION_TYPES = new Set([24, 25, 30, 46, 47]);

  function normalizeAnswerName(value, errorCode) {
    if (typeof value !== "string" || value.length === 0) {
      throw new Error(errorCode);
    }
    const name = value.toLowerCase().replace(/\.$/, "");
    if (
      !name ||
      name.length > 253 ||
      name.split(".").some(label =>
        label.length < 1 ||
        label.length > 63 ||
        label !== "*" &&
        !/^[a-z0-9_](?:[a-z0-9_-]*[a-z0-9_])?$/.test(label)
      )
    ) {
      throw new Error(errorCode);
    }
    return name;
  }

  function normalizeCnameTarget(value) {
    if (typeof value !== "string" || value.length === 0 || value !== value.trim()) {
      throw new Error("DNS_CNAME_TARGET_INVALID");
    }
    // The DNS root is a valid target name, represented by "." in presentation
    // format and by the empty string after removing its terminal root label.
    if (value === ".") return "";
    const target = value.endsWith(".") ? value.slice(0, -1) : value;
    if (
      !target ||
      target.length > 253 ||
      target.split(".").some(label =>
        label.length < 1 ||
        label.length > 63 ||
        label !== "*" &&
        !/^[a-z0-9_](?:[a-z0-9_-]*[a-z0-9_])?$/.test(label)
      )
    ) {
      throw new Error("DNS_CNAME_TARGET_INVALID");
    }
    return target.toLowerCase();
  }

  function parseSoaRdata(value) {
    if (typeof value !== "string" || value !== value.trim()) {
      throw new Error("DNS_SOA_RDATA_INVALID");
    }
    const fields = value.split(/\s+/);
    if (fields.length !== 7) throw new Error("DNS_SOA_RDATA_INVALID");

    let mname;
    let rname;
    try {
      mname = normalizeAnswerName(fields[0], "DNS_SOA_RDATA_INVALID");
      rname = normalizeAnswerName(fields[1], "DNS_SOA_RDATA_INVALID");
    } catch {
      throw new Error("DNS_SOA_RDATA_INVALID");
    }

    const numeric = fields.slice(2).map(field => {
      if (!/^[0-9]{1,10}$/.test(field)) {
        throw new Error("DNS_SOA_RDATA_INVALID");
      }
      const number = Number(field);
      if (!Number.isInteger(number) || number < 0 || number > 0xFFFFFFFF) {
        throw new Error("DNS_SOA_RDATA_INVALID");
      }
      return number;
    });

    return Object.freeze({
      mname,
      rname,
      serial: numeric[0],
      refresh: numeric[1],
      retry: numeric[2],
      expire: numeric[3],
      minimum: numeric[4]
    });
  }

  function deriveNegativeSoaCacheEvidence(authorityRecords, negativeName) {
    if (typeof negativeName !== "string" || !negativeName) return null;

    const matching = authorityRecords.filter(record =>
      record.typeCode === 6 &&
      record.soa &&
      (negativeName === record.name || negativeName.endsWith("." + record.name))
    );
    if (!matching.length) return null;

    const closestOwnerLength = Math.max(...matching.map(record => record.name.length));
    const closest = matching.filter(record => record.name.length === closestOwnerLength);
    // Multiple SOA RDATA at the same closest owner is ambiguous for this
    // advisory cache-TTL calculation; retain raw evidence without guessing.
    if (closest.length !== 1) return null;

    const record = closest[0];
    return Object.freeze({
      owner: record.name,
      ttl: record.ttl,
      minimum: record.soa.minimum,
      negativeTtlCandidateSeconds: Math.min(record.ttl, record.soa.minimum),
      basis: "RFC2308_MINIMUM_OF_SOA_TTL_AND_MINIMUM",
      cryptographicallyValidated: false
    });
  }

  function normalizeDnsTypeBitmap(tokens, errorCode) {
    if (!Array.isArray(tokens) || tokens.length === 0 || tokens.length > 256) {
      throw new Error(errorCode);
    }

    const normalized = tokens.map(token => {
      if (typeof token !== "string" || !token) throw new Error(errorCode);
      const value = token.toUpperCase();
      if (/^TYPE[0-9]{1,5}$/.test(value)) {
        const code = Number(value.slice(4));
        if (!Number.isInteger(code) || code < 1 || code > 65535) {
          throw new Error(errorCode);
        }
        return TYPE_CODES[code] || "TYPE" + code;
      }
      if (
        !/^[A-Z][A-Z0-9-]{0,15}$/.test(value) ||
        !Object.prototype.hasOwnProperty.call(TYPE_NUMBERS, value)
      ) {
        throw new Error(errorCode);
      }
      return value;
    });

    if (new Set(normalized).size !== normalized.length) {
      throw new Error(errorCode);
    }
    return Object.freeze(normalized);
  }

  function parseNsecRdata(value) {
    if (typeof value !== "string" || value !== value.trim()) {
      throw new Error("DNS_NSEC_RDATA_INVALID");
    }
    const fields = value.split(/\s+/);
    if (fields.length < 1) throw new Error("DNS_NSEC_RDATA_INVALID");

    let nextDomainName;
    try {
      nextDomainName = normalizeCnameTarget(fields[0]) || ".";
    } catch {
      throw new Error("DNS_NSEC_RDATA_INVALID");
    }

    const types = fields.length === 1
      ? Object.freeze([])
      : normalizeDnsTypeBitmap(fields.slice(1), "DNS_NSEC_RDATA_INVALID");
    return Object.freeze({ nextDomainName, types });
  }

  function parseNsec3ParamRdata(value) {
    if (typeof value !== "string" || value !== value.trim()) {
      throw new Error("DNS_NSEC3PARAM_RDATA_INVALID");
    }
    const fields = value.split(/\s+/);
    if (fields.length !== 4) throw new Error("DNS_NSEC3PARAM_RDATA_INVALID");

    const [algorithmText, flagsText, iterationsText, saltText] = fields;
    if (
      !/^[0-9]{1,3}$/.test(algorithmText) ||
      !/^[0-9]{1,3}$/.test(flagsText) ||
      !/^[0-9]{1,5}$/.test(iterationsText)
    ) {
      throw new Error("DNS_NSEC3PARAM_RDATA_INVALID");
    }

    const hashAlgorithm = Number(algorithmText);
    const flags = Number(flagsText);
    const iterations = Number(iterationsText);
    if (
      hashAlgorithm > 255 ||
      flags > 255 ||
      iterations > 65535
    ) {
      throw new Error("DNS_NSEC3PARAM_RDATA_INVALID");
    }

    let saltHex = null;
    if (saltText !== "-") {
      if (
        saltText.length === 0 ||
        saltText.length > 510 ||
        saltText.length % 2 !== 0 ||
        !/^[0-9a-f]+$/i.test(saltText)
      ) {
        throw new Error("DNS_NSEC3PARAM_RDATA_INVALID");
      }
      saltHex = saltText.toUpperCase();
    }

    const ignored = flags !== 0;
    return Object.freeze({
      hashAlgorithm,
      flags,
      iterations,
      saltHex,
      usable: !ignored,
      ignored,
      ignoreReason: ignored ? "NSEC3PARAM_FLAGS_NONZERO_IGNORED" : null
    });
  }

  function parseNsec3Rdata(value, ownerName) {
    if (typeof value !== "string" || value !== value.trim()) {
      throw new Error("DNS_NSEC3_RDATA_INVALID");
    }
    const fields = value.split(/\s+/);
    // NSEC3 type bitmaps may be empty for an empty non-terminal.
    if (fields.length < 5) throw new Error("DNS_NSEC3_RDATA_INVALID");

    const [algorithmText, flagsText, iterationsText, saltText, nextHashText] = fields;
    if (
      !/^[0-9]{1,3}$/.test(algorithmText) ||
      !/^[0-9]{1,3}$/.test(flagsText) ||
      !/^[0-9]{1,5}$/.test(iterationsText)
    ) {
      throw new Error("DNS_NSEC3_RDATA_INVALID");
    }

    const hashAlgorithm = Number(algorithmText);
    const flags = Number(flagsText);
    const iterations = Number(iterationsText);
    if (
      hashAlgorithm > 255 ||
      flags > 255 ||
      iterations > 65535
    ) {
      throw new Error("DNS_NSEC3_RDATA_INVALID");
    }

    let saltHex = null;
    if (saltText !== "-") {
      if (
        saltText.length === 0 ||
        saltText.length > 510 ||
        saltText.length % 2 !== 0 ||
        !/^[0-9a-f]+$/i.test(saltText)
      ) {
        throw new Error("DNS_NSEC3_RDATA_INVALID");
      }
      saltHex = saltText.toUpperCase();
    }

    const nextHashedOwner = nextHashText.toUpperCase();
    if (!/^[0-9A-V]+$/.test(nextHashedOwner)) {
      throw new Error("DNS_NSEC3_RDATA_INVALID");
    }

    // RFC 5155 presentation format: unpadded Base32hex.
    // RFC 4648 permits encoded lengths modulo 8 of 0, 2, 4, 5, or 7.
    const remainder = nextHashedOwner.length % 8;
    if (![0, 2, 4, 5, 7].includes(remainder)) {
      throw new Error("DNS_NSEC3_RDATA_INVALID");
    }
    const base32hexValue = character => {
      const code = character.charCodeAt(0);
      return code >= 48 && code <= 57 ? code - 48 : code - 65 + 10;
    };
    const finalValue = base32hexValue(nextHashedOwner[nextHashedOwner.length - 1]);
    const unusedBits = remainder === 2 ? 2
      : remainder === 4 ? 4
        : remainder === 5 ? 1
          : remainder === 7 ? 3
            : 0;
    if (unusedBits > 0 && (finalValue & ((1 << unusedBits) - 1)) !== 0) {
      throw new Error("DNS_NSEC3_RDATA_INVALID");
    }
    const decodedHashLength = Math.floor(nextHashedOwner.length * 5 / 8);
    if (decodedHashLength < 1 || decodedHashLength > 255) {
      throw new Error("DNS_NSEC3_RDATA_INVALID");
    }

    const ownerHashLabel = ownerName.split(".")[0].toUpperCase();
    if (
      !/^[0-9A-V]+$/.test(ownerHashLabel) ||
      (hashAlgorithm === 1 &&
        (ownerHashLabel.length !== 32 || nextHashedOwner.length !== 32))
    ) {
      throw new Error("DNS_NSEC3_RDATA_INVALID");
    }

    const types = fields.length === 5
      ? Object.freeze([])
      : normalizeDnsTypeBitmap(fields.slice(5), "DNS_NSEC3_RDATA_INVALID");
    // RFC 5155 §7.1: NSEC3 MUST NOT appear in its own Type Bit Maps.
    if (types.includes("NSEC3")) {
      throw new Error("DNS_NSEC3_RDATA_INVALID");
    }
    return Object.freeze({
      hashAlgorithm,
      hashAlgorithmSupported: hashAlgorithm === 1,
      flags,
      optOut: flags === 1,
      usable: flags === 0 || flags === 1,
      ignored: flags !== 0 && flags !== 1,
      ignoreReason: flags !== 0 && flags !== 1
        ? "NSEC3_UNKNOWN_FLAGS_IGNORED"
        : null,
      iterations,
      saltHex,
      nextHashedOwner,
      types,
      cryptographicallyValidated: false
    });
  }

  const MAX_EXTENDED_DNS_ERRORS = 16;
  const MAX_DIAGNOSTIC_TEXT_LENGTH = 512;

  function normalizeDiagnosticText(value) {
    if (typeof value !== "string") return null;

    const sanitized = value.replace(/[\x00-\x1f\x7f\u2028\u2029]/g, " ").trim();
    return Object.freeze({
      text: sanitized.slice(0, MAX_DIAGNOSTIC_TEXT_LENGTH),
      sanitized: sanitized !== value,
      truncated: sanitized.length > MAX_DIAGNOSTIC_TEXT_LENGTH
    });
  }

  function parseResolverDiagnostics(payload) {
    const warnings = [];
    let comment = null;
    const extendedErrors = [];

    if (payload.Comment !== undefined) {
      const normalized = normalizeDiagnosticText(payload.Comment);
      if (normalized === null || !normalized.text) {
        warnings.push("DNS_COMMENT_INVALID");
      } else {
        comment = normalized.text;
        if (normalized.sanitized) warnings.push("DNS_COMMENT_SANITIZED");
        if (normalized.truncated) warnings.push("DNS_COMMENT_TRUNCATED");
      }
    }

    if (payload.extended_dns_errors !== undefined) {
      if (
        !Array.isArray(payload.extended_dns_errors) ||
        payload.extended_dns_errors.length > MAX_EXTENDED_DNS_ERRORS
      ) {
        warnings.push("DNS_EXTENDED_ERRORS_SECTION_INVALID");
      } else {
        for (const entry of payload.extended_dns_errors) {
          if (
            !entry ||
            typeof entry !== "object" ||
            Array.isArray(entry) ||
            !Number.isInteger(entry.info_code) ||
            entry.info_code < 0 ||
            entry.info_code > 65535
          ) {
            warnings.push("DNS_EXTENDED_ERROR_ENTRY_INVALID");
            continue;
          }

          let extraText = "";
          if (entry.extra_text !== undefined) {
            const normalized = normalizeDiagnosticText(entry.extra_text);
            if (normalized === null) {
              warnings.push("DNS_EXTENDED_ERROR_TEXT_INVALID");
            } else {
              extraText = normalized.text;
              if (normalized.sanitized) warnings.push("DNS_EXTENDED_ERROR_TEXT_SANITIZED");
              if (normalized.truncated) warnings.push("DNS_EXTENDED_ERROR_TEXT_TRUNCATED");
            }
          }

          extendedErrors.push(Object.freeze({
            infoCode: entry.info_code,
            extraText
          }));
        }
      }
    }

    return Object.freeze({
      comment,
      extendedDnsErrors: Object.freeze(extendedErrors),
      diagnosticWarnings: Object.freeze([...new Set(warnings)])
    });
  }

  function parseResponse(
    payload,
    requestedType,
    hostname,
    dnssecRecordsRequested = false,
    checkingDisabledRequested = false
  ) {
    if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
      throw new Error("DNS_RESPONSE_INVALID");
    }
    if (typeof dnssecRecordsRequested !== "boolean") {
      throw new Error("DNS_DNSSEC_REQUEST_FLAG_INVALID");
    }
    if (typeof checkingDisabledRequested !== "boolean") {
      throw new Error("DNS_DNSSEC_REQUEST_FLAG_INVALID");
    }

    // Google Public DNS JSON serializes DNS header flags as booleans.
    // Missing flags remain optional for compatible resolvers and fixtures.
    for (const flag of ["TC", "RD", "RA", "AD", "CD"]) {
      if (payload[flag] !== undefined && typeof payload[flag] !== "boolean") {
        throw new Error("DNS_RESPONSE_FLAG_INVALID");
      }
    }

    if (payload.TC === true) {
      throw new Error("DNS_RESPONSE_TRUNCATED");
    }

    if (
      !Number.isInteger(payload.Status) ||
      payload.Status < 0 ||
      payload.Status > MAX_RCODE
    ) {
      throw new Error("DNS_RESPONSE_STATUS_INVALID");
    }

    const status = payload.Status;
    const questions = payload.Question;
    if (!Array.isArray(questions) || questions.length !== 1) {
      throw new Error("DNS_QUESTION_SECTION_INVALID");
    }
    {
      const question = questions[0];
      const questionName = typeof question?.name === "string"
        ? question.name.toLowerCase().replace(/\.$/, "")
        : "";
      if (
        questionName !== hostname.toLowerCase().replace(/\.$/, "") ||
        question.type !== TYPE_NUMBERS[requestedType]
      ) {
        throw new Error("DNS_QUESTION_MISMATCH");
      }
    }

    const answers = payload.Answer === undefined ? [] : payload.Answer;

    if (!Array.isArray(answers) || answers.length > MAX_ANSWERS) {
      throw new Error("DNS_ANSWER_SECTION_INVALID");
    }

    const authority = payload.Authority === undefined ? [] : payload.Authority;
    if (!Array.isArray(authority) || authority.length > MAX_ANSWERS) {
      throw new Error("DNS_AUTHORITY_SECTION_INVALID");
    }

    const normalizedAuthority = authority.map(record => {
      if (
        !record ||
        typeof record !== "object" ||
        Array.isArray(record) ||
        !Number.isInteger(record.type) ||
        record.type < 0 ||
        record.type > 65535 ||
        typeof record.data !== "string" ||
        !Number.isInteger(record.TTL) ||
        record.TTL < 0 ||
        record.TTL > 0x7FFFFFFF
      ) {
        throw new Error("DNS_AUTHORITY_RECORD_INVALID");
      }
      const data = validateRecordText(record.data);
      const name = normalizeAnswerName(record.name, "DNS_AUTHORITY_RECORD_INVALID");
      const rrsigTypeCovered = record.type === 46
        ? normalizeRrsigTypeCovered(data, name)
        : null;
      return Object.freeze({
        name,
        type: TYPE_CODES[record.type] || "TYPE" + record.type,
        typeCode: record.type,
        ttl: record.TTL,
        data,
        rrsigTypeCovered,
        soa: record.type === 6 ? parseSoaRdata(data) : null,
        nsec: record.type === 47 ? parseNsecRdata(data) : null,
        nsec3: record.type === 50
          ? parseNsec3Rdata(data, normalizeAnswerName(record.name, "DNS_AUTHORITY_RECORD_INVALID"))
          : null,
        nsec3param: record.type === 51 ? parseNsec3ParamRdata(data) : null
      });
    });

    const authorityRrsetTtls = new Map();
    const authorityRrsigTtls = new Map();
    const authorityRrsigOriginalTtls = new Map();
    for (const record of normalizedAuthority) {
      const key = record.name + "|" + record.typeCode;
      if (record.typeCode !== 46) {
        const previous = authorityRrsetTtls.get(key);
        if (previous !== undefined && previous !== record.ttl) {
          throw new Error("DNS_AUTHORITY_RRSET_TTL_MISMATCH");
        }
        authorityRrsetTtls.set(key, record.ttl);
      } else {
        const covered = record.rrsigTypeCovered;
        const coveredKey = record.name + "|" +
          (covered.code === null ? covered.name : "TYPECODE:" + covered.code);
        const previous = authorityRrsigTtls.get(coveredKey);
        if (previous !== undefined && previous !== record.ttl) {
          throw new Error("DNS_AUTHORITY_RRSIG_TTL_MISMATCH");
        }
        authorityRrsigTtls.set(coveredKey, record.ttl);

        const previousOriginalTTL = authorityRrsigOriginalTtls.get(coveredKey);
        if (
          previousOriginalTTL !== undefined &&
          previousOriginalTTL !== covered.originalTTL
        ) {
          throw new Error("DNS_AUTHORITY_RRSIG_ORIGINAL_TTL_MISMATCH");
        }
        authorityRrsigOriginalTtls.set(coveredKey, covered.originalTTL);
      }
    }

    // Validate after indexing every RRset so response ordering cannot bypass
    // the RRSIG-to-covered-RRset TTL consistency check.
    for (const record of normalizedAuthority) {
      if (record.typeCode !== 46) continue;
      const covered = record.rrsigTypeCovered;
      if (covered.code === null) continue;
      const coveredTtl = authorityRrsetTtls.get(record.name + "|" + covered.code);
      if (coveredTtl !== undefined && coveredTtl !== record.ttl) {
        throw new Error("DNS_AUTHORITY_RRSIG_TTL_MISMATCH");
      }
    }

    const rrsetTtls = new Map();
    const seenRecords = new Set();
    const normalizedAnswers = answers.map(answer => {
      if (
        !answer ||
        typeof answer !== "object" ||
        Array.isArray(answer) ||
        !Number.isInteger(answer.type) ||
        answer.type < 0 ||
        answer.type > 65535 ||
        typeof answer.data !== "string"
      ) {
        throw new Error("DNS_RECORD_INVALID");
      }

      if (
        !Number.isInteger(answer.TTL) ||
        answer.TTL < 0 ||
        answer.TTL > 0x7FFFFFFF
      ) {
        throw new Error("DNS_RECORD_INVALID");
      }

      const name = normalizeAnswerName(answer.name, "DNS_RECORD_DATA_INVALID");
      const data = validateRecordText(answer.data);
      if (answer.type === 1 || answer.type === 28) {
        validateAddressRdata(answer.type, data);
      }
      const type = TYPE_CODES[answer.type] || "TYPE" + answer.type;
      const rrsigTypeCovered = answer.type === 46
        ? normalizeRrsigTypeCovered(data, name)
        : null;
      const rrsetKey = name + "|" + answer.type;

      if (answer.type !== 46) {
        const previousTtl = rrsetTtls.get(rrsetKey);
        if (previousTtl !== undefined && previousTtl !== answer.TTL) {
          throw new Error("DNS_RRSET_TTL_MISMATCH");
        }
        rrsetTtls.set(rrsetKey, answer.TTL);
      }

      const recordKey = rrsetKey + "|" + data;
      if (seenRecords.has(recordKey)) {
        throw new Error("DNS_RR_DUPLICATE");
      }
      seenRecords.add(recordKey);

      const cnameTarget = answer.type === 5
        ? normalizeCnameTarget(data)
        : null;

      return {
        name, typeCode: answer.type, type, ttl: answer.TTL, data, cnameTarget,
        rrsigTypeCovered
      };
    });

    // RFC 4034 §3: each RRSIG TTL is associated with its Type Covered RRset.
    // Different covered types at one owner may legitimately have different TTLs.
    const rrsigTtls = new Map();
    const rrsigOriginalTtls = new Map();
    for (const record of normalizedAnswers) {
      if (record.typeCode !== 46) continue;
      const covered = record.rrsigTypeCovered;
      const coveredKey = record.name + "|" +
        (covered.code === null ? covered.name : "TYPECODE:" + covered.code);
      const previousTtl = rrsigTtls.get(coveredKey);
      if (previousTtl !== undefined && previousTtl !== record.ttl) {
        throw new Error("DNS_RRSIG_TTL_MISMATCH");
      }
      rrsigTtls.set(coveredKey, record.ttl);

      const previousOriginalTTL = rrsigOriginalTtls.get(coveredKey);
      if (
        previousOriginalTTL !== undefined &&
        previousOriginalTTL !== covered.originalTTL
      ) {
        throw new Error("DNS_RRSIG_ORIGINAL_TTL_MISMATCH");
      }
      rrsigOriginalTtls.set(coveredKey, covered.originalTTL);

      if (covered.code !== null) {
        const coveredRrsetTtl = rrsetTtls.get(record.name + "|" + covered.code);
        if (coveredRrsetTtl !== undefined && coveredRrsetTtl !== record.ttl) {
          throw new Error("DNS_RRSIG_TTL_MISMATCH");
        }
      }
    }

    // CNAME redirects one owner; DNAME redirects every strict descendant
    // and requires a matching synthesized CNAME at the original QNAME.
    const cnameTargets = new Map();
    const dnameTargets = new Map();
    const ownerTypes = new Map();
    for (const record of normalizedAnswers) {
      if (DNSSEC_AUXILIARY_TYPES.has(record.typeCode)) continue;
      if (!ownerTypes.has(record.name)) ownerTypes.set(record.name, new Set());
      ownerTypes.get(record.name).add(record.typeCode);
      if (record.typeCode === 5) {
        const previous = cnameTargets.get(record.name);
        if (previous !== undefined && previous !== record.cnameTarget) {
          throw new Error("DNS_CNAME_CONFLICT");
        }
        cnameTargets.set(record.name, record.cnameTarget);
      }
      if (record.typeCode === 39) {
        const target = normalizeCnameTarget(record.data);
        const previous = dnameTargets.get(record.name);
        if (previous !== undefined && previous !== target) {
          throw new Error("DNS_DNAME_CONFLICT");
        }
        dnameTargets.set(record.name, target);
      }
    }

    for (const [owner, types] of ownerTypes) {
      if (types.has(5) && [...types].some(type => type !== 5)) {
        throw new Error("DNS_CNAME_CONFLICT");
      }
      if (types.has(39) && types.has(5)) {
        throw new Error("DNS_DNAME_CONFLICT");
      }
    }

    for (const owner of dnameTargets.keys()) {
      for (const record of normalizedAnswers) {
        if (
          record.name !== owner &&
          record.name.endsWith("." + owner) &&
          !(record.typeCode === 5 && record.name === hostname)
        ) {
          throw new Error("DNS_DNAME_OCCLUDED_DATA");
        }
      }
    }

    for (const record of normalizedAnswers) {
      if (
        cnameTargets.has(record.name) &&
        DNSSEC_AUXILIARY_TYPES.has(record.typeCode) &&
        !DNSSEC_CNAME_COMPANION_TYPES.has(record.typeCode)
      ) {
        throw new Error("DNS_CNAME_CONFLICT");
      }
    }

    const questionName = hostname.toLowerCase().replace(/\.$/, "");
    const reachableOwners = new Set([questionName]);
    const dnameRecords = [];
    let finalCnameTarget = null;
    {
      let current = questionName;
      let stopTraversal = false;
      for (let hop = 0; hop < normalizedAnswers.length && !stopTraversal; hop += 1) {
        let matchingDnameOwner = null;
        for (const owner of dnameTargets.keys()) {
          if (
            current !== owner &&
            current.endsWith("." + owner) &&
            (matchingDnameOwner === null || owner.length > matchingDnameOwner.length)
          ) {
            matchingDnameOwner = owner;
          }
        }

        if (matchingDnameOwner !== null) {
          const target = dnameTargets.get(matchingDnameOwner);
          const prefix = current.slice(0, -(matchingDnameOwner.length + 1));
          const synthesizedTarget = target ? prefix + "." + target : prefix;
          if (!synthesizedTarget || synthesizedTarget.length > 253) {
            throw new Error("DNS_DNAME_SYNTHESIS_INVALID");
          }
          if (cnameTargets.get(current) !== synthesizedTarget) {
            throw new Error("DNS_DNAME_SYNTHESIS_MISMATCH");
          }

          const dnameRecord = normalizedAnswers.find(record =>
            record.typeCode === 39 && record.name === matchingDnameOwner
          );
          const synthesizedCnameRecord = normalizedAnswers.find(record =>
            record.typeCode === 5 && record.name === current
          );
          if (!dnameRecord || !synthesizedCnameRecord) {
            throw new Error("DNS_DNAME_SYNTHESIS_MISMATCH");
          }
          if (
            synthesizedCnameRecord.ttl !== 0 &&
            synthesizedCnameRecord.ttl !== dnameRecord.ttl
          ) {
            throw new Error("DNS_DNAME_TTL_MISMATCH");
          }
          dnameRecords.push(dnameRecord);
          if (reachableOwners.has(synthesizedTarget)) throw new Error("DNS_CNAME_LOOP");
          reachableOwners.add(synthesizedTarget);
          current = synthesizedTarget;
          if (requestedType === "CNAME") {
            stopTraversal = true;
            continue;
          }
          continue;
        }

        const directTarget = cnameTargets.get(current);
        if (directTarget !== undefined) {
          if (requestedType === "CNAME") {
            stopTraversal = true;
            continue;
          }
          if (reachableOwners.has(directTarget)) throw new Error("DNS_CNAME_LOOP");
          reachableOwners.add(directTarget);
          current = directTarget;
          continue;
        }

        stopTraversal = true;
      }

      if (requestedType !== "CNAME") {
        const hasFurtherAlias = cnameTargets.has(current) ||
          [...dnameTargets.keys()].some(owner => current !== owner && current.endsWith("." + owner));
        if (hasFurtherAlias) throw new Error("DNS_CNAME_CHAIN_TOO_DEEP");
        if (reachableOwners.size > 1) finalCnameTarget = current;
      }
    }

    const requestedTypeCode = TYPE_NUMBERS[requestedType];
    const records = [];
    const dnssecRecords = [];
    const dnameRecordSet = new Set(dnameRecords);
    const dnameOwnerNames = new Set(dnameRecords.map(record => record.name));

    for (const record of normalizedAnswers) {
      const publicRecord = Object.freeze({
        name: record.name,
        type: record.type,
        ttl: record.ttl,
        data: record.data,
        ...(record.rrsigTypeCovered
          ? { rrsigTypeCovered: record.rrsigTypeCovered }
          : {})
      });

      if (record.typeCode === 39 && dnameRecordSet.has(record)) {
        continue;
      }

      if (
        !reachableOwners.has(record.name) &&
        !(DNSSEC_AUXILIARY_TYPES.has(record.typeCode) && dnameOwnerNames.has(record.name))
      ) {
        throw new Error("DNS_ANSWER_OWNER_MISMATCH");
      }

      if (
        DNSSEC_AUXILIARY_TYPES.has(record.typeCode) &&
        record.typeCode !== requestedTypeCode
      ) {
        // DNSSEC companions remain supplemental unless the queried RR type
        // itself is DS or DNSKEY. A requested DS/DNSKEY RRset is an ordinary
        // answer to that query, but it is still not cryptographically trusted.
        dnssecRecords.push(publicRecord);
        continue;
      }

      if (!reachableOwners.has(record.name)) {
        throw new Error("DNS_ANSWER_OWNER_MISMATCH");
      }

      const isExpectedCname = requestedType !== "CNAME" && record.typeCode === 5;
      const isRequestedType = record.typeCode === requestedTypeCode;
      if (!isExpectedCname && !isRequestedType) {
        throw new Error("DNS_ANSWER_TYPE_MISMATCH");
      }

      if (requestedType === "CNAME" && record.name !== hostname.toLowerCase().replace(/\.$/, "")) {
        throw new Error("DNS_ANSWER_OWNER_MISMATCH");
      }

      records.push(publicRecord);
    }

    const diagnostics = parseResolverDiagnostics(payload);
    const statusName = STATUS_NAMES[status] || "RCODE_" + status;
    const hasRequestedRrset = records.some(record => record.type === requestedType);
    if (status === 3 && hasRequestedRrset) {
      throw new Error("DNS_NXDOMAIN_ANSWER_CONFLICT");
    }
    const cnameFollowUp = status === 0 &&
      requestedType !== "CNAME" &&
      !hasRequestedRrset &&
      finalCnameTarget !== null
      ? Object.freeze({
        // normalizeCnameTarget uses the empty string internally for the DNS
        // root. Preserve its presentation form in public follow-up metadata.
        target: finalCnameTarget || ".",
        basis: "CNAME_TARGET_NOT_RESOLVED_IN_ANSWER",
        definitive: false
      })
      : null;
    const aliasTargetNxdomain = status === 3 &&
      requestedType !== "CNAME" &&
      finalCnameTarget !== null;
    const outcome = status === 0
      ? (hasRequestedRrset
        ? "answer"
        : cnameFollowUp
          ? "cname-follow-up-required"
          : "no-data-candidate")
      : aliasTargetNxdomain
        ? "alias-target-nxdomain"
        : status === 3
          ? "nxdomain"
          : "resolver-error";
    const negativeName = outcome === "alias-target-nxdomain"
      ? finalCnameTarget
      : outcome === "nxdomain" || outcome === "no-data-candidate"
        ? hostname.toLowerCase().replace(/\.$/, "")
        : null;
    const coverageEngine = window.AbudiDNSSECNsecCoverage;
    if (typeof coverageEngine?.evaluateNsecCoverage !== "function") {
      throw new Error("DNSSEC_NSEC_COVERAGE_ENGINE_NOT_READY");
    }
    const nsecCoverage = negativeName === null
      ? null
      : coverageEngine.evaluateNsecCoverage(normalizedAuthority, negativeName);
    const soaCache = negativeName
      ? deriveNegativeSoaCacheEvidence(normalizedAuthority, negativeName)
      : null;
    const negativeEvidence = outcome === "no-data-candidate"
      ? Object.freeze({
        basis: "NOERROR_WITHOUT_REQUESTED_RRSET_IN_ANSWER",
        authoritySection: authority.length === 0
          ? "empty-or-absent"
          : normalizedAuthority.some(record => record.typeCode === 6)
            ? "present-soa-parsed-other-records-uninterpreted"
            : "present-not-interpreted",
        authorityRecordCount: authority.length,
        soaCache,
        definitive: false
      })
      : outcome === "alias-target-nxdomain"
        ? Object.freeze({
          basis: "NXDOMAIN_AFTER_CNAME_CHAIN",
          terminalName: finalCnameTarget || ".",
          authoritySection: authority.length === 0
          ? "empty-or-absent"
          : normalizedAuthority.some(record => record.typeCode === 6)
            ? "present-soa-parsed-other-records-uninterpreted"
            : "present-not-interpreted",
          authorityRecordCount: authority.length,
          soaCache,
          definitive: false
        })
        : outcome === "nxdomain"
          ? Object.freeze({
            basis: "NXDOMAIN_RCODE_FROM_RESOLVER",
            terminalName: hostname.toLowerCase().replace(/\.$/, ""),
            authoritySection: authority.length === 0
          ? "empty-or-absent"
          : normalizedAuthority.some(record => record.typeCode === 6)
            ? "present-soa-parsed-other-records-uninterpreted"
            : "present-not-interpreted",
            authorityRecordCount: authority.length,
            soaCache,
            definitive: false
          })
          : null;

    return Object.freeze({
      hostname,
      requestedType,
      classCode: DNS_CLASS_IN,
      status,
      statusName,
      outcome,
      negativeEvidence,
      nsecCoverage,
      nsec3Coverage: null,
      nsec3ParameterConsistency: null,
      nsec3StructuralAnalysisBlocked: false,
      authorityRecordCount: authority.length,
      cnameFollowUp,
      dnameRecords: Object.freeze(dnameRecords.map(record => Object.freeze({
        name: record.name,
        type: record.type,
        ttl: record.ttl,
        data: record.data
      }))),
      // AD is asserted by the recursive resolver; this client does not
      // independently validate signatures or build a DNSSEC chain of trust.
      authenticatedData: payload.AD === true,
      resolverAuthenticatedData: payload.AD === true,
      resolverCheckingDisabled: payload.CD === true,
      resolverCheckingMode: payload.CD === true
        ? "disabled"
        : payload.CD === false
          ? "not-disabled"
          : "not-reported",
      dnssecRecordsRequested,
      dnssecOkRequested: dnssecRecordsRequested,
      checkingDisabledRequested,
      resolverCheckingRequestEcho: payload.CD === undefined
        ? "not-reported"
        : payload.CD === checkingDisabledRequested
          ? "matched"
          : "mismatch",
      dnssecValidation: "not-performed",
      recursionAvailable: payload.RA === true,
      truncated: payload.TC === true,
      comment: diagnostics.comment,
      extendedDnsErrors: diagnostics.extendedDnsErrors,
      diagnosticWarnings: diagnostics.diagnosticWarnings,
      records: Object.freeze(records),
      dnssecRecords: Object.freeze(dnssecRecords),
      authorityRecords: Object.freeze(normalizedAuthority.map(record => Object.freeze({
        name: record.name,
        type: record.type,
        ttl: record.ttl,
        data: record.data,
        ...(record.rrsigTypeCovered
          ? { rrsigTypeCovered: record.rrsigTypeCovered }
          : {}),
        nsec: record.nsec,
        nsec3: record.nsec3,
        nsec3param: record.nsec3param
      })))
    });
  }

  function awaitWithAbort(value, signal, onAbort, onLateResolve) {
    if (signal.aborted) {
      if (typeof onAbort === "function") onAbort();
      const error = new Error("DNS_OPERATION_ABORTED");
      error.name = "AbortError";
      return Promise.reject(error);
    }

    return new Promise((resolve, reject) => {
      let settled = false;
      let aborted = false;

      const cleanup = () => {
        signal.removeEventListener("abort", abort);
      };

      const finish = (callback, result) => {
        if (settled) return;
        settled = true;
        cleanup();
        callback(result);
      };

      const abort = () => {
        aborted = true;
        try {
          if (typeof onAbort === "function") onAbort();
        } catch {
          // Preserve cancellation as the primary outcome.
        }
        const error = new Error("DNS_OPERATION_ABORTED");
        error.name = "AbortError";
        finish(reject, error);
      };

      signal.addEventListener("abort", abort, { once: true });
      Promise.resolve(value).then(
        result => {
          if (settled) {
            if (aborted && typeof onLateResolve === "function") {
              try {
                onLateResolve(result);
              } catch {
                // Late resource cleanup must not replace the primary abort.
              }
            }
            return;
          }
          finish(resolve, result);
        },
        error => finish(reject, error)
      );

      // Close the race between the initial check and listener registration.
      if (signal.aborted) abort();
    });
  }

  async function readJSONResponse(response, signal) {
    const reader = response.body?.getReader?.();
    if (!reader) throw new Error("DNS_RESPONSE_STREAM_UNAVAILABLE");

    const chunks = [];
    let totalBytes = 0;
    let pendingRead = null;
    let cancellationStarted = false;
    let readerLockReleased = false;

    function releaseReaderLock() {
      if (readerLockReleased) return;
      try {
        reader.releaseLock?.();
        readerLockReleased = true;
      } catch {
        // A pending read can temporarily prevent release; retry when it settles.
      }
    }

    function cancelReader() {
      if (cancellationStarted) return;
      cancellationStarted = true;

      if (pendingRead) {
        // A reader cannot release its lock while a read request is pending.
        Promise.resolve(pendingRead).then(
          releaseReaderLock,
          releaseReaderLock
        );
      }

      try {
        // Cancel while the reader still owns the stream lock. Do not await a
        // cancellation promise: a broken source may never settle it.
        const cancellation = reader.cancel();
        if (cancellation && typeof cancellation.catch === "function") {
          cancellation.catch(() => {});
        }
      } catch {
        // Preserve the primary validation error when stream cleanup fails.
      } finally {
        if (!pendingRead) releaseReaderLock();
      }
    }

    try {
      while (true) {
        pendingRead = reader.read();
        let part;
        try {
          part = await awaitWithAbort(pendingRead, signal, cancelReader);
        } finally {
          pendingRead = null;
          if (cancellationStarted) releaseReaderLock();
        }
        if (part.done) break;

        const chunk = part.value;
        if (!(chunk instanceof Uint8Array)) {
          cancelReader();
          throw new Error("DNS_RESPONSE_INVALID");
        }

        totalBytes += chunk.byteLength;
        if (totalBytes > MAX_CONTENT_LENGTH) {
          cancelReader();
          throw new Error("DNS_RESPONSE_TOO_LARGE");
        }

        chunks.push(chunk);
      }

      const bytes = new Uint8Array(totalBytes);
      let offset = 0;
      for (const chunk of chunks) {
        bytes.set(chunk, offset);
        offset += chunk.byteLength;
      }

      return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
    } catch (error) {
      if (
        error?.message === "DNS_RESPONSE_TOO_LARGE" ||
        error?.message === "DNS_RESPONSE_STREAM_UNAVAILABLE" ||
        error?.name === "AbortError"
      ) {
        throw error;
      }
      throw new Error("DNS_RESPONSE_INVALID");
    } finally {
      if (!cancellationStarted) releaseReaderLock();
    }
  }

  function cancelResponseBody(response) {
    try {
      const cancellation = response?.body?.cancel?.();
      if (cancellation && typeof cancellation.catch === "function") {
        cancellation.catch(() => {});
      }
    } catch {
      // A rejected response remains the primary outcome if body cleanup fails.
    }
  }

  async function queryType(hostname, type, options, dnssecOptions) {
    const controller = new AbortController();
    const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    if (!Number.isInteger(timeoutMs) || timeoutMs < 500 || timeoutMs > 20000) {
      throw new Error("DNS_TIMEOUT_INVALID");
    }

    let timedOut = false;
    const timeoutId = setTimeout(() => {
      timedOut = true;
      controller.abort();
    }, timeoutMs);

    const abortFromCaller = () => controller.abort();
    let callerAbortListenerAttached = false;

    try {
      if (options.signal) {
        options.signal.addEventListener("abort", abortFromCaller, { once: true });
        callerAbortListenerAttached = true;
        // AbortSignal may change between the initial lookup check and listener
        // registration. Re-check synchronously before constructing transport.
        if (options.signal.aborted) abortFromCaller();
      }

      if (controller.signal.aborted) {
        const error = new Error("DNS_OPERATION_ABORTED");
        error.name = "AbortError";
        throw error;
      }

      const url = new URL(ENDPOINT);
      url.searchParams.set("name", hostname);
      url.searchParams.set("type", type);
      url.searchParams.set("do", String(dnssecOptions.do));
      // DO requests DNSSEC RR material; CD independently controls whether
      // the recursive resolver performs DNSSEC validation for this query.
      url.searchParams.set("cd", String(dnssecOptions.cd));
      url.searchParams.set("ct", "application/x-javascript");
      url.searchParams.set("edns_client_subnet", "0.0.0.0/0");

      const fetcher = options.fetchImpl || window.fetch?.bind(window);
      if (typeof fetcher !== "function") throw new Error("DNS_FETCH_UNAVAILABLE");

      const response = await awaitWithAbort(fetcher(url.toString(), {
        method: "GET",
        mode: "cors",
        credentials: "omit",
        cache: "no-store",
        redirect: "error",
        referrerPolicy: "no-referrer",
        headers: { Accept: "application/x-javascript, application/json" },
        signal: controller.signal
      }), controller.signal, undefined, cancelResponseBody);

      if (!response || response.ok !== true) {
        cancelResponseBody(response);
        throw new Error("DNS_HTTP_ERROR");
      }

      const contentType = response.headers?.get?.("content-type") || "";
      if (!/application\/(?:dns-json|json|x-javascript)(?:\s*;|$)/i.test(contentType)) {
        cancelResponseBody(response);
        throw new Error("DNS_CONTENT_TYPE_INVALID");
      }

      const rawContentLength = response.headers?.get?.("content-length");
      if (rawContentLength !== null && rawContentLength !== undefined && rawContentLength !== "") {
        if (!/^[0-9]+$/.test(rawContentLength)) {
          cancelResponseBody(response);
          throw new Error("DNS_CONTENT_LENGTH_INVALID");
        }
        const contentLength = Number(rawContentLength);
        if (!Number.isSafeInteger(contentLength)) {
          cancelResponseBody(response);
          throw new Error("DNS_CONTENT_LENGTH_INVALID");
        }
        if (contentLength > MAX_CONTENT_LENGTH) {
          cancelResponseBody(response);
          throw new Error("DNS_RESPONSE_TOO_LARGE");
        }
      }

      const payload = await readJSONResponse(response, controller.signal);
      const parsed = parseResponse(
        payload, type, hostname, dnssecOptions.do, dnssecOptions.cd
      );
      let nsecNoDataProof = null;
      if (parsed.outcome === "no-data-candidate" &&
          parsed.authorityRecords.some(record => record.type === "NSEC")) {
        const nsecEngine = window.AbudiDNSSECNsecCoverage;
        if (typeof nsecEngine?.evaluateNsecNoDataProof !== "function") {
          throw new Error("DNSSEC_NSEC_NODATA_PROOF_ENGINE_NOT_READY");
        }
        nsecNoDataProof = nsecEngine.evaluateNsecNoDataProof(
          parsed.authorityRecords,
          parsed.hostname,
          type
        );
      }
      const isNegativeOutcome = [
        "nxdomain",
        "alias-target-nxdomain",
        "no-data-candidate"
      ].includes(parsed.outcome);
      const hasNsec3Evidence = parsed.authorityRecords.some(record =>
        record.type === "NSEC3"
      );
      const hasNsec3ParamEvidence = parsed.authorityRecords.some(record =>
        record.type === "NSEC3PARAM"
      );
      if (
        !isNegativeOutcome ||
        (!hasNsec3Evidence && !hasNsec3ParamEvidence)
      ) {
        return nsecNoDataProof
          ? Object.freeze({ ...parsed, nsecNoDataProof })
          : parsed;
      }

      const parameterConsistencyEngine = window.AbudiDNSSECNsec3ParamConsistency;
      if (typeof parameterConsistencyEngine?.evaluate !== "function") {
        throw new Error("DNSSEC_NSEC3_PARAM_CONSISTENCY_ENGINE_NOT_READY");
      }
      const nsec3ParameterConsistency = parameterConsistencyEngine.evaluate(
        parsed.authorityRecords
      );
      if (!hasNsec3Evidence) {
        return Object.freeze({
          ...parsed,
          nsecNoDataProof,
          nsec3ParameterConsistency
        });
      }

      // Do not derive structural proof candidates from mismatched, malformed,
      // misplaced, or otherwise unassessable NSEC3 parameter evidence.
      const structuralAnalysisAllowed = [
        "matched",
        "not-observed",
        "ignored"
      ].includes(nsec3ParameterConsistency.parameterAgreement);
      if (!structuralAnalysisAllowed) {
        return Object.freeze({
          ...parsed,
          nsecNoDataProof,
          nsec3ParameterConsistency,
          nsec3StructuralAnalysisBlocked: true
        });
      }

      const nsec3Engine = window.AbudiDNSSECNsec3HashRange;
      if (typeof nsec3Engine?.evaluateNsec3Coverage !== "function") {
        throw new Error("DNSSEC_NSEC3_HASH_ENGINE_NOT_READY");
      }
      const denialTarget = parsed.outcome === "alias-target-nxdomain"
        ? parsed.negativeEvidence?.terminalName
        : parsed.hostname;
      const nsec3Coverage = await nsec3Engine.evaluateNsec3Coverage(
        parsed.authorityRecords,
        denialTarget,
        { signal: controller.signal }
      );
      let nsec3ClosestEncloserProof = null;
      let nsec3NameErrorProof = null;
      let nsec3NoDataProof = null;
      if (parsed.outcome === "no-data-candidate") {
        if (typeof nsec3Engine.evaluateNsec3NoDataProof !== "function") {
          throw new Error("DNSSEC_NSEC3_NODATA_PROOF_ENGINE_NOT_READY");
        }
        nsec3NoDataProof = await nsec3Engine.evaluateNsec3NoDataProof(
          parsed.authorityRecords,
          denialTarget,
          type,
          { signal: controller.signal }
        );
      }
      if (["nxdomain", "alias-target-nxdomain"].includes(parsed.outcome)) {
        if (typeof nsec3Engine.evaluateNsec3NameErrorProof !== "function") {
          throw new Error("DNSSEC_NSEC3_NAME_ERROR_PROOF_ENGINE_NOT_READY");
        }
        nsec3NameErrorProof = await nsec3Engine.evaluateNsec3NameErrorProof(
          parsed.authorityRecords, denialTarget, { signal: controller.signal }
        );
        nsec3ClosestEncloserProof = nsec3NameErrorProof.closestEncloserProof;
      }
      if (controller.signal.aborted) {
        const error = new Error("DNS_OPERATION_ABORTED");
        error.name = "AbortError";
        throw error;
      }

      // RFC 5155 §9.2: the resolver MUST NOT set AD when the closest
      // (provable) encloser proof uses an Opt-Out NSEC3 RR to cover the
      // next-closer name. Preserve the resolver's raw AD assertion, but
      // expose the protocol conflict instead of silently treating it as
      // consistent with the structural evidence.
      const nsec3OptOutNextCloserProofs = [
        nsec3ClosestEncloserProof,
        nsec3NoDataProof?.closestEncloserProof
      ];
      const nsec3OptOutNextCloserObserved = nsec3OptOutNextCloserProofs.some(
        proof => proof?.status === "structural-proof-candidate" && proof.optOut === true
      );
      const resolverAdPolicyStatus = parsed.resolverAuthenticatedData
        ? nsec3OptOutNextCloserObserved
          ? "conflict-with-rfc5155-section-9.2"
          : "not-independently-assessed"
        : "not-asserted";

      return Object.freeze({
        ...parsed,
        nsecNoDataProof,
        nsec3ParameterConsistency,
        nsec3StructuralAnalysisBlocked: false,
        nsec3Coverage,
        nsec3NoDataProof,
        nsec3ClosestEncloserProof,
        nsec3NameErrorProof,
        resolverAdPolicyStatus
      });
    } catch (error) {
      if (timedOut) throw new Error("DNS_TIMEOUT");
      if (options.signal?.aborted) throw new Error("DNS_LOOKUP_CANCELLED");
      if (error?.name === "AbortError") throw new Error("DNS_LOOKUP_CANCELLED");
      throw error;
    } finally {
      clearTimeout(timeoutId);
      if (callerAbortListenerAttached) {
        try {
          options.signal.removeEventListener("abort", abortFromCaller);
        } catch {
          // Listener cleanup must not replace the primary lookup result.
        }
      }
    }
  }

  async function lookup(input, options = {}) {
    if (options === null || typeof options !== "object" || Array.isArray(options)) {
      throw new Error("DNS_OPTIONS_INVALID");
    }
    validateAbortSignal(options.signal);
    const hostname = normalizeHostname(input);
    const types = normalizeTypes(
      options.types === undefined ? DEFAULT_TYPES : options.types
    );
    const dnssecOptions = normalizeDnssecOptions(options.dnssec);
    const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    if (!Number.isInteger(timeoutMs) || timeoutMs < 500 || timeoutMs > 20000) {
      throw new Error("DNS_TIMEOUT_INVALID");
    }

    if (options.signal?.aborted) throw new Error("DNS_LOOKUP_CANCELLED");

    const results = await Promise.all(types.map(async type => {
      try {
        return await queryType(hostname, type, options, dnssecOptions);
      } catch (error) {
        return Object.freeze({
          hostname,
          requestedType: type,
          error: error?.message || "DNS_LOOKUP_FAILED",
          records: Object.freeze([])
        });
      }
    }));

    if (options.signal?.aborted) throw new Error("DNS_LOOKUP_CANCELLED");

    let dsDnskeyMatching = null;
    if (types.includes("DS") && types.includes("DNSKEY")) {
      const matchingEngine = window.AbudiDNSSECDsDnskeyMatching;
      if (typeof matchingEngine?.evaluate !== "function") {
        throw new Error("DNSSEC_DS_DNSKEY_MATCHING_NOT_READY");
      }
      const dsResult = results.find(item => item.requestedType === "DS");
      const dnskeyResult = results.find(item => item.requestedType === "DNSKEY");
      dsDnskeyMatching = await matchingEngine.evaluate(
        dsResult?.records?.filter(record => record.type === "DS") || [],
        dnskeyResult?.records?.filter(record => record.type === "DNSKEY") || []
      );
    }

    const records = results.flatMap(result => result.records);
    // Transport/protocol failures mean no trustworthy DNS response was
    // obtained. Resolver RCODE failures are tracked separately: a SERVFAIL
    // response is complete at the transport layer, but did not resolve.
    const failures = results.filter(result => result.error);
    const resolverErrors = results.filter(result => result.outcome === "resolver-error");
    const negativeAnswers = results.filter(result => result.outcome === "nxdomain");
    const aliasTargetNxdomain = results.filter(result => result.outcome === "alias-target-nxdomain");
    const noDataCandidates = results.filter(result => result.outcome === "no-data-candidate");
    const cnameFollowUps = results.filter(result => result.outcome === "cname-follow-up-required");
    const dnameRecords = results.flatMap(result => result.dnameRecords || []);
    const dnssecRecords = results.flatMap(result => result.dnssecRecords || []);
    const nsec3CoverageResults = results.filter(result => result.nsec3Coverage);
    const nsec3ClosestEncloserProofResults = results.filter(
      result => result.nsec3ClosestEncloserProof
    );
    const nsec3NameErrorProofResults = results.filter(
      result => result.nsec3NameErrorProof
    );
    const nsec3ParameterConsistencyResults = results.filter(
      result => result.nsec3ParameterConsistency
    );
    const nsecNoDataProofResults = results.filter(result => result.nsecNoDataProof);
    const nsec3NoDataProofResults = results.filter(result => result.nsec3NoDataProof);
    return Object.freeze({
      hostname,
      provider: "Google Public DNS",
      providerEndpoint: ENDPOINT,
      queriedAt: new Date().toISOString(),
      results: Object.freeze(results),
      records: Object.freeze(records),
      failures: Object.freeze(failures),
      resolverErrors: Object.freeze(resolverErrors),
      negativeAnswers: Object.freeze(negativeAnswers),
      aliasTargetNxdomain: Object.freeze(aliasTargetNxdomain),
      noDataCandidates: Object.freeze(noDataCandidates),
      cnameFollowUps: Object.freeze(cnameFollowUps),
      dnameRecords: Object.freeze(dnameRecords),
      dnssecRecords: Object.freeze(dnssecRecords),
      dsDnskeyMatching,
      nsec3CoverageResults: Object.freeze(nsec3CoverageResults),
      nsec3ClosestEncloserProofResults: Object.freeze(nsec3ClosestEncloserProofResults),
      nsec3NameErrorProofResults: Object.freeze(nsec3NameErrorProofResults),
      nsec3ParameterConsistencyResults: Object.freeze(nsec3ParameterConsistencyResults),
      nsecNoDataProofResults: Object.freeze(nsecNoDataProofResults),
      nsec3NoDataProofResults: Object.freeze(nsec3NoDataProofResults),
      complete: failures.length === 0
    });
  }

  function format(result) {
    if (!result || !Array.isArray(result.results)) {
      throw new Error("DNS_RESULT_INVALID");
    }

    const lines = [
      "DNS Intelligence — Google Public DNS",
      "Hostname: " + result.hostname,
      "Queries: " + result.results.length,
      "Records returned: " + result.records.length,
      "Resolver: dns.google",
      ""
    ];

    for (const item of result.results) {
      if (item.error) {
        lines.push(item.requestedType + ": ERROR (" + item.error + ")");
        continue;
      }

      lines.push(
        item.requestedType + ": " + item.statusName +
        " | Outcome: " + item.outcome +
        " | DO requested: " + (item.dnssecOkRequested ? "yes" : "no") +
        " | CD requested: " + (item.checkingDisabledRequested ? "yes" : "no") +
        " | Resolver AD assertion: " + (item.resolverAuthenticatedData ? "set" : "not set") +
        " | Resolver CD response: " + item.resolverCheckingMode +
        " | CD request echo: " + item.resolverCheckingRequestEcho +
        " | Local DNSSEC validation: not performed"
      );
      if (item.resolverAdPolicyStatus) {
        lines.push("  Resolver AD / NSEC3 policy consistency: " + item.resolverAdPolicyStatus + ".");
      }

      if (item.comment) {
        lines.push("  Resolver comment (unverified): " + item.comment);
      }

      for (const diagnostic of item.extendedDnsErrors || []) {
        lines.push(
          "  Resolver EDE " + diagnostic.infoCode +
          (diagnostic.extraText ? ": " + diagnostic.extraText : "")
        );
      }

      if (item.authorityRecords?.length) {
        const authorityTypes = [...new Set(item.authorityRecords.map(record => record.type))];
        lines.push(
          "  Authority-section evidence (unverified): " +
          item.authorityRecords.length + " records [" + authorityTypes.join(", ") + "]"
        );
        for (const record of item.authorityRecords) {
          lines.push(
            "  AUTHORITY | " + record.type + " | TTL " + record.ttl + "s | " +
            record.name + " | " + record.data
          );
        }
      }
      if (item.dnameRecords?.length) {
        lines.push("  DNAME redirection records:");
        for (const record of item.dnameRecords) {
          lines.push(
            "  DNAME | TTL " + record.ttl + "s | " + record.name + " | " + record.data
          );
        }
      }

      if (item.dnssecRecords?.length) {
        const dnssecTypes = [...new Set(item.dnssecRecords.map(record => record.type))];
        lines.push(
          "  DNSSEC supplemental records (unverified): " +
          item.dnssecRecords.length + " [" + dnssecTypes.join(", ") + "]"
        );
      }

      if (item.nsec3StructuralAnalysisBlocked) {
        lines.push(
          "  NSEC3 structural analysis BLOCKED: parameter consistency is " +
          "mismatched or not assessable; no NSEC3 proof-analysis result was emitted."
        );
      }
      if (item.nsec3ParameterConsistency) {
        const assessment = item.nsec3ParameterConsistency;
        lines.push(
          "  NSEC3 parameter consistency (configuration metadata, unverified): " +
          assessment.status +
          (assessment.reason ? " (" + assessment.reason + ")" : "")
        );
        if (assessment.chainParameters) {
          lines.push(
            "  Observed NSEC3 chain tuple: algorithm " +
            assessment.chainParameters.hashAlgorithm +
            ", iterations " + assessment.chainParameters.iterations +
            ", salt " + (assessment.chainParameters.saltHex || "-") + "."
          );
        }
        lines.push(
          "  NSEC3PARAM is authoritative-server metadata, not a validator input; " +
          "this comparison does not authenticate DNSSEC."
        );
      }

      if (item.nsec3NameErrorProof) {
        const proof = item.nsec3NameErrorProof;
        if (proof.status === "structural-name-error-proof-candidate") {
          lines.push("  NSEC3 wildcard denial candidate (structural, unverified): " +
            proof.wildcardName + " is covered by " +
            proof.wildcardCoverage.matchedRecord.ownerHash + " -> " +
            proof.wildcardCoverage.matchedRecord.nextHashedOwner + ".");
          lines.push("  NSEC3 name-error proof is not cryptographically validated; " +
            "NXDOMAIN has not been independently authenticated.");
        } else if (proof.status === "wildcard-name-present") {
          lines.push("  NSEC3 wildcard denial conflict: " + proof.wildcardName +
            " matches an NSEC3 owner; nonexistence is not established.");
        } else if (proof.status === "wildcard-denial-inconclusive-opt-out") {
          lines.push("  NSEC3 wildcard denial inconclusive: " + proof.wildcardName +
            " is covered by an Opt-Out record.");
        } else {
          lines.push("  NSEC3 name-error proof analysis (unverified): " +
            proof.status + (proof.reason ? " (" + proof.reason + ")" : ""));
        }
      }

      if (item.nsec3ClosestEncloserProof) {
        const proof = item.nsec3ClosestEncloserProof;
        if (proof.status === "structural-proof-candidate") {
          const encloser = proof.closestEncloser || proof.closestProvableEncloser;
          lines.push(
            "  NSEC3 " + proof.encloserKind + " (structural, unverified): " + encloser
          );
          lines.push(
            "  NSEC3 next closer (structural, unverified): " +
            proof.nextCloserName + " covered by " +
            proof.coveringRecord.ownerHash + " -> " +
            proof.coveringRecord.nextHashedOwner
          );
          if (proof.optOut) {
            lines.push(
              "  NSEC3 next-closer coverage has Opt-Out set: an insecure delegation " +
              "may exist in the covered interval."
            );
          }
          lines.push(
            "  Closest-encloser evidence is not cryptographically validated; " +
            "DNSSEC proof is not complete."
          );
        } else {
          lines.push(
            "  NSEC3 closest-encloser analysis (unverified): " +
            proof.status + (proof.reason ? " (" + proof.reason + ")" : "")
          );
        }
      }

      if (item.nsecNoDataProof) {
        const proof = item.nsecNoDataProof;
        lines.push(
          "  NSEC NODATA analysis (structural, unverified): " +
          proof.status + (proof.reason ? " (" + proof.reason + ")" : "") +
          (proof.qtype === "DS" ? "; delegation status " + (proof.delegationStatus || "not-established") : "") +
          "; basis " + proof.basis + "."
        );
      }
      if (item.nsec3NoDataProof) {
        const proof = item.nsec3NoDataProof;
        lines.push(
          "  NSEC3 NODATA analysis (structural, unverified): " +
          proof.status + (proof.reason ? " (" + proof.reason + ")" : "") +
          "; proof kind " + (proof.proofKind || "not-established") +
          (proof.qtype === "DS" ? "; delegation status " + (proof.delegationStatus || "not-established") : "") +
          "; basis " + proof.basis + "."
        );
      }
      if (item.nsec3Coverage) {
        const coverage = item.nsec3Coverage;
        if (coverage.status === "covered") {
          lines.push(
            "  NSEC3 interval match (structural, unverified): " +
            coverage.matchedRecord.ownerHash + " -> " +
            coverage.matchedRecord.nextHashedOwner + " covers hash " +
            coverage.targetHash + "; hash algorithm SHA-1, iterations " +
            coverage.iterations + "."
          );
          if (coverage.optOut) {
            lines.push(
              "  NSEC3 Opt-Out: set. The interval may cover unsigned delegations; " +
              "this does not establish their existence or non-existence."
            );
          }
        } else if (coverage.status === "exact-owner") {
          lines.push(
            "  NSEC3 exact-owner hash match (structural, unverified): " +
            coverage.matchedRecord.ownerHash + "; type-bitmap denial is not proof-validated."
          );
        } else {
          lines.push(
            "  NSEC3 hash-range analysis (structural, unverified): " +
            coverage.status + (coverage.reason ? " (" + coverage.reason + ")" : "")
          );
        }
      }

      if (item.nsecCoverage && item.nsecCoverage.status !== "no-nsec-evidence") {
        const coverage = item.nsecCoverage;
        if (coverage.status === "covered") {
          lines.push(
            "  NSEC interval match (structural, unverified): " +
            coverage.matchedRecord.owner + " -> " +
            coverage.matchedRecord.nextDomainName + " covers " + coverage.targetName +
            "; signatures, chain of trust, and wildcard denial are not validated."
          );
        } else if (coverage.status === "exact-owner") {
          lines.push(
            "  NSEC exact-owner evidence (structural, unverified): " +
            coverage.matchedRecord.owner +
            "; type-bitmap denial and signatures are not proof-validated."
          );
        } else {
          lines.push(
            "  NSEC interval analysis (structural, unverified): " +
            coverage.status + (coverage.reason ? " (" + coverage.reason + ")" : "")
          );
        }
      }

      for (const warning of item.diagnosticWarnings || []) {
        lines.push("  Diagnostic metadata warning: " + warning);
      }

      if (item.outcome === "cname-follow-up-required") {
        lines.push(
          "  CNAME follow-up required: query " + item.cnameFollowUp.target +
          " for the requested " + item.requestedType + " RRset; " +
          "the current Answer section did not include it."
        );
      } else if (item.outcome === "no-data-candidate") {
        lines.push(
          "  NODATA candidate: NOERROR with no requested RRset in Answer; " +
          "Authority records: " + (item.authorityRecordCount || 0) +
          " (not interpreted or cryptographically validated by this client)."
        );
      } else if (item.outcome === "alias-target-nxdomain") {
        lines.push(
          "  Alias target NXDOMAIN: the CNAME alias exists in the Answer section; " +
          "terminal target " + item.negativeEvidence.terminalName +
          " was reported nonexistent by the resolver (not independently validated)."
        );
      } else if (item.records.length === 0) {
        lines.push("  No answer records returned");
      }

      if (item.negativeEvidence?.soaCache) {
        const soaCache = item.negativeEvidence.soaCache;
        lines.push(
          "  SOA negative-cache TTL candidate: min(SOA TTL " + soaCache.ttl +
          "s, SOA.MINIMUM " + soaCache.minimum + "s) = " +
          soaCache.negativeTtlCandidateSeconds + "s; candidate zone owner " + soaCache.owner +
          " (resolver-provided evidence; not cryptographically validated)."
        );
      }

      for (const record of item.records) {
        lines.push(
          "  " + record.type +
          " | TTL " + record.ttl + "s" +
          " | " + record.name +
          " | " + record.data
        );
      }
    }

    lines.push("");
    lines.push(
      "Transport completeness: " + (result.complete ? "all responses received and parsed" : "one or more transport/parser failures")
    );
    lines.push(
      "Resolver errors: " + (result.resolverErrors?.length || 0)
    );
    lines.push(
      "NXDOMAIN answers: " + (result.negativeAnswers?.length || 0)
    );
    lines.push(
      "Alias-target NXDOMAIN answers: " + (result.aliasTargetNxdomain?.length || 0)
    );
    lines.push(
      "NODATA candidates (not proven by this client): " +
      (result.noDataCandidates?.length || 0)
    );
    lines.push(
      "CNAME follow-ups required: " + (result.cnameFollowUps?.length || 0)
    );
    lines.push(
      "DNAME redirection records: " + (result.dnameRecords?.length || 0)
    );
    lines.push(
      "DNSSEC supplemental records (unverified): " + (result.dnssecRecords?.length || 0)
    );
    if (result.dsDnskeyMatching) {
      const matching = result.dsDnskeyMatching;
      lines.push(
        "DS/DNSKEY digest matching (does not authenticate the DS RRset or establish a trust chain): " +
        matching.status + "; matched pairs " + matching.matchedPairs.length +
        "; digest checks " + matching.digestChecks +
        "; trust established: no; RRSIG validated: no."
      );
      lines.push(
        "Trust-anchor management: " + matching.trustAnchorManagement +
        "; RFC 5011 revocation assessment: " + matching.revocationAssessment + "."
      );
      for (const pair of matching.matchedPairs) {
        lines.push(
          "  DS/DNSKEY digest match | " + pair.owner +
          " | key tag " + pair.keyTag +
          " | DNSKEY algorithm " + pair.dnskeyAlgorithm +
          " | digest " + pair.digestAlgorithm
        );
        lines.push(
          "  DNSKEY flags | Zone Key: " + (pair.zoneKey ? "set" : "not set") +
          " | SEP: " + (pair.sepFlagSet ? "set" : "not set") +
          " | REVOKE: " + (pair.revokeFlagSet ? "set" : "not set")
        );
        if (pair.revokeFlagSet) {
          lines.push(
            "  Note: REVOKE bit is present; RFC 5011 trust-anchor revocation state " +
            "has not been validated by this DS/DNSKEY comparison."
          );
        }
      }
    }
    lines.push(
      "NSEC3 structural analyses (unverified): " + (result.nsec3CoverageResults?.length || 0)
    );
    lines.push(
      "NSEC3 parameter consistency assessments (unverified): " +
      (result.nsec3ParameterConsistencyResults?.length || 0)
    );
    lines.push(
      "NSEC3 closest-encloser analyses (unverified): " +
      (result.nsec3ClosestEncloserProofResults?.length || 0)
    );
    lines.push(
      "NSEC3 name-error proof analyses (unverified): " +
      (result.nsec3NameErrorProofResults?.length || 0)
    );
    lines.push(
      "Note: DNSSEC supplemental records are resolver-provided and have not been cryptographically validated. Transport completeness does not imply DNS resolution success. AD is resolver-provided, not independent DNSSEC validation."
    );

    return lines.join("\n");
  }

  window.AbudiDNSIntelligence = Object.freeze({
    version: "1.6.0",
    provider: "Google Public DNS",
    supportedTypes: SUPPORTED_TYPES,
    normalizeHostname,
    parseResponse,
    lookup,
    format
  });
})();
