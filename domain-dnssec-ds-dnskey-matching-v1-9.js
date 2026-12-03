// Abudi DNSSEC DS/DNSKEY Matching Engine v1.0
// A digest match does not authenticate either RRset or establish a trust chain.
(() => {
  "use strict";
  const MAX_RECORDS = 128;
  const MAX_COMPARISONS = 256;
  // Keep this trust-boundary guard aligned with the DNS response parser.
  const MAX_RDATA_TEXT_LENGTH = 2048;
  const ZONE_KEY_FLAG = 0x0100;
  const REVOKE_FLAG = 0x0080;
  const SEP_FLAG = 0x0001;
  const DIGESTS = Object.freeze({
    1: Object.freeze({ name: "SHA-1", length: 40 }),
    2: Object.freeze({ name: "SHA-256", length: 64 }),
    4: Object.freeze({ name: "SHA-384", length: 96 })
  });
  // Values are hexadecimal character counts: SHA-1=160 bits, SHA-256/GOST-2012/SM3=256 bits,
  // GOST R 34.11-94=256 bits, and SHA-384=384 bits.
  const KNOWN_DIGEST_LENGTHS = Object.freeze({
    1: 40, 2: 64, 3: 64, 4: 96, 5: 64, 6: 64
  });

  function ownerName(value) {
    if (typeof value !== "string" || !value || value !== value.trim() ||
        /[\x00-\x20\x7f\\]/.test(value)) throw new Error("DNSSEC_OWNER_NAME_INVALID");
    if (value === ".") return ".";
    const name = value.endsWith(".") ? value.slice(0, -1) : value;
    const labels = name.split(".");
    if (!name || name.length > 253 || labels.some(label =>
      !label || label.length > 63 || (!/^[A-Za-z0-9_](?:[A-Za-z0-9_-]*[A-Za-z0-9_])?$/.test(label) && label !== "*")
    )) throw new Error("DNSSEC_OWNER_NAME_INVALID");
    // RFC 1035 §2.3.4 includes label-length octets and the root terminator.
    const wireLength = labels.reduce((total, label) => total + 1 + label.length, 1);
    if (wireLength > 255) throw new Error("DNSSEC_OWNER_NAME_INVALID");
    return labels.map(x => x.toLowerCase()).join(".") + ".";
  }

  function canonicalWireName(value) {
    const name = ownerName(value);
    if (name === ".") return new Uint8Array([0]);
    const bytes = [];
    for (const label of name.slice(0, -1).split(".")) {
      bytes.push(label.length);
      for (let i = 0; i < label.length; i++) {
        const code = label.charCodeAt(i);
        if (code > 127) throw new Error("DNSSEC_OWNER_NAME_NOT_ASCII");
        bytes.push(code);
      }
    }
    bytes.push(0);
    return new Uint8Array(bytes);
  }

  function decodeBase64(value) {
    if (typeof value !== "string" || !value || value.length % 4 !== 0 ||
        !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value)) {
      throw new Error("DNSSEC_DNSKEY_PUBLIC_KEY_INVALID");
    }
    const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    const bytes = [];
    for (let i = 0; i < value.length; i += 4) {
      const a = alphabet.indexOf(value[i]);
      const b = alphabet.indexOf(value[i + 1]);
      const c = value[i + 2] === "=" ? 0 : alphabet.indexOf(value[i + 2]);
      const d = value[i + 3] === "=" ? 0 : alphabet.indexOf(value[i + 3]);
      if (a < 0 || b < 0 || c < 0 || d < 0 ||
          (value[i + 2] === "=" && (b & 15) !== 0) ||
          (value[i + 3] === "=" && value[i + 2] !== "=" && (c & 3) !== 0)) {
        throw new Error("DNSSEC_DNSKEY_PUBLIC_KEY_INVALID");
      }
      bytes.push((a << 2) | (b >> 4));
      if (value[i + 2] !== "=") bytes.push(((b & 15) << 4) | (c >> 2));
      if (value[i + 3] !== "=") bytes.push(((c & 3) << 6) | d);
    }
    if (!bytes.length) throw new Error("DNSSEC_DNSKEY_PUBLIC_KEY_INVALID");
    return new Uint8Array(bytes);
  }

  function assertType(record, type, code, error) {
    if (!record || typeof record !== "object" || Array.isArray(record)) throw new Error(error);
    if (record.type !== undefined &&
        (typeof record.type !== "string" || record.type.toUpperCase() !== type)) throw new Error(error);
    if (record.typeCode !== undefined && record.typeCode !== code) throw new Error(error);
    if (record.type === undefined && record.typeCode === undefined) throw new Error(error);
  }

  function parseDs(record) {
    assertType(record, "DS", 43, "DNSSEC_DS_RECORD_INVALID");
    const name = ownerName(record.name);
    if (typeof record.data !== "string" || record.data !== record.data.trim()) throw new Error("DNSSEC_DS_RDATA_INVALID");
    if (record.data.length > MAX_RDATA_TEXT_LENGTH) throw new Error("DNSSEC_DS_RDATA_TOO_LARGE");
    const fields = record.data.split(/\s+/);
    if (fields.length < 4) throw new Error("DNSSEC_DS_RDATA_INVALID");
    const tagText = fields[0], algorithmText = fields[1], digestTypeText = fields[2];
    const tag = Number(tagText), algorithm = Number(algorithmText), digestType = Number(digestTypeText);
    // RFC 4034 permits presentation whitespace inside the hexadecimal Digest.
    const digest = fields.slice(3).join("").toUpperCase();
    if (!/^\d{1,5}$/.test(tagText) || !Number.isInteger(tag) || tag > 65535 ||
        !/^\d{1,3}$/.test(algorithmText) || !Number.isInteger(algorithm) || algorithm > 255 ||
        !/^\d{1,3}$/.test(digestTypeText) || !Number.isInteger(digestType) || digestType > 255 ||
        !/^(?:[0-9A-F]{2})+$/.test(digest)) throw new Error("DNSSEC_DS_RDATA_INVALID");
    // Digest type 0 is reserved for DS; CDS deletion signaling is handled at the CDS RRset layer (RFC 8078).
    if (digestType === 0) throw new Error("DNSSEC_DS_NULL_DIGEST_NOT_PERMITTED");
    if (KNOWN_DIGEST_LENGTHS[digestType] !== undefined &&
        digest.length !== KNOWN_DIGEST_LENGTHS[digestType]) throw new Error("DNSSEC_DS_DIGEST_LENGTH_INVALID");
    return Object.freeze({ name, tag, algorithm, digestType, digest });
  }

  function keyTagFromRdata(rdata, algorithm) {
    if (!(rdata instanceof Uint8Array) || rdata.length < 4) {
      throw new Error("DNSSEC_DNSKEY_RDATA_INVALID");
    }

    // RFC 4034 Appendix B.1, corrected by RFC 6840 Section 5.5:
    // Algorithm 1 uses the most-significant 16 bits of the least-significant
    // 24 bits of the RSA modulus (the third- and second-to-last modulus octets).
    // Calculating this identifier is separate from IANA's MUST NOT validation
    // policy for RSAMD5; evaluate() still excludes algorithm 1 from candidates.
    if (algorithm === 1) {
      let exponentLength = rdata[4];
      let exponentOffset = 5;
      if (exponentLength === 0) {
        if (rdata.length < 7) throw new Error("DNSSEC_DNSKEY_RSA_PUBLIC_KEY_INVALID");
        exponentLength = (rdata[5] << 8) | rdata[6];
        exponentOffset = 7;
        if (exponentLength <= 255) throw new Error("DNSSEC_DNSKEY_RSA_PUBLIC_KEY_INVALID");
      }
      const modulusOffset = exponentOffset + exponentLength;
      if (
        exponentLength === 0 ||
        modulusOffset > rdata.length ||
        rdata.length - modulusOffset < 3
      ) {
        throw new Error("DNSSEC_DNSKEY_RSA_PUBLIC_KEY_INVALID");
      }
      const exponent = rdata.subarray(exponentOffset, modulusOffset);
      const modulus = rdata.subarray(modulusOffset);
      if (exponent[0] === 0 || modulus[0] === 0) {
        throw new Error("DNSSEC_DNSKEY_RSA_PUBLIC_KEY_INVALID");
      }
      return (modulus[modulus.length - 3] << 8) |
        modulus[modulus.length - 2];
    }

    let sum = 0;
    for (let i = 0; i < rdata.length; i++) sum += (i & 1) ? rdata[i] : (rdata[i] << 8);
    sum += (sum >>> 16) & 0xffff;
    return sum & 0xffff;
  }

  function parseDnskey(record) {
    assertType(record, "DNSKEY", 48, "DNSSEC_DNSKEY_RECORD_INVALID");
    const name = ownerName(record.name);
    if (typeof record.data !== "string" || record.data !== record.data.trim()) throw new Error("DNSSEC_DNSKEY_RDATA_INVALID");
    if (record.data.length > MAX_RDATA_TEXT_LENGTH) throw new Error("DNSSEC_DNSKEY_RDATA_TOO_LARGE");
    const fields = record.data.split(/\s+/);
    if (fields.length < 4) throw new Error("DNSSEC_DNSKEY_RDATA_INVALID");
    const flags = Number(fields[0]), protocol = Number(fields[1]), algorithm = Number(fields[2]);
    if (!/^\d{1,5}$/.test(fields[0]) || !Number.isInteger(flags) || flags > 65535 ||
        !/^\d{1,3}$/.test(fields[1]) || !Number.isInteger(protocol) || protocol > 255 ||
        !/^\d{1,3}$/.test(fields[2]) || !Number.isInteger(algorithm) || algorithm > 255) {
      throw new Error("DNSSEC_DNSKEY_RDATA_INVALID");
    }
    if (protocol !== 3) throw new Error("DNSSEC_DNSKEY_PROTOCOL_INVALID");
    const publicKey = decodeBase64(fields.slice(3).join(""));
    const rdata = new Uint8Array(4 + publicKey.length);
    rdata[0] = flags >>> 8;
    rdata[1] = flags & 255;
    rdata[2] = protocol;
    rdata[3] = algorithm;
    rdata.set(publicKey, 4);
    let tag = null, tagError = null;
    try { tag = keyTagFromRdata(rdata, algorithm); }
    catch (error) { tagError = error.message; }
    return Object.freeze({
      name, flags, protocol, algorithm,
      zoneKey: (flags & ZONE_KEY_FLAG) !== 0,
      revokeFlagSet: (flags & REVOKE_FLAG) !== 0,
      sepFlagSet: (flags & SEP_FLAG) !== 0,
      rdata, tag, tagError
    });
  }

  function hex(bytes) {
    return Array.from(bytes, b => b.toString(16).padStart(2, "0")).join("").toUpperCase();
  }
  function equalHex(a, b) {
    const n = Math.max(a.length, b.length);
    let difference = a.length ^ b.length;
    for (let i = 0; i < n; i++) difference |=
      (i < a.length ? a.charCodeAt(i) : 0) ^ (i < b.length ? b.charCodeAt(i) : 0);
    return difference === 0;
  }
  function concat(a, b) {
    const out = new Uint8Array(a.length + b.length);
    out.set(a);
    out.set(b, a.length);
    return out;
  }
  function result(status, extra = {}) {
    return Object.freeze({
      status, dsDigestVerified: false, matchedPairs: Object.freeze([]),
      candidateCount: 0, digestChecks: 0, unsupportedDigestCount: 0,
      ignoredSha1CandidateCount: 0,
      rejectedNonZoneKeyCount: 0, trustEstablished: false,
      rrsigValidated: false, proofComplete: false,
      trustAnchorManagement: "not-performed",
      revocationAssessment: "not-performed",
      ...extra
    });
  }

  async function evaluate(dsRecords, dnskeyRecords) {
    if (!Array.isArray(dsRecords) || !Array.isArray(dnskeyRecords) ||
        dsRecords.length > MAX_RECORDS || dnskeyRecords.length > MAX_RECORDS) {
      throw new Error("DNSSEC_DS_DNSKEY_RECORDS_INVALID");
    }
    if (!dsRecords.length || !dnskeyRecords.length) return result("insufficient-evidence", {
      reason: !dsRecords.length ? "DS_RECORDS_NOT_AVAILABLE" : "DNSKEY_RECORDS_NOT_AVAILABLE"
    });

    let ds, keys;
    try { ds = dsRecords.map(parseDs); keys = dnskeyRecords.map(parseDnskey); }
    catch (error) { return result("invalid-evidence", { reason: error.message }); }

    // Malformed algorithm-specific key material is invalid evidence, not
    // merely an unsupported algorithm. Keep syntax/structure errors distinct
    // from the IANA policy decision to exclude otherwise well-formed alg 1.
    const malformedKey = keys.find(item => item.tagError);
    if (malformedKey) return result("invalid-evidence", { reason: malformedKey.tagError });

    const dsSeen = new Set(), keySeen = new Set();
    for (const item of ds) {
      const id = [item.name, item.tag, item.algorithm, item.digestType, item.digest].join("|");
      if (dsSeen.has(id)) return result("invalid-evidence", { reason: "DNSSEC_DS_RECORD_DUPLICATE" });
      dsSeen.add(id);
    }
    for (const item of keys) {
      const id = item.name + "|" + Array.from(item.rdata).join(",");
      if (keySeen.has(id)) return result("invalid-evidence", { reason: "DNSSEC_DNSKEY_RECORD_DUPLICATE" });
      keySeen.add(id);
    }

    // RFC 4509 Section 6.1: when SHA-256 exists for the same DS identity,
    // do not fall back to SHA-1 for that owner/key-tag/algorithm tuple.
    // Keep identities scoped so unrelated keys and owner RRsets are unaffected.
    const sha256Identities = new Set(ds
      .filter(item => item.digestType === 2)
      .map(item => [item.name, item.tag, item.algorithm].join("|")));
    const candidates = [];
    let prohibited = 0;
    for (const d of ds) for (const k of keys) {
      if (d.name !== k.name || d.algorithm !== k.algorithm) continue;
      if (k.algorithm === 1) { prohibited++; continue; }
      if (d.tag === k.tag) candidates.push({ ds: d, key: k });
    }
    if (candidates.length > MAX_COMPARISONS) return result("resource-limit", {
      reason: "DNSSEC_DS_DNSKEY_CANDIDATE_LIMIT_EXCEEDED", candidateCount: candidates.length
    });
    if (!candidates.length) return result(prohibited ? "unsupported-dnskey-algorithm" : "no-candidate", {
      reason: prohibited ? "DNSKEY_ALGORITHM_1_PROHIBITED_BY_IANA_POLICY" : "NO_OWNER_KEYTAG_ALGORITHM_CANDIDATE"
    });

    const subtle = window.crypto?.subtle;
    if (typeof subtle?.digest !== "function") return result("digest-unavailable", {
      reason: "WEBCRYPTO_SUBTLE_DIGEST_UNAVAILABLE", candidateCount: candidates.length
    });

    const matches = [];
    let checks = 0, unsupported = 0, nonZone = 0, ignoredSha1 = 0;
    for (const candidate of candidates) {
      const identity = [candidate.ds.name, candidate.ds.tag, candidate.ds.algorithm].join("|");
      if (candidate.ds.digestType === 1 && sha256Identities.has(identity)) {
        ignoredSha1++;
        continue;
      }
      const digest = DIGESTS[candidate.ds.digestType];
      if (!digest) { unsupported++; continue; }
      let computed;
      try {
        computed = new Uint8Array(await subtle.digest(
          digest.name, concat(canonicalWireName(candidate.ds.name), candidate.key.rdata)
        ));
      } catch {
        return result("digest-unavailable", {
          reason: "WEBCRYPTO_DIGEST_OPERATION_FAILED", candidateCount: candidates.length, digestChecks: checks
        });
      }
      checks++;
      if (!equalHex(hex(computed), candidate.ds.digest)) continue;
      if (!candidate.key.zoneKey) { nonZone++; continue; }
      matches.push(Object.freeze({
        owner: candidate.ds.name, keyTag: candidate.ds.tag,
        dnskeyAlgorithm: candidate.ds.algorithm, digestType: candidate.ds.digestType,
        digestAlgorithm: digest.name, zoneKey: true,
        revokeFlagSet: candidate.key.revokeFlagSet,
        sepFlagSet: candidate.key.sepFlagSet
      }));
    }
    if (matches.length) return result("matched", {
      dsDigestVerified: true, matchedPairs: Object.freeze(matches),
      candidateCount: candidates.length, digestChecks: checks,
      unsupportedDigestCount: unsupported, ignoredSha1CandidateCount: ignoredSha1,
      rejectedNonZoneKeyCount: nonZone, reason: null
    });
    if (nonZone) return result("dnskey-not-zone-key", {
      candidateCount: candidates.length, digestChecks: checks, unsupportedDigestCount: unsupported,
      ignoredSha1CandidateCount: ignoredSha1,
      rejectedNonZoneKeyCount: nonZone, reason: "DS_TARGET_DNSKEY_ZONE_KEY_FLAG_NOT_SET"
    });
    if (unsupported && !checks && !ignoredSha1) return result("unsupported-digest", {
      candidateCount: candidates.length, digestChecks: checks, unsupportedDigestCount: unsupported,
      ignoredSha1CandidateCount: ignoredSha1, reason: "DS_DIGEST_TYPE_NOT_IMPLEMENTED"
    });
    return result("digest-mismatch", {
      candidateCount: candidates.length, digestChecks: checks, unsupportedDigestCount: unsupported,
      ignoredSha1CandidateCount: ignoredSha1,
      reason: ignoredSha1
        ? "SHA1_DS_IGNORED_WHEN_SHA256_PRESENT"
        : "NO_DNSKEY_DIGEST_MATCHED_DS"
    });
  }

  function calculateKeyTag(record) {
    const parsed = parseDnskey(record);
    if (parsed.tagError) throw new Error(parsed.tagError);
    return parsed.tag;
  }

  window.AbudiDNSSECDsDnskeyMatching = Object.freeze({
    version: "1.0.0", maxRecords: MAX_RECORDS,
    maxRdataTextLength: MAX_RDATA_TEXT_LENGTH,
    canonicalWireName, calculateKeyTag, evaluate
  });
})();