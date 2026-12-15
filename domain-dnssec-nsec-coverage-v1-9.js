// Abudi DNSSEC NSEC Coverage Engine v1.0
// Structural interval analysis only. It does not authenticate signatures,
// establish a DNSSEC chain of trust, or complete an NXDOMAIN/NODATA proof.
(() => {
  "use strict";

  const MAX_NSEC_RECORDS = 256;
  const BASIS = "RFC4034_CANONICAL_NSEC_INTERVAL";

  function normalizeDnsName(value) {
    if (typeof value !== "string" || value !== value.trim()) {
      throw new Error("DNSSEC_NSEC_NAME_INVALID");
    }

    // The DNS root is represented internally as an empty string by the
    // existing CNAME normalizer. Accept that canonical internal form and
    // normalize it to the presentation form used by this engine.
    if (value === "") return ".";

    const lowered = value.toLowerCase();
    const name = lowered.endsWith(".") ? lowered.slice(0, -1) : lowered;
    if (name === "") return ".";
    if (name.length > 253) throw new Error("DNSSEC_NSEC_NAME_INVALID");

    const labels = name.split(".");
    if (labels.some(label =>
      label.length === 0 ||
      label.length > 63 ||
      (label !== "*" && !/^[a-z0-9_](?:[a-z0-9_-]*[a-z0-9_])?$/.test(label))
    )) {
      throw new Error("DNSSEC_NSEC_NAME_INVALID");
    }
    return name;
  }

  function compareLabelOctets(left, right) {
    const sharedLength = Math.min(left.length, right.length);
    for (let index = 0; index < sharedLength; index += 1) {
      const leftOctet = left.charCodeAt(index);
      const rightOctet = right.charCodeAt(index);
      if (leftOctet !== rightOctet) return leftOctet < rightOctet ? -1 : 1;
    }

    if (left.length === right.length) return 0;
    return left.length < right.length ? -1 : 1;
  }

  // RFC 4034 §6.1: compare rightmost labels first, then move left.
  // This comparator is intentionally limited to the ASCII label grammar
  // accepted by the existing DNS response parser.
  function compareCanonicalNames(leftValue, rightValue) {
    const left = normalizeDnsName(leftValue);
    const right = normalizeDnsName(rightValue);
    if (left === right) return 0;

    const leftLabels = left === "." ? [] : left.split(".").reverse();
    const rightLabels = right === "." ? [] : right.split(".").reverse();
    const sharedLength = Math.min(leftLabels.length, rightLabels.length);

    for (let index = 0; index < sharedLength; index += 1) {
      const comparison = compareLabelOctets(leftLabels[index], rightLabels[index]);
      if (comparison !== 0) return comparison;
    }

    if (leftLabels.length === rightLabels.length) return 0;
    return leftLabels.length < rightLabels.length ? -1 : 1;
  }

  function isWithinZone(nameValue, zoneValue) {
    const name = normalizeDnsName(nameValue);
    const zone = normalizeDnsName(zoneValue);
    if (zone === ".") return true;
    return name === zone || name.endsWith("." + zone);
  }

  function nsecCoversName(record, targetName) {
    if (!record || typeof record !== "object") {
      throw new Error("DNSSEC_NSEC_RECORD_INVALID");
    }

    // Accept both the public DNS record envelope and the normalized
    // internal evidence shape produced by evaluateNsecCoverage().
    const owner = normalizeDnsName(
      record.ownerName ?? record.owner ?? record.name
    );
    const next = normalizeDnsName(
      record.nextDomainName ?? record.nsec?.nextDomainName
    );
    const target = normalizeDnsName(targetName);

    // NSEC intervals are open: neither endpoint is covered by this RR.
    if (target === owner || target === next) return false;

    const ownerToNext = compareCanonicalNames(owner, next);
    if (ownerToNext < 0) {
      return compareCanonicalNames(owner, target) < 0 &&
        compareCanonicalNames(target, next) < 0;
    }

    if (ownerToNext > 0) {
      // The canonical sequence wraps from the end of the zone to its start.
      return compareCanonicalNames(owner, target) < 0 ||
        compareCanonicalNames(target, next) < 0;
    }

    // A one-owner NSEC chain points back to itself and covers every other name.
    return target !== owner;
  }

  function freezeResult(status, targetName, zoneApex, recordCount, options = {}) {
    const matchedRecord = options.matchedRecord
      ? Object.freeze({
        owner: options.matchedRecord.owner,
        nextDomainName: options.matchedRecord.nextDomainName,
        types: Object.freeze([...(options.matchedRecord.types || [])])
      })
      : null;

    return Object.freeze({
      status,
      targetName,
      zoneApex: zoneApex || null,
      nsecRecordCount: recordCount,
      matchCount: options.matchCount || 0,
      matchedRecord,
      matchingOwners: Object.freeze([...(options.matchingOwners || [])]),
      reason: options.reason || null,
      basis: BASIS,
      cryptographicallyValidated: false,
      proofComplete: false
    });
  }

  const KNOWN_RR_TYPES = Object.freeze({ 6: "SOA", 47: "NSEC" });
  const KNOWN_RR_CODES = Object.freeze({ SOA: 6, NSEC: 47 });

  function hasTypeIdentifierConflict(record) {
    if (!record || typeof record !== "object") return false;
    const codeName = KNOWN_RR_TYPES[record.typeCode];
    const normalizedType = typeof record.type === "string" ? record.type.toUpperCase() : record.type;
    const nameCode = KNOWN_RR_CODES[normalizedType];
    return Boolean(
      (codeName && typeof record.type === "string" && codeName !== normalizedType) ||
      (nameCode !== undefined && Number.isInteger(record.typeCode) && nameCode !== record.typeCode)
    );
  }

  function evaluateNsecCoverage(authorityRecords, targetName) {
    if (!Array.isArray(authorityRecords) || authorityRecords.length > MAX_NSEC_RECORDS) {
      throw new Error("DNSSEC_NSEC_RECORDS_INVALID");
    }

    const target = normalizeDnsName(targetName);
    if (authorityRecords.some(hasTypeIdentifierConflict)) {
      return freezeResult(
        "invalid-evidence", target, null, 0,
        { reason: "NSEC_RECORD_TYPE_IDENTIFIER_CONFLICT" }
      );
    }
    const nsecRecords = authorityRecords.filter(record =>
      record && (record.typeCode === 47 || (typeof record.type === "string" && record.type.toUpperCase() === "NSEC"))
    );

    if (nsecRecords.length === 0) {
      return freezeResult("no-nsec-evidence", target, null, 0);
    }

    const soaRecords = authorityRecords.filter(record =>
      record && (record.typeCode === 6 || (typeof record.type === "string" && record.type.toUpperCase() === "SOA"))
    );
    if (soaRecords.length === 0) {
      return freezeResult(
        "insufficient-zone-context", target, null, nsecRecords.length,
        { reason: "SOA_ZONE_APEX_UNAVAILABLE" }
      );
    }

    let soaOwners;
    let soaRdata;
    try {
      soaOwners = new Set(soaRecords.map(record => normalizeDnsName(record.name)));
    } catch {
      return freezeResult(
        "invalid-zone-context", target, null, nsecRecords.length,
        { reason: "SOA_OWNER_INVALID" }
      );
    }

    try {
      soaRdata = new Set(soaRecords.map(record => {
        if (typeof record.data !== "string" || !record.data.trim()) {
          throw new Error("SOA_RDATA_INVALID");
        }
        return record.data.trim();
      }));
    } catch {
      return freezeResult(
        "invalid-zone-context", target, null, nsecRecords.length,
        { reason: "SOA_RDATA_INVALID" }
      );
    }

    if (soaOwners.size !== 1 || soaRdata.size !== 1) {
      return freezeResult(
        "ambiguous-zone-context", target, null, nsecRecords.length,
        { reason: "SOA_ZONE_APEX_CONFLICT" }
      );
    }

    const zoneApex = [...soaOwners][0];
    if (!isWithinZone(target, zoneApex)) {
      return freezeResult(
        "target-outside-zone", target, zoneApex, nsecRecords.length,
        { reason: "TARGET_OUTSIDE_SOA_ZONE" }
      );
    }

    const recordsByOwner = new Map();
    for (const record of nsecRecords) {
      let owner;
      let nextDomainName;
      let types;

      try {
        owner = normalizeDnsName(record.name);
        nextDomainName = normalizeDnsName(record.nsec?.nextDomainName);
      } catch {
        return freezeResult(
          "invalid-evidence", target, zoneApex, nsecRecords.length,
          { reason: "NSEC_OWNER_OR_NEXT_NAME_INVALID" }
        );
      }

      if (
        !isWithinZone(owner, zoneApex) ||
        !isWithinZone(nextDomainName, zoneApex)
      ) {
        return freezeResult(
          "invalid-evidence", target, zoneApex, nsecRecords.length,
          { reason: "NSEC_EDGE_OUTSIDE_SOA_ZONE" }
        );
      }

      if (
        !Array.isArray(record.nsec?.types) ||
        record.nsec.types.some(type => typeof type !== "string" || type.length === 0)
      ) {
        return freezeResult(
          "invalid-evidence", target, zoneApex, nsecRecords.length,
          { reason: "NSEC_TYPE_BITMAP_INVALID" }
        );
      }

      types = [...new Set(record.nsec.types.map(type => type.toUpperCase()))].sort();
      // RFC 4035 §5.4: validators MUST ignore the NSEC and RRSIG
      // bitmap bits. They are not prerequisites for structural coverage.
      const fingerprint = nextDomainName + "|" + types.join(",");
      const existing = recordsByOwner.get(owner);

      if (existing && existing.fingerprint !== fingerprint) {
        return freezeResult(
          "ambiguous-evidence", target, zoneApex, nsecRecords.length,
          {
            reason: "NSEC_OWNER_HAS_CONFLICTING_RRDATA",
            matchingOwners: [owner]
          }
        );
      }

      if (!existing) {
        recordsByOwner.set(owner, {
          owner,
          nextDomainName,
          types,
          fingerprint
        });
      }
    }

    const uniqueRecords = [...recordsByOwner.values()];
    if (uniqueRecords.some(record => record.owner === record.nextDomainName) &&
        uniqueRecords.length > 1) {
      return freezeResult(
        "ambiguous-evidence", target, zoneApex, nsecRecords.length,
        {
          reason: "NSEC_SELF_LOOP_CONFLICTS_WITH_OTHER_OWNERS",
          matchingOwners: uniqueRecords.map(record => record.owner)
        }
      );
    }

    const exactOwner = recordsByOwner.get(target);
    if (exactOwner) {
      return freezeResult(
        "exact-owner", target, zoneApex, nsecRecords.length,
        { matchedRecord: exactOwner, matchCount: 1 }
      );
    }

    const matches = uniqueRecords.filter(record =>
      nsecCoversName(record, target)
    );

    if (matches.length > 1) {
      return freezeResult(
        "ambiguous-evidence", target, zoneApex, nsecRecords.length,
        {
          reason: "MULTIPLE_NSEC_INTERVALS_COVER_TARGET",
          matchCount: matches.length,
          matchingOwners: matches.map(record => record.owner)
        }
      );
    }

    if (matches.length === 0) {
      return freezeResult("not-covered", target, zoneApex, nsecRecords.length);
    }

    return freezeResult(
      "covered", target, zoneApex, nsecRecords.length,
      { matchedRecord: matches[0], matchCount: 1 }
    );
  }

  function evaluateNsecNoDataProof(authorityRecords, targetName, qtypeValue) {
    if (!Array.isArray(authorityRecords) || authorityRecords.length > MAX_NSEC_RECORDS) {
      throw new Error("DNSSEC_NSEC_RECORDS_INVALID");
    }
    const qtype = typeof qtypeValue === "string" && qtypeValue.trim()
      ? qtypeValue.trim().toUpperCase()
      : "";
    if (!/^[A-Z][A-Z0-9-]{0,15}$/.test(qtype) || qtype === "TYPE0") {
      throw new Error("DNSSEC_NSEC_QTYPE_INVALID");
    }
    const coverage = evaluateNsecCoverage(authorityRecords, targetName);
    const wrap = (status, matchedRecord = null, reason = null, metadata = {}) => Object.freeze({
      status,
      targetName: coverage.targetName,
      qtype,
      zoneApex: coverage.zoneApex,
      matchedRecord,
      coverage,
      reason,
      basis: qtype === "DS"
        ? "RFC4035_SECTION_5_4+RFC6840_SECTION_4_4"
        : "RFC4035_SECTION_5_4",
      ...(qtype === "DS" ? { delegationStatus: "not-established" } : {}),
      ...metadata,
      cryptographicallyValidated: false,
      proofComplete: false
    });
    if (coverage.status !== "exact-owner") {
      return wrap(
        coverage.status === "ambiguous-evidence" || coverage.status === "invalid-evidence"
          ? "evidence-unavailable"
          : "qname-exact-owner-required",
        null,
        coverage.reason || "NSEC_QNAME_EXACT_OWNER_REQUIRED"
      );
    }
    const types = coverage.matchedRecord.types;
    // For a DS query, an SOA bit at the exact QNAME identifies the child
    // zone's apex response. DS lives in the parent zone; this is not a valid
    // parent-side DS denial (RFC 4035 Appendix B.8).
    if (qtype === "DS" && types.includes("SOA")) {
      return wrap(
        "ds-child-zone-response",
        coverage.matchedRecord,
        "NSEC_DS_RESPONSE_FROM_CHILD_ZONE",
        { delegationStatus: "child-zone-response" }
      );
    }
    // RFC 6840 Section 4.3 requires checking CNAME for every NODATA proof.
    if (types.includes("CNAME")) {
      return wrap("qname-type-present", coverage.matchedRecord, "NSEC_CNAME_PRESENT");
    }
    if (types.includes(qtype)) {
      return wrap("qname-type-present", coverage.matchedRecord, "NSEC_QTYPE_PRESENT");
    }
    if (qtype === "DS") {
      return wrap("structural-nodata-proof-candidate", coverage.matchedRecord, null, {
        delegationStatus: types.includes("NS")
          ? "insecure-delegation-candidate"
          : "not-established"
      });
    }
    return wrap("structural-nodata-proof-candidate", coverage.matchedRecord);
  }

  window.AbudiDNSSECNsecCoverage = Object.freeze({
    version: "1.0.1",
    compareCanonicalNames,
    nsecCoversName,
    evaluateNsecCoverage,
    evaluateNsecNoDataProof
  });
})();
