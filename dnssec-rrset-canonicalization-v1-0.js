// Abudi DNSSEC RRset Canonicalization — strict subset v1.0
// Supports canonical owner names and A-record RR wire encoding/ordering only.
// It does not assemble signed data, verify RRSIG cryptography, or build trust chains.
(() => {
  "use strict";

  const MAX_PRESENTATION_LENGTH = 253;
  const MAX_LABEL_LENGTH = 63;
  const MAX_WIRE_LENGTH = 255;

  function normalizeOwnerName(value) {
    if (
      typeof value !== "string" ||
      value.length === 0 ||
      value !== value.trim() ||
      /[\x00-\x20\x7f\\]/.test(value)
    ) {
      throw new Error("DNSSEC_CANONICAL_OWNER_NAME_INVALID");
    }
    if (value === ".") return ".";

    const withoutRoot = value.endsWith(".") ? value.slice(0, -1) : value;
    if (!withoutRoot || withoutRoot.length > MAX_PRESENTATION_LENGTH) {
      throw new Error("DNSSEC_CANONICAL_OWNER_NAME_INVALID");
    }

    const labels = withoutRoot.split(".");
    if (labels.some(label =>
      label.length === 0 ||
      label.length > MAX_LABEL_LENGTH ||
      (label !== "*" && !/^[A-Za-z0-9_](?:[A-Za-z0-9_-]*[A-Za-z0-9_])?$/.test(label)) ||
      Array.from(label).some(character => character.charCodeAt(0) > 0x7F)
    )) {
      throw new Error("DNSSEC_CANONICAL_OWNER_NAME_INVALID");
    }

    const normalized = labels.map(label => label.toLowerCase()).join(".");
    const wireLength = labels.reduce((total, label) => total + 1 + label.length, 1);
    if (wireLength > MAX_WIRE_LENGTH) {
      throw new Error("DNSSEC_CANONICAL_OWNER_NAME_INVALID");
    }
    return normalized + ".";
  }

  function canonicalWireName(value) {
    const normalized = normalizeOwnerName(value);
    if (normalized === ".") return new Uint8Array([0]);

    const bytes = [];
    for (const label of normalized.slice(0, -1).split(".")) {
      bytes.push(label.length);
      for (let index = 0; index < label.length; index += 1) {
        const octet = label.charCodeAt(index);
        if (octet > 0x7F) {
          throw new Error("DNSSEC_CANONICAL_OWNER_NAME_INVALID");
        }
        bytes.push(octet);
      }
    }
    bytes.push(0);
    return new Uint8Array(bytes);
  }

  function assertUint16(value, code) {
    if (!Number.isInteger(value) || value < 0 || value > 0xFFFF) {
      throw new Error(code);
    }
  }

  function assertDnsTtl(value, code) {
    // RFC 2181 §8 limits DNS TTL values to the unsigned 31-bit range.
    if (!Number.isInteger(value) || value < 0 || value > 0x7FFFFFFF) {
      throw new Error(code);
    }
  }

  function encodeARecordData(value) {
    if (typeof value !== "string" ||
        !/^(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})$/.test(value)) {
      throw new Error("DNSSEC_CANONICAL_A_RDATA_INVALID");
    }
    const octets = value.split(".").map(Number);
    if (octets.some(octet => octet > 255)) {
      throw new Error("DNSSEC_CANONICAL_A_RDATA_INVALID");
    }
    return new Uint8Array(octets);
  }

  function canonicalizeARecord(record) {
    if (!record || typeof record !== "object" || Array.isArray(record)) {
      throw new Error("DNSSEC_CANONICAL_RR_INPUT_INVALID");
    }
    if (record.typeCode !== 1) {
      throw new Error("DNSSEC_CANONICAL_RR_TYPE_UNSUPPORTED");
    }
    assertUint16(record.classCode, "DNSSEC_CANONICAL_RR_CLASS_INVALID");
    assertDnsTtl(record.originalTTL, "DNSSEC_CANONICAL_RR_TTL_INVALID");
    const owner = canonicalWireName(record.ownerName);
    const rdata = encodeARecordData(record.rdataText);
    const output = new Uint8Array(owner.length + 10 + rdata.length);
    let offset = 0;
    output.set(owner, offset);
    offset += owner.length;
    output[offset++] = 0;
    output[offset++] = 1;
    output[offset++] = (record.classCode >>> 8) & 0xFF;
    output[offset++] = record.classCode & 0xFF;
    output[offset++] = (record.originalTTL >>> 24) & 0xFF;
    output[offset++] = (record.originalTTL >>> 16) & 0xFF;
    output[offset++] = (record.originalTTL >>> 8) & 0xFF;
    output[offset++] = record.originalTTL & 0xFF;
    output[offset++] = 0;
    output[offset++] = rdata.length;
    output.set(rdata, offset);
    return output;
  }

  function compareOctetArrays(left, right) {
    const length = Math.min(left.length, right.length);
    for (let index = 0; index < length; index += 1) {
      if (left[index] !== right[index]) return left[index] - right[index];
    }
    return left.length - right.length;
  }

  function canonicalizeARecordSet(records) {
    if (!Array.isArray(records) || records.length === 0) {
      throw new Error("DNSSEC_CANONICAL_RRSET_INPUT_INVALID");
    }

    for (let index = 0; index < records.length; index += 1) {
      if (!Object.prototype.hasOwnProperty.call(records, index)) {
        throw new Error("DNSSEC_CANONICAL_RRSET_INPUT_INVALID");
      }
    }

    const first = records[0];
    if (!first || typeof first !== "object" || Array.isArray(first)) {
      throw new Error("DNSSEC_CANONICAL_RR_INPUT_INVALID");
    }
    const owner = normalizeOwnerName(first.ownerName);
    const classCode = first.classCode;
    const originalTTL = first.originalTTL;

    assertUint16(classCode, "DNSSEC_CANONICAL_RR_CLASS_INVALID");
    assertDnsTtl(originalTTL, "DNSSEC_CANONICAL_RR_TTL_INVALID");

    const prepared = records.map(record => {
      if (!record || typeof record !== "object" || Array.isArray(record)) {
        throw new Error("DNSSEC_CANONICAL_RR_INPUT_INVALID");
      }
      if (record.typeCode !== 1) {
        throw new Error("DNSSEC_CANONICAL_RR_TYPE_UNSUPPORTED");
      }
      if (normalizeOwnerName(record.ownerName) !== owner) {
        throw new Error("DNSSEC_CANONICAL_RRSET_OWNER_MISMATCH");
      }
      if (record.classCode !== classCode) {
        throw new Error("DNSSEC_CANONICAL_RRSET_CLASS_MISMATCH");
      }
      if (record.originalTTL !== originalTTL) {
        throw new Error("DNSSEC_CANONICAL_RRSET_TTL_MISMATCH");
      }
      const rdata = encodeARecordData(record.rdataText);
      return { rdata, wire: canonicalizeARecord(record) };
    });

    prepared.sort((left, right) => compareOctetArrays(left.rdata, right.rdata));
    for (let index = 1; index < prepared.length; index += 1) {
      if (compareOctetArrays(prepared[index - 1].rdata, prepared[index].rdata) === 0) {
        throw new Error("DNSSEC_CANONICAL_RRSET_DUPLICATE_RDATA");
      }
    }
    return prepared.map(item => item.wire);
  }


  function deriveCanonicalOwnerName(ownerName, rrsigLabels) {
    const normalized = normalizeOwnerName(ownerName);
    if (
      !Number.isInteger(rrsigLabels) ||
      rrsigLabels < 0 ||
      rrsigLabels > 255
    ) {
      throw new Error("DNSSEC_CANONICAL_RRSIG_LABELS_INVALID");
    }

    const labels = normalized === "."
      ? []
      : normalized.slice(0, -1).split(".");
    const maximumLabels = normalized.startsWith("*.")
      ? labels.length - 1
      : labels.length;

    if (rrsigLabels > maximumLabels) {
      throw new Error("DNSSEC_CANONICAL_RRSIG_LABELS_INVALID");
    }

    if (normalized.startsWith("*.")) {
      if (rrsigLabels !== maximumLabels) {
        throw new Error("DNSSEC_CANONICAL_RRSIG_LABELS_INVALID");
      }
      return normalized;
    }

    if (rrsigLabels === labels.length) return normalized;

    const suffix = rrsigLabels === 0
      ? ""
      : labels.slice(-rrsigLabels).join(".");
    return suffix ? "*." + suffix + "." : "*.";
  }

  function assertDenseRecords(value, errorCode) {
    if (!Array.isArray(value)) throw new Error(errorCode);
    for (let index = 0; index < value.length; index += 1) {
      if (!Object.prototype.hasOwnProperty.call(value, index)) {
        throw new Error(errorCode);
      }
    }
  }

  function canonicalizeARecordSetFromParsedResponse(response, ownerName) {
    if (!response || typeof response !== "object" || Array.isArray(response)) {
      throw new Error("DNSSEC_CANONICAL_RESPONSE_INVALID");
    }
    if (response.classCode !== 1) {
      throw new Error("DNSSEC_CANONICAL_RESPONSE_CLASS_UNSUPPORTED");
    }
    if (response.status !== 0) {
      throw new Error("DNSSEC_CANONICAL_RESPONSE_NOT_SUCCESSFUL");
    }
    if (response.truncated === true) {
      throw new Error("DNSSEC_CANONICAL_RESPONSE_TRUNCATED");
    }

    assertDenseRecords(
      response.records,
      "DNSSEC_CANONICAL_RESPONSE_RECORDS_INVALID"
    );
    assertDenseRecords(
      response.dnssecRecords,
      "DNSSEC_CANONICAL_RESPONSE_DNSSEC_RECORDS_INVALID"
    );

    const responseOwnerName = normalizeOwnerName(ownerName);
    const aRecords = [];

    for (const record of response.records) {
      if (!record || typeof record !== "object" || Array.isArray(record)) {
        throw new Error("DNSSEC_CANONICAL_RESPONSE_RECORD_INVALID");
      }
      if (
        typeof record.name !== "string" ||
        typeof record.type !== "string" ||
        !Number.isInteger(record.ttl) ||
        record.ttl < 0 ||
        record.ttl > 0x7FFFFFFF ||
        typeof record.data !== "string"
      ) {
        throw new Error("DNSSEC_CANONICAL_RESPONSE_RECORD_INVALID");
      }

      if (
        record.type === "A" &&
        normalizeOwnerName(record.name) === responseOwnerName
      ) {
        aRecords.push(record);
      }
    }

    if (aRecords.length === 0) {
      throw new Error("DNSSEC_CANONICAL_A_RRSET_NOT_FOUND");
    }

    const resolverTTL = aRecords[0].ttl;
    if (aRecords.some(record => record.ttl !== resolverTTL)) {
      throw new Error("DNSSEC_CANONICAL_A_RRSET_RESOLVER_TTL_MISMATCH");
    }

    const matchingSignatures = [];
    for (const record of response.dnssecRecords) {
      if (!record || typeof record !== "object" || Array.isArray(record)) {
        throw new Error("DNSSEC_CANONICAL_RESPONSE_DNSSEC_RECORD_INVALID");
      }
      if (record.type !== "RRSIG") continue;

      if (typeof record.name !== "string") {
        throw new Error("DNSSEC_CANONICAL_RRSIG_OWNER_INVALID");
      }
      if (normalizeOwnerName(record.name) !== responseOwnerName) continue;

      const covered = record.rrsigTypeCovered;
      if (
        !covered ||
        typeof covered !== "object" ||
        !Number.isInteger(covered.code)
      ) {
        throw new Error("DNSSEC_CANONICAL_RRSIG_METADATA_INVALID");
      }

      if (covered.code === 1) matchingSignatures.push(record);
    }

    if (matchingSignatures.length === 0) {
      throw new Error("DNSSEC_CANONICAL_A_RRSET_SIGNATURE_MISSING");
    }

    let originalTTL = null;
    let canonicalOwnerName = null;

    for (const signature of matchingSignatures) {
      const covered = signature.rrsigTypeCovered;

      if (
        !Number.isInteger(signature.ttl) ||
        signature.ttl < 0 ||
        signature.ttl > 0x7FFFFFFF
      ) {
        throw new Error("DNSSEC_CANONICAL_RRSIG_TTL_INVALID");
      }

      assertDnsTtl(
        covered.originalTTL,
        "DNSSEC_CANONICAL_RRSIG_ORIGINAL_TTL_INVALID"
      );

      const derivedOwner = deriveCanonicalOwnerName(
        signature.name,
        covered.labels
      );

      if (
        canonicalOwnerName !== null &&
        derivedOwner !== canonicalOwnerName
      ) {
        throw new Error("DNSSEC_CANONICAL_RRSIG_OWNER_DERIVATION_MISMATCH");
      }

      if (
        originalTTL !== null &&
        covered.originalTTL !== originalTTL
      ) {
        throw new Error("DNSSEC_CANONICAL_RRSIG_ORIGINAL_TTL_MISMATCH");
      }

      canonicalOwnerName = derivedOwner;
      originalTTL = covered.originalTTL;
    }

    const canonicalRecords = canonicalizeARecordSet(
      aRecords.map(record => ({
        ownerName: canonicalOwnerName,
        typeCode: 1,
        classCode: 1,
        originalTTL,
        rdataText: record.data
      }))
    );

    return Object.freeze({
      ownerName: canonicalOwnerName,
      responseOwnerName,
      typeCode: 1,
      classCode: 1,
      resolverTTL,
      originalTTL,
      coveringRrsigTTLs: Object.freeze(
        matchingSignatures.map(signature => signature.ttl)
      ),
      coveringRrsigCount: matchingSignatures.length,
      canonicalRecords: Object.freeze(canonicalRecords),
      cryptographicallyValidated: false,
      trustChainValidated: false
    });
  }

  window.AbudiDNSSECRrsetCanonicalization = Object.freeze({
    version: "1.0.0",
    maxPresentationLength: MAX_PRESENTATION_LENGTH,
    maxLabelLength: MAX_LABEL_LENGTH,
    maxWireLength: MAX_WIRE_LENGTH,
    normalizeOwnerName,
    canonicalWireName,
    encodeARecordData,
    canonicalizeARecord,
    canonicalizeARecordSet,
    deriveCanonicalOwnerName,
    canonicalizeARecordSetFromParsedResponse
  });
})();
