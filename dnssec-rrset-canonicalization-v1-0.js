// Abudi DNSSEC RRset Canonicalization — owner-name contract v1.0
// Scope: owner-name normalization and canonical DNS wire encoding only.
// This module does not encode RDATA, sort RRsets, assemble signed data,
// verify RRSIG cryptography, or validate DNSSEC trust chains.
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

  window.AbudiDNSSECRrsetCanonicalization = Object.freeze({
    version: "1.0.0",
    maxPresentationLength: MAX_PRESENTATION_LENGTH,
    maxLabelLength: MAX_LABEL_LENGTH,
    maxWireLength: MAX_WIRE_LENGTH,
    normalizeOwnerName,
    canonicalWireName
  });
})();
