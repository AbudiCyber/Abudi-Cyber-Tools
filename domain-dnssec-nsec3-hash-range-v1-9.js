// Abudi DNSSEC NSEC3 Hash Range Engine v1.0
// Bounded SHA-1 hashing and structural interval analysis; no signature validation.
(() => {
  "use strict";

  const MAX_RECORDS = 256;
  // Conservative local processing cap: RFC 5155 §10.3 sets 150 for 1024-bit keys.
  const MAX_ITERATIONS = 150;
  const HASH_BYTES = 20;
  const BASIS = "RFC5155_NSEC3_SHA1_HASH_RANGE";

  function normalizeName(value) {
    if (typeof value !== "string" || value !== value.trim()) {
      throw new Error("DNSSEC_NSEC3_NAME_INVALID");
    }
    if (value === "" || value === ".") return ".";
    const raw = value.endsWith(".") ? value.slice(0, -1) : value;
    if (!raw || raw.length > 253) throw new Error("DNSSEC_NSEC3_NAME_INVALID");
    const labels = raw.split(".");
    for (const label of labels) {
      if (
        label.length < 1 ||
        label.length > 63 ||
        (label !== "*" && !/^[a-z0-9_](?:[a-z0-9_-]*[a-z0-9_])?$/i.test(label)) ||
        Array.from(label).some(character => character.charCodeAt(0) > 0x7F)
      ) {
        throw new Error("DNSSEC_NSEC3_NAME_INVALID");
      }
    }
    const wireLength = labels.reduce((sum, label) => sum + 1 + label.length, 1);
    if (wireLength > 255) throw new Error("DNSSEC_NSEC3_NAME_INVALID");
    return labels.map(label => label.toLowerCase()).join(".");
  }

  function canonicalWireName(nameValue) {
    const name = normalizeName(nameValue);
    if (name === ".") return new Uint8Array([0]);
    const wire = [];
    for (const label of name.split(".")) {
      wire.push(label.length);
      for (let i = 0; i < label.length; i += 1) wire.push(label.charCodeAt(i));
    }
    wire.push(0);
    return new Uint8Array(wire);
  }

  function base32hexDigit(character) {
    const code = character.charCodeAt(0);
    if (code >= 48 && code <= 57) return code - 48;
    if (code >= 65 && code <= 86) return code - 65 + 10;
    if (code >= 97 && code <= 118) return code - 97 + 10;
    return -1;
  }

  function decodeBase32hex(value) {
    if (
      typeof value !== "string" || value.length < 1 || value.length > 408 ||
      !/^[0-9A-V]+$/i.test(value) || ![0, 2, 4, 5, 7].includes(value.length % 8)
    ) throw new Error("DNSSEC_NSEC3_BASE32HEX_INVALID");

    const output = [];
    let buffer = 0;
    let bits = 0;
    for (const character of value) {
      const digit = base32hexDigit(character);
      if (digit < 0) throw new Error("DNSSEC_NSEC3_BASE32HEX_INVALID");
      buffer = (buffer << 5) | digit;
      bits += 5;
      if (bits >= 8) {
        bits -= 8;
        output.push((buffer >> bits) & 255);
        buffer &= bits === 0 ? 0 : (1 << bits) - 1;
      }
    }
    if (buffer !== 0 || output.length < 1 || output.length > 255) {
      throw new Error("DNSSEC_NSEC3_BASE32HEX_INVALID");
    }
    return new Uint8Array(output);
  }

  function encodeBase32hex(bytes) {
    if (!(bytes instanceof Uint8Array) || bytes.length === 0) {
      throw new Error("DNSSEC_NSEC3_HASH_BYTES_INVALID");
    }
    const alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUV";
    let output = "", buffer = 0, bits = 0;
    for (const octet of bytes) {
      buffer = (buffer << 8) | octet;
      bits += 8;
      while (bits >= 5) {
        bits -= 5;
        output += alphabet[(buffer >> bits) & 31];
        buffer &= bits === 0 ? 0 : (1 << bits) - 1;
      }
    }
    if (bits > 0) output += alphabet[(buffer << (5 - bits)) & 31];
    return output;
  }

  function compareBytes(left, right) {
    if (!(left instanceof Uint8Array) || !(right instanceof Uint8Array)) {
      throw new Error("DNSSEC_NSEC3_HASH_BYTES_INVALID");
    }
    const length = Math.min(left.length, right.length);
    for (let i = 0; i < length; i += 1) {
      if (left[i] !== right[i]) return left[i] < right[i] ? -1 : 1;
    }
    return left.length === right.length ? 0 : left.length < right.length ? -1 : 1;
  }

  function compareHashes(left, right) {
    return compareBytes(decodeBase32hex(left), decodeBase32hex(right));
  }

  function concat(left, right) {
    const bytes = new Uint8Array(left.length + right.length);
    bytes.set(left, 0);
    bytes.set(right, left.length);
    return bytes;
  }

  function normalizeSalt(saltHex) {
    if (saltHex === null || saltHex === undefined || saltHex === "-") {
      return new Uint8Array(0);
    }
    if (
      typeof saltHex !== "string" || saltHex.length > 510 ||
      saltHex.length % 2 !== 0 || !/^[0-9a-f]*$/i.test(saltHex)
    ) throw new Error("DNSSEC_NSEC3_SALT_INVALID");
    const salt = new Uint8Array(saltHex.length / 2);
    for (let i = 0; i < salt.length; i += 1) {
      salt[i] = Number.parseInt(saltHex.slice(i * 2, i * 2 + 2), 16);
    }
    return salt;
  }

  function normalizeParams(params) {
    if (!params || typeof params !== "object" || Array.isArray(params)) {
      throw new Error("DNSSEC_NSEC3_PARAMETERS_INVALID");
    }
    const hashAlgorithm = params.hashAlgorithm;
    const iterations = params.iterations;
    const flags = params.flags ?? 0;
    if (
      !Number.isInteger(hashAlgorithm) || hashAlgorithm < 0 || hashAlgorithm > 255 ||
      !Number.isInteger(iterations) || iterations < 0 || iterations > 65535 ||
      !Number.isInteger(flags) || flags < 0 || flags > 255 || (flags & ~1) !== 0
    ) throw new Error("DNSSEC_NSEC3_PARAMETERS_INVALID");
    const salt = normalizeSalt(params.saltHex);
    return {
      hashAlgorithm, iterations, flags, salt,
      saltHex: salt.length
        ? Array.from(salt, byte => byte.toString(16).padStart(2, "0")).join("").toUpperCase()
        : null
    };
  }

  function throwIfAborted(signal) {
    if (signal?.aborted) {
      const error = new Error("DNSSEC_NSEC3_HASH_ABORTED");
      error.name = "AbortError";
      throw error;
    }
  }

  async function hashOwnerName(name, paramsValue, options = {}) {
    const params = normalizeParams(paramsValue);
    if (params.hashAlgorithm !== 1) throw new Error("DNSSEC_NSEC3_HASH_ALGORITHM_UNSUPPORTED");
    if (params.iterations > MAX_ITERATIONS) throw new Error("DNSSEC_NSEC3_ITERATION_LIMIT_EXCEEDED");
    const subtle = window.crypto?.subtle;
    if (!subtle || typeof subtle.digest !== "function") {
      throw new Error("DNSSEC_NSEC3_CRYPTO_UNAVAILABLE");
    }

    const signal = options.signal;
    throwIfAborted(signal);
    const salt = params.salt;
    let digest = new Uint8Array(
      await subtle.digest("SHA-1", concat(canonicalWireName(name), salt))
    );
    for (let i = 0; i < params.iterations; i += 1) {
      throwIfAborted(signal);
      digest = new Uint8Array(await subtle.digest("SHA-1", concat(digest, salt)));
    }
    throwIfAborted(signal);
    if (digest.length !== HASH_BYTES) throw new Error("DNSSEC_NSEC3_HASH_LENGTH_INVALID");

    return Object.freeze({
      hashAlgorithm: 1,
      iterations: params.iterations,
      saltHex: params.saltHex,
      hashHex: Array.from(digest, byte => byte.toString(16).padStart(2, "0")).join("").toUpperCase(),
      hashBase32hex: encodeBase32hex(digest),
      cryptographicallyValidated: false
    });
  }

  function nsec3CoversHash(record, targetHashValue) {
    if (!record || typeof record !== "object") throw new Error("DNSSEC_NSEC3_RECORD_INVALID");
    const ownerLabel = record.ownerHash ??
      (typeof record.name === "string" ? normalizeName(record.name).split(".")[0] : null);
    const nextLabel = record.nextHashedOwner ?? record.nsec3?.nextHashedOwner;
    const owner = decodeBase32hex(ownerLabel);
    const next = decodeBase32hex(nextLabel);
    const target = targetHashValue instanceof Uint8Array
      ? targetHashValue
      : decodeBase32hex(targetHashValue);
    if (owner.length !== HASH_BYTES || next.length !== HASH_BYTES || target.length !== HASH_BYTES) {
      throw new Error("DNSSEC_NSEC3_HASH_LENGTH_INVALID");
    }
    const ownerNext = compareBytes(owner, next);
    const targetOwner = compareBytes(target, owner);
    const targetNext = compareBytes(target, next);
    if (targetOwner === 0 || targetNext === 0) return false;
    if (ownerNext < 0) return targetOwner > 0 && targetNext < 0;
    if (ownerNext > 0) return targetOwner > 0 || targetNext < 0;
    return targetOwner !== 0;
  }

  function withinZone(nameValue, zoneValue) {
    const name = normalizeName(nameValue);
    const zone = normalizeName(zoneValue);
    return zone === "." || name === zone || name.endsWith("." + zone);
  }

  function freezeResult(status, targetName, zoneApex, recordCount, extra = {}) {
    const matched = extra.matchedRecord
      ? Object.freeze({
        owner: extra.matchedRecord.owner,
        ownerHash: extra.matchedRecord.ownerHash,
        nextHashedOwner: extra.matchedRecord.nextHashedOwner,
        flags: extra.matchedRecord.flags,
        optOut: extra.matchedRecord.optOut,
        types: Object.freeze([...(extra.matchedRecord.types || [])])
      })
      : null;
    return Object.freeze({
      status, targetName, zoneApex: zoneApex || null,
      hashAlgorithm: extra.hashAlgorithm ?? null,
      iterations: extra.iterations ?? null,
      saltHex: extra.saltHex ?? null,
      targetHash: extra.targetHash ?? null,
      nsec3RecordCount: recordCount,
      matchCount: extra.matchCount || 0,
      matchedRecord: matched,
      optOut: matched ? matched.optOut : false,
      matchingOwners: Object.freeze([...(extra.matchingOwners || [])]),
      reason: extra.reason || null,
      resourceLimit: extra.resourceLimit ?? null,
      basis: BASIS,
      cryptographicallyValidated: false,
      proofComplete: false
    });
  }

  async function evaluateNsec3Coverage(authorityRecords, targetName, options = {}) {
    if (!Array.isArray(authorityRecords) || authorityRecords.length > MAX_RECORDS) {
      throw new Error("DNSSEC_NSEC3_RECORDS_INVALID");
    }
    const target = normalizeName(targetName);
    const records = authorityRecords.filter(record =>
      record && (record.typeCode === 50 || record.type === "NSEC3")
    );
    if (!records.length) return freezeResult("no-nsec3-evidence", target, null, 0);

    const normalized = [];
    for (const record of records) {
      if (
        !record.nsec3 || typeof record.name !== "string" ||
        !Array.isArray(record.nsec3.types) ||
        !Number.isInteger(record.nsec3.flags) || (record.nsec3.flags & ~1) !== 0 ||
        !Number.isInteger(record.nsec3.hashAlgorithm) ||
        !Number.isInteger(record.nsec3.iterations)
      ) return freezeResult(
        "invalid-evidence", target, null, records.length,
        { reason: "NSEC3_RECORD_STRUCTURE_INVALID" }
      );

      let ownerName, ownerHash, nextHash, params, types;
      try {
        ownerName = normalizeName(record.name);
        const labels = ownerName === "." ? [] : ownerName.split(".");
        if (!labels.length) throw new Error("NSEC3_OWNER_NAME_INVALID");
        ownerHash = decodeBase32hex(labels[0]);
        nextHash = decodeBase32hex(record.nsec3.nextHashedOwner);
        params = normalizeParams({
          hashAlgorithm: record.nsec3.hashAlgorithm,
          iterations: record.nsec3.iterations,
          flags: record.nsec3.flags,
          saltHex: record.nsec3.saltHex
        });
        types = [...new Set(record.nsec3.types.map(type => {
          if (typeof type !== "string" || !type.length) {
            throw new Error("NSEC3_TYPE_BITMAP_INVALID");
          }
          return type.toUpperCase();
        }))].sort();
      } catch (error) {
        return freezeResult(
          "invalid-evidence", target, null, records.length,
          { reason: error?.message || "NSEC3_RECORD_DATA_INVALID" }
        );
      }

      const zoneApex = ownerName.split(".").slice(1).join(".") || ".";
      if (
        params.hashAlgorithm === 1 &&
        (ownerHash.length !== HASH_BYTES || nextHash.length !== HASH_BYTES)
      ) return freezeResult(
        "invalid-evidence", target, zoneApex, records.length,
        { reason: "NSEC3_SHA1_HASH_LENGTH_INVALID" }
      );

      normalized.push({
        owner: ownerName,
        ownerHashLabel: ownerName.split(".")[0],
        ownerHash,
        nextHash,
        nextHashedOwner: encodeBase32hex(nextHash),
        zoneApex,
        params,
        flags: record.nsec3.flags,
        optOut: (record.nsec3.flags & 1) === 1,
        types
      });
    }

    const zones = new Set(normalized.map(record => record.zoneApex));
    if (zones.size !== 1) return freezeResult(
      "ambiguous-zone-context", target, null, records.length,
      { reason: "NSEC3_ZONE_APEX_CONFLICT" }
    );
    const zoneApex = normalized[0].zoneApex;
    if (!withinZone(target, zoneApex)) return freezeResult(
      "target-outside-zone", target, zoneApex, records.length,
      { reason: "TARGET_OUTSIDE_NSEC3_ZONE" }
    );

    const parameterKeys = new Set(normalized.map(record =>
      record.params.hashAlgorithm + "|" + record.params.iterations + "|" +
      (record.params.saltHex || "-")
    ));
    if (parameterKeys.size !== 1) return freezeResult(
      "inconsistent-parameters", target, zoneApex, records.length,
      {
        reason: "NSEC3_RESPONSE_PARAMETER_SET_MISMATCH",
        matchingOwners: normalized.map(record => record.owner)
      }
    );

    const params = normalized[0].params;
    if (params.hashAlgorithm !== 1) return freezeResult(
      "unsupported-algorithm", target, zoneApex, records.length,
      {
        hashAlgorithm: params.hashAlgorithm,
        iterations: params.iterations,
        saltHex: params.saltHex,
        reason: "NSEC3_HASH_ALGORITHM_NOT_SUPPORTED"
      }
    );
    if (params.iterations > MAX_ITERATIONS) return freezeResult(
      "resource-limit", target, zoneApex, records.length,
      {
        hashAlgorithm: params.hashAlgorithm,
        iterations: params.iterations,
        saltHex: params.saltHex,
        resourceLimit: MAX_ITERATIONS,
        reason: "NSEC3_ITERATION_LIMIT_EXCEEDED"
      }
    );

    let targetHash;
    try {
      targetHash = await hashOwnerName(target, params, options);
    } catch (error) {
      if (error?.name === "AbortError") throw error;
      const reason = error?.message || "DNSSEC_NSEC3_HASH_FAILED";
      return freezeResult(
        reason === "DNSSEC_NSEC3_CRYPTO_UNAVAILABLE" ? "crypto-unavailable" : "hash-failed",
        target, zoneApex, records.length,
        {
          hashAlgorithm: params.hashAlgorithm,
          iterations: params.iterations,
          saltHex: params.saltHex,
          resourceLimit: reason === "DNSSEC_NSEC3_ITERATION_LIMIT_EXCEEDED" ? MAX_ITERATIONS : null,
          reason
        }
      );
    }

    const byOwner = new Map();
    for (const record of normalized) {
      const fingerprint = record.nextHashedOwner + "|" + record.flags + "|" + record.types.join(",");
      const existing = byOwner.get(record.ownerHashLabel);
      if (existing && existing.fingerprint !== fingerprint) return freezeResult(
        "ambiguous-evidence", target, zoneApex, records.length,
        {
          hashAlgorithm: params.hashAlgorithm,
          iterations: params.iterations,
          saltHex: params.saltHex,
          targetHash: targetHash.hashBase32hex,
          reason: "NSEC3_OWNER_HAS_CONFLICTING_RDATA",
          matchingOwners: [record.owner]
        }
      );
      if (!existing) byOwner.set(record.ownerHashLabel, { ...record, fingerprint });
    }

    const unique = [...byOwner.values()];
    const targetBytes = decodeBase32hex(targetHash.hashBase32hex);
    const exact = unique.filter(record => compareBytes(record.ownerHash, targetBytes) === 0);
    if (exact.length > 1) return freezeResult(
      "ambiguous-evidence", target, zoneApex, records.length,
      {
        hashAlgorithm: params.hashAlgorithm,
        iterations: params.iterations,
        saltHex: params.saltHex,
        targetHash: targetHash.hashBase32hex,
        matchCount: exact.length,
        matchingOwners: exact.map(record => record.owner),
        reason: "NSEC3_TARGET_HASH_COLLISION"
      }
    );
    if (exact.length === 1) return freezeResult(
      "exact-owner", target, zoneApex, records.length,
      {
        hashAlgorithm: params.hashAlgorithm,
        iterations: params.iterations,
        saltHex: params.saltHex,
        targetHash: targetHash.hashBase32hex,
        matchCount: 1,
        matchedRecord: {
          owner: exact[0].owner,
          ownerHash: exact[0].ownerHashLabel,
          nextHashedOwner: exact[0].nextHashedOwner,
          flags: exact[0].flags,
          optOut: exact[0].optOut,
          types: exact[0].types
        }
      }
    );

    const matches = unique.filter(record => nsec3CoversHash({
      ownerHash: record.ownerHashLabel,
      nextHashedOwner: record.nextHashedOwner
    }, targetBytes));
    if (matches.length > 1) return freezeResult(
      "ambiguous-evidence", target, zoneApex, records.length,
      {
        hashAlgorithm: params.hashAlgorithm,
        iterations: params.iterations,
        saltHex: params.saltHex,
        targetHash: targetHash.hashBase32hex,
        matchCount: matches.length,
        matchingOwners: matches.map(record => record.owner),
        reason: "MULTIPLE_NSEC3_INTERVALS_COVER_TARGET_HASH"
      }
    );
    if (!matches.length) return freezeResult(
      "not-covered", target, zoneApex, records.length,
      {
        hashAlgorithm: params.hashAlgorithm,
        iterations: params.iterations,
        saltHex: params.saltHex,
        targetHash: targetHash.hashBase32hex
      }
    );

    return freezeResult(
      "covered", target, zoneApex, records.length,
      {
        hashAlgorithm: params.hashAlgorithm,
        iterations: params.iterations,
        saltHex: params.saltHex,
        targetHash: targetHash.hashBase32hex,
        matchCount: 1,
        matchedRecord: {
          owner: matches[0].owner,
          ownerHash: matches[0].ownerHashLabel,
          nextHashedOwner: matches[0].nextHashedOwner,
          flags: matches[0].flags,
          optOut: matches[0].optOut,
          types: matches[0].types
        }
      }
    );
  }

  window.AbudiDNSSECNsec3HashRange = Object.freeze({
    version: "1.0.0",
    maxHashIterations: MAX_ITERATIONS,
    canonicalWireName,
    decodeBase32hex,
    encodeBase32hex,
    compareHashes,
    hashOwnerName,
    nsec3CoversHash,
    evaluateNsec3Coverage
  });
})();
