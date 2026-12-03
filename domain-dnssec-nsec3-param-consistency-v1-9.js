// Abudi DNSSEC NSEC3/NSEC3PARAM Parameter Consistency Engine v1.0
// Compares resolver-supplied Authority-section configuration metadata only.
// NSEC3PARAM is not a validator input and this module never authenticates DNSSEC.
(() => {
  "use strict";

  const MAX_RECORDS = 256;

  function normalizeName(value) {
    if (
      typeof value !== "string" ||
      value !== value.trim() ||
      value.length > 254
    ) {
      throw new Error("DNSSEC_NSEC3PARAM_NAME_INVALID");
    }
    if (value === "" || value === ".") return ".";
    const raw = value.endsWith(".") ? value.slice(0, -1) : value;
    if (!raw || raw.length > 253) {
      throw new Error("DNSSEC_NSEC3PARAM_NAME_INVALID");
    }
    const labels = raw.toLowerCase().split(".");
    if (labels.some(label =>
      label.length < 1 ||
      label.length > 63 ||
      (label !== "*" && !/^[a-z0-9_](?:[a-z0-9_-]*[a-z0-9_])?$/i.test(label))
    )) {
      throw new Error("DNSSEC_NSEC3PARAM_NAME_INVALID");
    }
    // RFC 1035 §2.3.4: presentation length alone does not bound DNS wire length.
    const wireLength = labels.reduce((total, label) => total + 1 + label.length, 1);
    if (wireLength > 255) throw new Error("DNSSEC_NSEC3PARAM_NAME_INVALID");
    return labels.join(".");
  }

  const KNOWN_RR_TYPES = Object.freeze({ 6: "SOA", 50: "NSEC3", 51: "NSEC3PARAM" });
  const KNOWN_RR_CODES = Object.freeze({ SOA: 6, NSEC3: 50, NSEC3PARAM: 51 });

  function hasTypeIdentifierConflict(record) {
    if (!record || typeof record !== "object") return false;
    const codeName = KNOWN_RR_TYPES[record.typeCode];
    const nameCode = KNOWN_RR_CODES[record.type];
    return Boolean(
      (codeName && typeof record.type === "string" && codeName !== record.type) ||
      (nameCode !== undefined && Number.isInteger(record.typeCode) && nameCode !== record.typeCode)
    );
  }

  function isRecordType(record, code, mnemonic) {
    return Boolean(record) &&
      !hasTypeIdentifierConflict(record) &&
      (record.typeCode === code || record.type === mnemonic);
  }

  function normalizeSalt(value) {
    if (value === undefined) throw new Error("DNSSEC_NSEC3PARAM_SALT_MISSING");
    if (value === null) return null;
    if (
      typeof value !== "string" ||
      value.length < 2 ||
      value.length > 510 ||
      value.length % 2 !== 0 ||
      !/^[0-9a-f]+$/i.test(value)
    ) {
      throw new Error("DNSSEC_NSEC3PARAM_SALT_INVALID");
    }
    return value.toUpperCase();
  }

  function normalizeTuple(value) {
    if (!value || typeof value !== "object" || Array.isArray(value)) {
      throw new Error("DNSSEC_NSEC3PARAM_PARAMETERS_INVALID");
    }
    if (
      !Number.isInteger(value.hashAlgorithm) ||
      value.hashAlgorithm < 0 ||
      value.hashAlgorithm > 255 ||
      !Number.isInteger(value.iterations) ||
      value.iterations < 0 ||
      value.iterations > 65535
    ) {
      throw new Error("DNSSEC_NSEC3PARAM_PARAMETERS_INVALID");
    }
    return Object.freeze({
      hashAlgorithm: value.hashAlgorithm,
      iterations: value.iterations,
      saltHex: normalizeSalt(value.saltHex)
    });
  }

  function tupleKey(value) {
    return [
      value.hashAlgorithm,
      value.iterations,
      value.saltHex || "-"
    ].join("|");
  }

  function hasNsec3MetadataConflict(record) {
    const data = record?.nsec3;
    const flags = data?.flags;
    if (!data || !Number.isInteger(flags) || flags < 0 || flags > 255) return false;
    const expectedUsable = flags === 0 || flags === 1;
    if (Object.prototype.hasOwnProperty.call(data, "usable") &&
        typeof data.usable !== "boolean") return true;
    if (Object.prototype.hasOwnProperty.call(data, "ignored") &&
        typeof data.ignored !== "boolean") return true;
    if (typeof data.usable === "boolean" && data.usable !== expectedUsable) return true;
    if (typeof data.ignored === "boolean" && data.ignored === expectedUsable) return true;
    return false;
  }

  function hasUnknownNsec3Flags(record) {
    const flags = record?.nsec3?.flags;
    return Number.isInteger(flags) &&
      flags >= 0 &&
      flags <= 255 &&
      flags !== 0 &&
      flags !== 1;
  }

  function freezeResult(status, counts, extra = {}) {
    const parameterSets = Object.freeze(
      (extra.advertisedParameterSets || []).map(value =>
        Object.freeze({
          hashAlgorithm: value.hashAlgorithm,
          iterations: value.iterations,
          saltHex: value.saltHex
        })
      )
    );
    const chainParameters = extra.chainParameters
      ? Object.freeze({
        hashAlgorithm: extra.chainParameters.hashAlgorithm,
        iterations: extra.chainParameters.iterations,
        saltHex: extra.chainParameters.saltHex
      })
      : null;

    return Object.freeze({
      status,
      reason: extra.reason || null,
      zoneApex: extra.zoneApex || null,
      zoneApexSource: extra.zoneApexSource || null,
      nsec3RecordCount: counts.nsec3RecordCount,
      usableNsec3RecordCount: counts.usableNsec3RecordCount,
      ignoredNsec3RecordCount: counts.ignoredNsec3RecordCount,
      nsec3paramRecordCount: counts.nsec3paramRecordCount,
      usableNsec3paramCount: counts.usableNsec3paramCount,
      ignoredNsec3paramCount: counts.ignoredNsec3paramCount,
      misplacedNsec3paramCount: extra.misplacedNsec3paramCount || 0,
      advertisedParameterSetCount: parameterSets.length,
      advertisedParameterSets: parameterSets,
      matchingParameterCount: extra.matchingParameterCount || 0,
      chainParameters,
      chainConsistent: extra.chainConsistent ?? null,
      parameterAgreement: extra.parameterAgreement || "not-assessed",
      validatorInput: false,
      cryptographicallyValidated: false,
      proofComplete: false
    });
  }

  function evaluate(authorityRecords) {
    if (!Array.isArray(authorityRecords) || authorityRecords.length > MAX_RECORDS) {
      throw new Error("DNSSEC_NSEC3PARAM_RECORDS_INVALID");
    }

    const allNsec3 = authorityRecords.filter(record =>
      isRecordType(record, 50, "NSEC3")
    );
    const allParameters = authorityRecords.filter(record =>
      isRecordType(record, 51, "NSEC3PARAM")
    );
    let usableNsec3RecordCount = 0;
    let ignoredNsec3RecordCount = 0;
    let usableNsec3paramCount = 0;
    let ignoredNsec3paramCount = 0;
    let misplacedNsec3paramCount = 0;
    let matchingParameterCount = 0;

    const counts = {
      nsec3RecordCount: allNsec3.length,
      usableNsec3RecordCount: 0,
      ignoredNsec3RecordCount: 0,
      nsec3paramRecordCount: allParameters.length,
      usableNsec3paramCount: 0,
      ignoredNsec3paramCount: 0
    };
    const finish = (status, extra = {}) => {
      counts.usableNsec3RecordCount = usableNsec3RecordCount;
      counts.ignoredNsec3RecordCount = ignoredNsec3RecordCount;
      counts.usableNsec3paramCount = usableNsec3paramCount;
      counts.ignoredNsec3paramCount = ignoredNsec3paramCount;
      return freezeResult(status, counts, {
        ...extra,
        misplacedNsec3paramCount,
        matchingParameterCount
      });
    };

    if (authorityRecords.some(hasTypeIdentifierConflict)) {
      return finish("invalid-evidence", {
        reason: "DNSSEC_RR_TYPE_IDENTITY_CONFLICT",
        parameterAgreement: "not-assessable"
      });
    }

    const nsec3Records = [];
    for (const record of allNsec3) {
      if (hasNsec3MetadataConflict(record)) {
        return finish("invalid-evidence", {
          reason: "NSEC3_FLAGS_METADATA_CONFLICT",
          parameterAgreement: "not-assessable"
        });
      }
      if (hasUnknownNsec3Flags(record)) {
        ignoredNsec3RecordCount += 1;
        continue;
      }
      const data = record?.nsec3;
      if (
        !data ||
        typeof data !== "object" ||
        !Number.isInteger(data.flags) ||
        data.flags < 0 ||
        data.flags > 1
      ) {
        return finish("invalid-evidence", {
          reason: "NSEC3_RECORD_STRUCTURE_INVALID",
          parameterAgreement: "not-assessable"
        });
      }

      try {
        const tuple = normalizeTuple(data);
        const owner = normalizeName(record.name ?? record.ownerName ?? record.owner);
        const labels = owner === "." ? [] : owner.split(".");
        if (!labels.length || !/^[0-9a-v]+$/i.test(labels[0])) {
          throw new Error("DNSSEC_NSEC3_OWNER_HASH_INVALID");
        }
        if (tuple.hashAlgorithm === 1 && labels[0].length !== 32) {
          throw new Error("DNSSEC_NSEC3_OWNER_HASH_INVALID");
        }
        const nextHash = data.nextHashedOwner;
        if (
          typeof nextHash !== "string" ||
          nextHash.length < 1 ||
          nextHash.length > 408 ||
          !/^[0-9a-v]+$/i.test(nextHash) ||
          (tuple.hashAlgorithm === 1 && nextHash.length !== 32)
        ) {
          throw new Error("DNSSEC_NSEC3_NEXT_HASH_INVALID");
        }
        nsec3Records.push({
          owner,
          zoneApex: labels.slice(1).join(".") || ".",
          tuple
        });
        usableNsec3RecordCount += 1;
      } catch (error) {
        return finish("invalid-evidence", {
          reason: error?.message || "NSEC3_RECORD_DATA_INVALID",
          parameterAgreement: "not-assessable"
        });
      }
    }

    if (nsec3Records.length === 0) {
      return finish("nsec3-records-not-observed", {
        reason: allNsec3.length
          ? "NSEC3_RECORDS_IGNORED_FOR_UNKNOWN_FLAGS"
          : "NSEC3_RECORDS_NOT_INCLUDED_IN_RESPONSE",
        parameterAgreement: "not-assessable"
      });
    }

    const zoneApexes = new Set(nsec3Records.map(record => record.zoneApex));
    if (zoneApexes.size !== 1) {
      return finish("ambiguous-zone-context", {
        reason: "NSEC3_OWNER_NAMES_INDICATE_MULTIPLE_ZONES",
        chainConsistent: null,
        parameterAgreement: "not-assessable"
      });
    }
    const zoneApex = nsec3Records[0].zoneApex;

    const chainParameterSets = new Map();
    for (const record of nsec3Records) {
      chainParameterSets.set(tupleKey(record.tuple), record.tuple);
    }
    if (chainParameterSets.size !== 1) {
      return finish("inconsistent-nsec3-parameters", {
        zoneApex,
        zoneApexSource: "NSEC3_OWNER_SUFFIX",
        reason: "NSEC3_RESPONSE_PARAMETER_SET_MISMATCH",
        chainConsistent: false,
        parameterAgreement: "blocked"
      });
    }
    const chainParameters = nsec3Records[0].tuple;

    if (allParameters.length === 0) {
      return finish("nsec3param-not-observed", {
        zoneApex,
        zoneApexSource: "NSEC3_OWNER_SUFFIX",
        chainParameters,
        chainConsistent: true,
        parameterAgreement: "not-observed",
        reason: "NSEC3PARAM_NOT_INCLUDED_IN_RESPONSE"
      });
    }

    const usableParameters = [];
    for (const record of allParameters) {
      const data = record?.nsec3param;
      if (
        !data ||
        typeof data !== "object" ||
        !Number.isInteger(data.flags) ||
        data.flags < 0 ||
        data.flags > 255
      ) {
        return finish("invalid-evidence", {
          zoneApex,
          chainParameters,
          chainConsistent: true,
          parameterAgreement: "not-assessable",
          reason: "NSEC3PARAM_RECORD_STRUCTURE_INVALID"
        });
      }
      if (data.flags !== 0) {
        if (data.ignored === false || data.usable === true) {
          return finish("invalid-evidence", {
            zoneApex,
            chainParameters,
            chainConsistent: true,
            parameterAgreement: "not-assessable",
            reason: "NSEC3PARAM_FLAGS_METADATA_CONFLICT"
          });
        }
        ignoredNsec3paramCount += 1;
        continue;
      }
      if (data.ignored === true || data.usable === false) {
        return finish("invalid-evidence", {
          zoneApex,
          chainParameters,
          chainConsistent: true,
          parameterAgreement: "not-assessable",
          reason: "NSEC3PARAM_FLAGS_METADATA_CONFLICT"
        });
      }
      try {
        usableParameters.push({
          owner: normalizeName(record.name ?? record.ownerName ?? record.owner),
          tuple: normalizeTuple(data)
        });
        usableNsec3paramCount += 1;
      } catch (error) {
        return finish("invalid-evidence", {
          zoneApex,
          chainParameters,
          chainConsistent: true,
          parameterAgreement: "not-assessable",
          reason: error?.message || "NSEC3PARAM_RECORD_DATA_INVALID"
        });
      }
    }

    if (usableParameters.length === 0) {
      return finish("nsec3param-ignored", {
        zoneApex,
        zoneApexSource: "NSEC3_OWNER_SUFFIX",
        chainParameters,
        chainConsistent: true,
        parameterAgreement: "ignored",
        reason: "NSEC3PARAM_FLAGS_NONZERO_IGNORED"
      });
    }

    const soaRecords = authorityRecords.filter(record =>
      isRecordType(record, 6, "SOA")
    );
    if (soaRecords.length === 0) {
      return finish("insufficient-zone-context", {
        zoneApex,
        zoneApexSource: "NSEC3_OWNER_SUFFIX",
        chainParameters,
        chainConsistent: true,
        parameterAgreement: "not-assessable",
        reason: "SOA_ZONE_APEX_UNAVAILABLE"
      });
    }

    let soaOwners;
    let soaRdata;
    try {
      soaOwners = new Set(soaRecords.map(record =>
        normalizeName(record.name ?? record.ownerName ?? record.owner)
      ));
      soaRdata = new Set(soaRecords.map(record => {
        if (typeof record.data !== "string" || !record.data.trim()) {
          throw new Error("DNSSEC_NSEC3PARAM_SOA_RDATA_INVALID");
        }
        return record.data.trim();
      }));
    } catch (error) {
      return finish("invalid-evidence", {
        zoneApex,
        chainParameters,
        chainConsistent: true,
        parameterAgreement: "not-assessable",
        reason: error?.message || "SOA_ZONE_CONTEXT_INVALID"
      });
    }
    if (soaOwners.size !== 1 || soaRdata.size > 1) {
      return finish("ambiguous-zone-context", {
        zoneApex,
        chainParameters,
        chainConsistent: true,
        parameterAgreement: "not-assessable",
        reason: "SOA_ZONE_APEX_OR_RDATA_CONFLICT"
      });
    }
    const soaApex = [...soaOwners][0];
    if (soaApex !== zoneApex) {
      return finish("zone-apex-mismatch", {
        zoneApex,
        zoneApexSource: "NSEC3_OWNER_SUFFIX",
        chainParameters,
        chainConsistent: true,
        parameterAgreement: "not-assessable",
        reason: "NSEC3_OWNER_SUFFIX_DOES_NOT_MATCH_SOA_APEX"
      });
    }

    const apexParameters = usableParameters.filter(parameter =>
      parameter.owner === soaApex
    );
    misplacedNsec3paramCount = usableParameters.length - apexParameters.length;
    const advertisedSets = new Map();
    for (const parameter of apexParameters) {
      advertisedSets.set(tupleKey(parameter.tuple), parameter.tuple);
    }

    // A matching apex record cannot mask a misplaced NSEC3PARAM RR.
    if (misplacedNsec3paramCount > 0 || apexParameters.length === 0) {
      return finish("nsec3param-owner-mismatch", {
        zoneApex: soaApex,
        zoneApexSource: "SOA_OWNER",
        chainParameters,
        advertisedParameterSets: [...advertisedSets.values()],
        chainConsistent: true,
        parameterAgreement: "owner-mismatch",
        reason: "NSEC3PARAM_OWNER_IS_NOT_ZONE_APEX"
      });
    }

    for (const parameter of apexParameters) {
      if (tupleKey(parameter.tuple) === tupleKey(chainParameters)) {
        matchingParameterCount += 1;
      }
    }

    if (matchingParameterCount > 0) {
      return finish("consistent", {
        zoneApex: soaApex,
        zoneApexSource: "SOA_OWNER",
        chainParameters,
        advertisedParameterSets: [...advertisedSets.values()],
        chainConsistent: true,
        parameterAgreement: "matched",
        reason: null
      });
    }

    return finish("nsec3param-mismatch", {
      zoneApex: soaApex,
      zoneApexSource: "SOA_OWNER",
      chainParameters,
      advertisedParameterSets: [...advertisedSets.values()],
      chainConsistent: true,
      parameterAgreement: "mismatch",
      reason: "NO_APEX_NSEC3PARAM_MATCHES_OBSERVED_NSEC3_PARAMETERS"
    });
  }

  window.AbudiDNSSECNsec3ParamConsistency = Object.freeze({
    version: "1.1.0",
    maxRecords: MAX_RECORDS,
    evaluate
  });
})();
