// DNSSEC RRSIG time validation primitives.
// Implements RFC 1982 32-bit serial arithmetic; it does not verify signatures
// or establish DNSSEC authentication/trust.
(function (root, factory) {
  "use strict";
  const api = factory();
  if (typeof module === "object" && module.exports) module.exports = api;
  if (root) root.AbudiDnssecRrsigTime = api;
})(typeof globalThis !== "undefined" ? globalThis : this, function () {
  "use strict";
  const UINT32_MAX = 0xFFFFFFFF;
  const HALF_RANGE = 0x80000000;

  function assertSerial(value, code) {
    if (!Number.isInteger(value) || value < 0 || value > UINT32_MAX) throw new Error(code);
    return value;
  }

  // RFC 1982: comparisons exactly half the sequence space apart are undefined.
  function compareSerial32(left, right) {
    assertSerial(left, "DNSSEC_SERIAL_VALUE_INVALID");
    assertSerial(right, "DNSSEC_SERIAL_VALUE_INVALID");
    const difference = (left - right) >>> 0;
    if (difference === 0) return "equal";
    if (difference === HALF_RANGE) return "undefined";
    return difference < HALF_RANGE ? "greater" : "less";
  }

  function assertAbsoluteValidationTime(value) {
    if (!Number.isSafeInteger(value) || value < 0) {
      throw new Error("DNSSEC_VALIDATION_TIME_INVALID");
    }
    return value;
  }

  function parseDnssecTime(value, now = Math.floor(Date.now() / 1000)) {
    // Validator time is an absolute Unix timestamp, not a 32-bit wire serial.
    assertAbsoluteValidationTime(now);
    if (typeof value !== "string" || !/^\d{14}$/.test(value)) throw new Error("DNSSEC_RRSIG_TIME_FORMAT_INVALID");
    const year = Number(value.slice(0, 4));
    const month = Number(value.slice(4, 6));
    const day = Number(value.slice(6, 8));
    const hour = Number(value.slice(8, 10));
    const minute = Number(value.slice(10, 12));
    const second = Number(value.slice(12, 14));
    if (year < 1 || year > 9999 || month < 1 || month > 12 || day < 1 ||
        hour > 23 || minute > 59 || second > 59) {
      throw new Error("DNSSEC_RRSIG_TIME_VALUE_INVALID");
    }
    // Date.UTC treats years 0-99 specially. setUTCFullYear preserves the
    // four-digit RFC 4034 year, including years before the Unix epoch.
    const date = new Date(0);
    date.setUTCFullYear(year, month - 1, day);
    date.setUTCHours(hour, minute, second, 0);
    if (date.getUTCFullYear() !== year || date.getUTCMonth() !== month - 1 ||
        date.getUTCDate() !== day || date.getUTCHours() !== hour ||
        date.getUTCMinutes() !== minute || date.getUTCSeconds() !== second) {
      throw new Error("DNSSEC_RRSIG_TIME_VALUE_INVALID");
    }
    const seconds = Math.floor(date.getTime() / 1000);
    if (!Number.isSafeInteger(seconds)) throw new Error("DNSSEC_RRSIG_TIME_VALUE_INVALID");
    // RFC 4034 §3.1.5: a timestamp must be interpretable within half the
    // 32-bit serial space of the validator's current time. Reject dates whose
    // presentation year would otherwise alias to a misleading modulo value.
    if (Math.abs(seconds - now) >= HALF_RANGE) {
      throw new Error("DNSSEC_RRSIG_TIME_OUT_OF_RANGE");
    }
    return ((seconds % 0x100000000) + 0x100000000) % 0x100000000;
  }

  function evaluateRrsigTime({ inception, expiration, now }) {
    assertSerial(inception, "DNSSEC_RRSIG_INCEPTION_INVALID");
    assertSerial(expiration, "DNSSEC_RRSIG_EXPIRATION_INVALID");
    assertSerial(now, "DNSSEC_VALIDATION_TIME_INVALID");
    const nowVsInception = compareSerial32(now, inception);
    const nowVsExpiration = compareSerial32(now, expiration);
    const expirationVsInception = compareSerial32(expiration, inception);
    const base = { signatureCryptographicallyVerified: false, trustChainValidated: false };
    if (nowVsInception === "undefined" || nowVsExpiration === "undefined" ||
        expirationVsInception === "undefined") {
      return Object.freeze({ status: "indeterminate", reason: "DNSSEC_SERIAL_COMPARISON_UNDEFINED", ...base });
    }
    if (expirationVsInception === "less") {
      return Object.freeze({ status: "indeterminate", reason: "DNSSEC_RRSIG_VALIDITY_INTERVAL_INVALID", ...base });
    }
    if (nowVsInception === "less") {
      return Object.freeze({ status: "not-yet-valid", reason: "DNSSEC_RRSIG_NOT_YET_VALID", ...base });
    }
    if (nowVsExpiration === "greater") {
      return Object.freeze({ status: "expired", reason: "DNSSEC_RRSIG_EXPIRED", ...base });
    }
    return Object.freeze({ status: "time-valid", reason: null, ...base });
  }

  return Object.freeze({ compareSerial32, parseDnssecTime, evaluateRrsigTime });
});
