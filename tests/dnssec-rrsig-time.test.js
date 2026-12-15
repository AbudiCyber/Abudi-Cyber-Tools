"use strict";
const assert = require("node:assert/strict");
const { compareSerial32, parseDnssecTime, evaluateRrsigTime } = require("../dnssec-rrsig-time-v1-0.js");

assert.equal(compareSerial32(10, 10), "equal");
assert.equal(compareSerial32(11, 10), "greater");
assert.equal(compareSerial32(10, 11), "less");
assert.equal(compareSerial32(0, 0xFFFFFFFF), "greater");
assert.equal(compareSerial32(0xFFFFFFFF, 0), "less");
assert.equal(compareSerial32(0x80000000, 0), "undefined");
assert.throws(() => compareSerial32(-1, 0), /DNSSEC_SERIAL_VALUE_INVALID/);
assert.throws(() => compareSerial32(0, 0x100000000), /DNSSEC_SERIAL_VALUE_INVALID/);

assert.equal(parseDnssecTime("19700101000000", 0), 0);
assert.equal(parseDnssecTime("20000101000000", 946684800), 946684800);
assert.equal(parseDnssecTime("19691231235959", 1765843200), 0xFFFFFFFF);
assert.equal(parseDnssecTime("21060207062815", 2208988800), 0xFFFFFFFF);
assert.equal(parseDnssecTime("21060207062816", 2208988800), 0);
assert.throws(() => parseDnssecTime("20230229000000"), /DNSSEC_RRSIG_TIME_VALUE_INVALID/);
assert.throws(() => parseDnssecTime("20241301000000"), /DNSSEC_RRSIG_TIME_VALUE_INVALID/);
assert.throws(() => parseDnssecTime("2024010100000"), /DNSSEC_RRSIG_TIME_FORMAT_INVALID/);
assert.throws(() => parseDnssecTime("00000229000000"), /DNSSEC_RRSIG_TIME_VALUE_INVALID/);
assert.throws(() => parseDnssecTime("00010101000000", 1765843200), /DNSSEC_RRSIG_TIME_OUT_OF_RANGE/);
assert.throws(() => parseDnssecTime("21060207062816", 1765843200), /DNSSEC_RRSIG_TIME_OUT_OF_RANGE/);
assert.throws(() => parseDnssecTime("19691231235959", 0x80000000), /DNSSEC_RRSIG_TIME_OUT_OF_RANGE/);
assert.equal(parseDnssecTime("21060207062817", 0x100000001), 1,
  "absolute validator time is supported after the 32-bit rollover");
for (const invalidNow of [-1, 1.5, NaN, Infinity, Number.MAX_SAFE_INTEGER + 1]) {
  assert.throws(() => parseDnssecTime("19700101000000", invalidNow), /DNSSEC_VALIDATION_TIME_INVALID/);
}


assert.equal(evaluateRrsigTime({ inception: 16, expiration: 32, now: 16 }).status, "time-valid");
assert.equal(evaluateRrsigTime({ inception: 1, expiration: 16, now: 16 }).status, "time-valid", "expiration instant is inclusive");
assert.equal(evaluateRrsigTime({ inception: 1, expiration: 16, now: 17 }).status, "expired");
assert.equal(evaluateRrsigTime({ inception: 17, expiration: 32, now: 16 }).status, "not-yet-valid");
assert.equal(evaluateRrsigTime({ inception: 1, expiration: 15, now: 16 }).status, "expired");
assert.equal(evaluateRrsigTime({ inception: 0xFFFFFFF0, expiration: 0x20, now: 0x10 }).status, "time-valid");
assert.equal(evaluateRrsigTime({ inception: 0, expiration: 0x80000000, now: 1 }).status, "indeterminate");
assert.equal(evaluateRrsigTime({ inception: 20, expiration: 10, now: 15 }).status, "indeterminate");
const result = evaluateRrsigTime({ inception: 1, expiration: 20, now: 10 });
assert.equal(result.signatureCryptographicallyVerified, false);
assert.equal(result.trustChainValidated, false);
assert.equal(Object.isFrozen(result), true);
assert.throws(() => evaluateRrsigTime({ inception: -1, expiration: 20, now: 10 }), /DNSSEC_RRSIG_INCEPTION_INVALID/);
assert.throws(() => evaluateRrsigTime({ inception: 1, expiration: 20, now: 1.5 }), /DNSSEC_VALIDATION_TIME_INVALID/);
console.log("DNSSEC RRSIG time tests passed.");
