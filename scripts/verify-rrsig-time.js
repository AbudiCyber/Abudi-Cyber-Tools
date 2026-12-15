"use strict";
const assert = require("node:assert/strict");
const t = require("../dnssec-rrsig-time-v1-0.js");
assert.equal(t.parseDnssecTime("19691231235959",1765843200), 0xFFFFFFFF);
assert.equal(t.parseDnssecTime("21060207062815",2208988800), 0xFFFFFFFF);
assert.equal(t.parseDnssecTime("21060207062816",2208988800), 0);
assert.equal(t.evaluateRrsigTime({inception:1,expiration:16,now:16}).status,"time-valid");
assert.equal(t.evaluateRrsigTime({inception:1,expiration:16,now:17}).status,"expired");
console.log("RRSIG epoch conversion smoke checks passed");

assert.throws(()=>t.parseDnssecTime("00010101000000",1765843200),/DNSSEC_RRSIG_TIME_OUT_OF_RANGE/);
