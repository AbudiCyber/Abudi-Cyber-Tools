"use strict";
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const { webcrypto } = require("node:crypto");
const source = fs.readFileSync(path.join(__dirname, "..", "domain-dnssec-ds-dnskey-matching-v1-9.js"), "utf8");
const window = { crypto: webcrypto };
vm.runInNewContext(source, { window, Object, Array, Number, String, Set, Uint8Array, Error, RegExp, Promise });
const engine = window.AbudiDNSSECDsDnskeyMatching;
const owner = "dskey.example.com.";
const publicKey = "AQOeiiR0GOMYkDshWoSKz9XzfwJr1AYtsmx3TGkJaNXVbfi/2pHm822aJ5iI9BMzNXxeYCmZDRD99WYwYqUSdjMmmAphXdvxegXd/M5+X7OrzKBaMbCVdFLUUh6DhweJBjEVv5f2wwjM9XzcnOf+EPbtG9DMBmADjFDc2w/rljwvFw==";
const keyBytes = Buffer.from(publicKey,"base64");
const ds = { name: owner, type: "DS", data: "60485 5 1 2BB183AF5F22588179A53B0A98631FAD1A292118" };
const key = { name: owner, type: "DNSKEY", data: "256 3 5 " + publicKey };
(async () => {
  assert.equal(engine.version, "1.0.0");
  assert.deepEqual(Array.from(engine.canonicalWireName("DSKEY.Example.COM.")), [5,100,115,107,101,121,7,101,120,97,109,112,108,101,3,99,111,109,0]);
  const idnaWireName = [13,120,110,45,45,98,99,104,101,114,45,107,118,97,3,99,111,109,0];
  assert.deepEqual(Array.from(engine.canonicalWireName("XN--BCHER-KVA.COM.")), idnaWireName);
  assert.deepEqual(Array.from(engine.canonicalWireName("xn--bcher-kva.com")), idnaWireName);
  assert.throws(
    () => engine.canonicalWireName("bücher.com."),
    error => error.message === "DNSSEC_OWNER_NAME_INVALID"
  );
  assert.equal(engine.calculateKeyTag(key), 60485);
  const spacedDs = await engine.evaluate([{...ds,data:"60485 5 1 2BB183AF5F225881 79A53B0A98631FAD 1A292118"}],[key]);
  assert.equal(spacedDs.status,"matched");
  const spacedKey = {...key,data:"256 3 5 "+publicKey.slice(0,40)+" "+publicKey.slice(40)};
  const spacedKeyMatch = await engine.evaluate([ds],[spacedKey]);
  assert.equal(spacedKeyMatch.status,"matched");
  const match = await engine.evaluate([ds], [key]);
  assert.equal(match.status, "matched");
  assert.equal(match.dsDigestVerified, true);
  assert.equal(match.matchedPairs[0].keyTag, 60485);

  // DS/DNSKEY type names and numeric RR codes must identify the same type.
  const conflictingDsType = await engine.evaluate(
    [{ ...ds, typeCode: 43, type: "DNSKEY" }],
    [key]
  );
  assert.equal(conflictingDsType.status, "invalid-evidence");
  assert.equal(conflictingDsType.reason, "DNSSEC_DS_RECORD_INVALID");

  const conflictingDnskeyType = await engine.evaluate(
    [ds],
    [{ ...key, typeCode: 48, type: "DS" }]
  );
  assert.equal(conflictingDnskeyType.status, "invalid-evidence");
  assert.equal(conflictingDnskeyType.reason, "DNSSEC_DNSKEY_RECORD_INVALID");

  // A numeric-only RR identity is a supported input form.
  const numericOnlyDs = await engine.evaluate(
    [{ ...ds, type: undefined, typeCode: 43 }],
    [key]
  );
  assert.equal(numericOnlyDs.status, "matched");

  const numericOnlyDnskey = await engine.evaluate(
    [ds],
    [{ ...key, type: undefined, typeCode: 48 }]
  );
  assert.equal(numericOnlyDnskey.status, "matched");
  assert.equal(match.matchedPairs[0].revokeFlagSet, false);
  assert.equal(match.matchedPairs[0].sepFlagSet, false);

  // Independent RFC 4509 SHA-256 DS vector for dskey.example.com.
  const sha256Ds = {
    ...ds,
    data:"60485 5 2 D4B7D520E7BB5F0F67674A0CCEB1E3E0614B93C4F9E99B8383F6A1E4469DA50A"
  };
  const sha256Match = await engine.evaluate([sha256Ds],[key]);
  assert.equal(sha256Match.status,"matched");
  assert.equal(sha256Match.dsDigestVerified,true);
  assert.equal(sha256Match.matchedPairs[0].digestType,2);
  assert.equal(sha256Match.matchedPairs[0].digestAlgorithm,"SHA-256");

  // SHA-384 DS vector independently calculated over the same canonical owner
  // wire name and DNSKEY RDATA; RFC 6605 defines type 4 and a 48-octet digest.
  const sha384Ds = {
    ...ds,
    data:"60485 5 4 AB64DBEBE13C0B6BAE558B78CCAB93B836F8ADA4CBED2D4484A8715A819DE7B9E846315E70EA5D884B377394BDAF16A3"
  };
  const sha384Match = await engine.evaluate([sha384Ds],[key]);
  assert.equal(sha384Match.status,"matched");
  assert.equal(sha384Match.dsDigestVerified,true);
  assert.equal(sha384Match.matchedPairs[0].digestType,4);
  assert.equal(sha384Match.matchedPairs[0].digestAlgorithm,"SHA-384");

  const sha256Mismatch = await engine.evaluate(
    [{...sha256Ds,data:sha256Ds.data.replace("D4B7","D4B6")}],[key]
  );
  assert.equal(sha256Mismatch.status,"digest-mismatch");
  assert.equal(sha256Mismatch.dsDigestVerified,false);

  // RFC 4509 Section 6.1: SHA-1 must not be used as a fallback when a
  // SHA-256 DS exists for the same owner/key-tag/DNSKEY-algorithm identity.
  const mixedDigestMatch = await engine.evaluate([ds,sha256Ds],[key]);
  assert.equal(mixedDigestMatch.status,"matched");
  assert.equal(mixedDigestMatch.matchedPairs.length,1);
  assert.equal(mixedDigestMatch.matchedPairs[0].digestType,2);
  assert.equal(mixedDigestMatch.digestChecks,1);
  assert.equal(mixedDigestMatch.ignoredSha1CandidateCount,1);

  // A valid SHA-1 must not conceal a broken stronger SHA-256 DS.
  const mixedDigestDowngrade = await engine.evaluate([
    ds,{...sha256Ds,data:sha256Ds.data.replace("D4B7","D4B6")}
  ],[key]);
  assert.equal(mixedDigestDowngrade.status,"digest-mismatch");
  assert.equal(mixedDigestDowngrade.dsDigestVerified,false);
  assert.equal(mixedDigestDowngrade.digestChecks,1);
  assert.equal(mixedDigestDowngrade.ignoredSha1CandidateCount,1);
  assert.equal(mixedDigestDowngrade.reason,"SHA1_DS_IGNORED_WHEN_SHA256_PRESENT");

  // A SHA-256 DS for a different key tag is a different identity and must
  // not suppress this key's valid SHA-1 DS.
  const unrelatedSha256 = {...sha256Ds,data:"60486 5 2 "+sha256Ds.data.split(" ").slice(3).join(" ")};
  const unrelatedDigestResult = await engine.evaluate([ds,unrelatedSha256],[key]);
  assert.equal(unrelatedDigestResult.status,"matched");
  assert.equal(unrelatedDigestResult.matchedPairs[0].digestType,1);
  assert.equal(unrelatedDigestResult.ignoredSha1CandidateCount,0);
  const sepKey = {...key,data:"257 3 5 "+publicKey};
  const sepTag = engine.calculateKeyTag(sepKey);
  const sepBytes = Buffer.concat([Buffer.from([1,1,3,5]),Buffer.from(publicKey,"base64")]);
  const sepDigest = Buffer.from(await webcrypto.subtle.digest("SHA-1",Buffer.concat([Buffer.from(engine.canonicalWireName(owner)),sepBytes]))).toString("hex").toUpperCase();
  const sepResult = await engine.evaluate([{...ds,data:sepTag+" 5 1 "+sepDigest}],[sepKey]);
  assert.equal(sepResult.status,"matched");
  assert.equal(sepResult.matchedPairs[0].sepFlagSet,true);
  assert.equal(sepResult.matchedPairs[0].revokeFlagSet,false);
  const revokedKey = {...key,data:"384 3 5 "+publicKey};
  const revokedTag = engine.calculateKeyTag(revokedKey);
  const revokedBytes = Buffer.concat([Buffer.from([1,128,3,5]),Buffer.from(publicKey,"base64")]);
  const revokedDigest = Buffer.from(await webcrypto.subtle.digest("SHA-1",Buffer.concat([Buffer.from(engine.canonicalWireName(owner)),revokedBytes]))).toString("hex").toUpperCase();
  const revokedResult = await engine.evaluate([{...ds,data:revokedTag+" 5 1 "+revokedDigest}],[revokedKey]);
  assert.equal(revokedResult.status,"matched");
  assert.equal(revokedResult.matchedPairs[0].revokeFlagSet,true);
  assert.equal(revokedResult.matchedPairs[0].sepFlagSet,false);
  // RFC 5011: REVOKE changes the DNSKEY fingerprint; the pre-revocation DS
  // must not be treated as matching the same key after the flag is set.
  assert.equal((await engine.evaluate([ds],[revokedKey])).status,"no-candidate");

  // RFC 4034: SEP alone cannot make a non-Zone-Key eligible for DS use.
  const sepOnlyKey = {...key,data:"1 3 5 "+publicKey};
  const sepOnlyTag = engine.calculateKeyTag(sepOnlyKey);
  const sepOnlyRdata = Buffer.concat([Buffer.from([0,1,3,5]),keyBytes]);
  const sepOnlyDigest = Buffer.from(await webcrypto.subtle.digest(
    "SHA-1",Buffer.concat([Buffer.from(engine.canonicalWireName(owner)),sepOnlyRdata])
  )).toString("hex").toUpperCase();
  const sepOnlyResult = await engine.evaluate(
    [{...ds,data:sepOnlyTag+" 5 1 "+sepOnlyDigest}],[sepOnlyKey]
  );
  assert.equal(sepOnlyResult.status,"dnskey-not-zone-key");
  assert.equal(sepOnlyResult.rejectedNonZoneKeyCount,1);

  // RFC 4034 says reserved flag bits are ignored on receipt. The actual
  // flags remain in DNSKEY RDATA and therefore in the DS digest input.
  const reservedFlagKey = {...key,data:"258 3 5 "+publicKey};
  const reservedFlagTag = engine.calculateKeyTag(reservedFlagKey);
  const reservedFlagRdata = Buffer.concat([Buffer.from([1,2,3,5]),keyBytes]);
  const reservedFlagDigest = Buffer.from(await webcrypto.subtle.digest(
    "SHA-1",Buffer.concat([Buffer.from(engine.canonicalWireName(owner)),reservedFlagRdata])
  )).toString("hex").toUpperCase();
  const reservedFlagResult = await engine.evaluate(
    [{...ds,data:reservedFlagTag+" 5 1 "+reservedFlagDigest}],[reservedFlagKey]
  );
  assert.equal(reservedFlagResult.status,"matched");
  assert.equal(reservedFlagResult.matchedPairs[0].zoneKey,true);
  assert.equal(reservedFlagResult.matchedPairs[0].sepFlagSet,false);

  // All reserved DNSKEY flag bits may be set in received data: RFC 4034
  // requires validators to ignore them for flag interpretation, while the
  // original 16-bit flags remain part of DNSKEY RDATA and therefore its DS.
  const allReservedFlagsKey = {...key,data:"65407 3 5 "+publicKey}; // 0xFF7F
  const allReservedFlagsTag = engine.calculateKeyTag(allReservedFlagsKey);
  const allReservedFlagsRdata = Buffer.concat([Buffer.from([0xFF,0x7F,3,5]),keyBytes]);
  const allReservedFlagsDigest = Buffer.from(await webcrypto.subtle.digest(
    "SHA-1",Buffer.concat([Buffer.from(engine.canonicalWireName(owner)),allReservedFlagsRdata])
  )).toString("hex").toUpperCase();
  const allReservedFlagsResult = await engine.evaluate(
    [{...ds,data:allReservedFlagsTag+" 5 1 "+allReservedFlagsDigest}],
    [allReservedFlagsKey]
  );
  assert.equal(allReservedFlagsResult.status,"matched");
  assert.equal(allReservedFlagsResult.matchedPairs[0].zoneKey,true);
  assert.equal(allReservedFlagsResult.matchedPairs[0].sepFlagSet,true);
  assert.equal(allReservedFlagsResult.matchedPairs[0].revokeFlagSet,false);

  // RFC 4034 Appendix B.1 extended RSA exponent-length encoding (>255 octets).
  const longExponent = Buffer.concat([Buffer.from([0,1,0]),Buffer.alloc(256,1)]);
  const longModulus = Buffer.from([0x11,0x22,0x33,0x44,0x55]);
  const extendedRsaPublicKey = Buffer.concat([longExponent,longModulus]).toString("base64");
  const extendedRsaKey = {...key,data:"256 3 1 "+extendedRsaPublicKey};
  assert.equal(engine.calculateKeyTag(extendedRsaKey),0x3344);
  const shortExtendedExponent = Buffer.concat([Buffer.from([0,0,3]),Buffer.from([1,0,1]),longModulus]);
  const invalidExtendedExponentKey = {...key,data:"256 3 1 "+shortExtendedExponent.toString("base64")};
  assert.throws(
    () => engine.calculateKeyTag(invalidExtendedExponentKey),
    error => error.message === "DNSSEC_DNSKEY_RSA_PUBLIC_KEY_INVALID"
  );
  assert.equal(match.trustEstablished, false);
  assert.equal(match.rrsigValidated, false);
  assert.equal(match.proofComplete, false);
  assert.equal(match.trustAnchorManagement, "not-performed");
  assert.equal(match.revocationAssessment, "not-performed");
  assert.equal(revokedResult.trustAnchorManagement, "not-performed");
  assert.equal(revokedResult.revocationAssessment, "not-performed");
  assert.equal((await engine.evaluate([{...ds,name:"DSKEY.EXAMPLE.COM."}],[key])).status,"matched");
  const mismatch = await engine.evaluate([{...ds,data:"60485 5 1 3BB183AF5F22588179A53B0A98631FAD1A292118"}],[key]);
  assert.equal(mismatch.status,"digest-mismatch");
  assert.equal((await engine.evaluate([ds],[{...key,name:"other.example.com."}])).status,"no-candidate");
  assert.equal((await engine.evaluate([{...ds,data:"60485 5 3 "+"A".repeat(64)}],[key])).status,"unsupported-digest");
  const gostMalformed = await engine.evaluate([{...ds,data:"60485 5 5 "+"A".repeat(40)}],[key]);
  assert.equal(gostMalformed.status,"invalid-evidence");
  assert.equal(gostMalformed.reason,"DNSSEC_DS_DIGEST_LENGTH_INVALID");
  const gostUnsupported = await engine.evaluate([{...ds,data:"60485 5 5 "+"A".repeat(64)}],[key]);
  assert.equal(gostUnsupported.status,"unsupported-digest");
  const sm3Malformed = await engine.evaluate([{...ds,data:"60485 5 6 "+"A".repeat(96)}],[key]);
  assert.equal(sm3Malformed.status,"invalid-evidence");
  assert.equal(sm3Malformed.reason,"DNSSEC_DS_DIGEST_LENGTH_INVALID");
  const sm3Unsupported = await engine.evaluate([{...ds,data:"60485 5 6 "+"A".repeat(64)}],[key]);
  assert.equal(sm3Unsupported.status,"unsupported-digest");
  const badProtocol = await engine.evaluate([ds],[{...key,data:"256 2 5 "+publicKey}]);
  assert.equal(badProtocol.status,"invalid-evidence");
  assert.equal(badProtocol.reason,"DNSSEC_DNSKEY_PROTOCOL_INVALID");
  const badLength = await engine.evaluate([{...ds,data:"60485 5 1 AABB"}],[key]);
  assert.equal(badLength.status,"invalid-evidence");
  assert.equal(badLength.reason,"DNSSEC_DS_DIGEST_LENGTH_INVALID");
  const nonZone = {...key,data:"0 3 5 "+publicKey};
  const tag = engine.calculateKeyTag(nonZone);
  const rdata = Buffer.concat([Buffer.from([0,0,3,5]),keyBytes]);
  const input = Buffer.concat([Buffer.from(engine.canonicalWireName(owner)),rdata]);
  const digest = Buffer.from(await webcrypto.subtle.digest("SHA-1",input)).toString("hex").toUpperCase();
  const rejected = await engine.evaluate([{...ds,data:tag+" 5 1 "+digest}],[nonZone]);
  assert.equal(rejected.status,"dnskey-not-zone-key");
  assert.equal(rejected.rejectedNonZoneKeyCount,1);
  const changed = Buffer.from(keyBytes); changed[5]++; changed[7]--;
  const collisionKey = {...key,data:"256 3 5 "+changed.toString("base64")};
  assert.equal(engine.calculateKeyTag(collisionKey),60485);
  const collision = await engine.evaluate([ds],[collisionKey,key]);
  assert.equal(collision.status,"matched");
  assert.equal(collision.candidateCount,2);
  assert.equal(collision.digestChecks,2);
  assert.equal(collision.matchedPairs.length,1);
  assert.equal((await engine.evaluate([], [key])).status,"insufficient-evidence");
  assert.equal(engine.maxRdataTextLength, 2048);
  const oversizedDs = await engine.evaluate([{...ds,data:"A".repeat(2049)}],[key]);
  assert.equal(oversizedDs.status,"invalid-evidence");
  assert.equal(oversizedDs.reason,"DNSSEC_DS_RDATA_TOO_LARGE");
  const oversizedDnskey = await engine.evaluate([ds],[{...key,data:"A".repeat(2049)}]);
  assert.equal(oversizedDnskey.status,"invalid-evidence");
  assert.equal(oversizedDnskey.reason,"DNSSEC_DNSKEY_RDATA_TOO_LARGE");
  await assert.rejects(engine.evaluate({},[key]),e=>e.message==="DNSSEC_DS_DNSKEY_RECORDS_INVALID");
  await assert.rejects(engine.evaluate(Array(129).fill(ds),[key]),e=>e.message==="DNSSEC_DS_DNSKEY_RECORDS_INVALID");
  // Algorithm 1 has a legacy RFC-defined Key Tag calculation even though
  // IANA prohibits using RSAMD5 for DNSSEC validation.
  const rsaPublicKey = Buffer.from([3,1,0,1,0x11,0x22,0x33,0x44,0x55]).toString("base64");
  const rsaMd5Key = {...key,data:"256 3 1 "+rsaPublicKey};
  assert.equal(engine.calculateKeyTag(rsaMd5Key),0x3344);
  const rsaMd5Ds = {...ds,data:"13124 1 1 "+"A".repeat(40)};
  const rsaMd5Evaluation = await engine.evaluate([rsaMd5Ds],[rsaMd5Key]);
  assert.equal(rsaMd5Evaluation.status,"unsupported-dnskey-algorithm");
  assert.equal(rsaMd5Evaluation.trustEstablished,false);
  const malformedRsaKey = {...key,data:"256 3 1 "+Buffer.from([0,1,2]).toString("base64")};
  const malformedRsaEvaluation = await engine.evaluate([rsaMd5Ds],[malformedRsaKey]);
  assert.equal(malformedRsaEvaluation.status,"invalid-evidence");
  assert.equal(malformedRsaEvaluation.reason,"DNSSEC_DNSKEY_RSA_PUBLIC_KEY_INVALID");
  await assert.rejects(
    Promise.resolve().then(()=>engine.calculateKeyTag(malformedRsaKey)),
    e=>e.message==="DNSSEC_DNSKEY_RSA_PUBLIC_KEY_INVALID"
  );
  console.log("DNSSEC DS/DNSKEY matching tests: PASS");
})().catch(error=>{console.error(error);process.exitCode=1;});
