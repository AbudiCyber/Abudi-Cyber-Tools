# DNSSEC RRset Canonicalization Contract

Status: active engineering unit. This document defines the current supported subset; it does not claim full DNSSEC validation.

## Implemented scope

The current canonicalization engine supports:

- ASCII DNS owner-name normalization to lowercase absolute form.
- Uncompressed owner-name wire encoding with the terminal root octet.
- A-record RDATA encoding from strict dotted-decimal IPv4 text.
- Canonical A resource-record serialization.
- A-only RRset consistency checks, canonical RDATA ordering, and duplicate-RDATA rejection.
- Explicit class and original-TTL validation.

Other RDATA types, including AAAA, are not canonicalized by this engine. RRSIG signed-data assembly, cryptographic verification, DNSKEY trust-chain validation, and authenticated proof validation are not implemented.

## TTL provenance contract

Two different TTL values must never be conflated:

1. `record.ttl` in parsed DNS response records is the resolver-observed TTL from the response's RR entry. It may already be lower than the authoritative-zone TTL because a caching resolver decrements cached TTLs.
2. `rrsigTypeCovered.originalTTL` is the integer parsed from the fourth field of the RRSIG RDATA. It is the Original TTL of the covered RRset as it appeared in the authoritative zone.

The Original TTL is constrained to the RFC 2181 TTL range: inclusive 0 through 2^31-1. It is parsed as an unsigned decimal integer and retained as a distinct property. It is never derived from `record.ttl`, the RRSIG RR's response TTL, or a fallback value.

Canonical RR serialization receives an explicit `originalTTL` property and writes that value into the canonical RR TTL field. The serializer does not read a generic `ttl` property. A caller that cannot identify one unambiguous covering RRSIG Original TTL must not canonicalize the RRset. Conflicting Original TTL values for the same owner and Type Covered are rejected in both Answer and Authority sections.

Resolver-observed TTLs are preserved independently for covered RRsets and each RRSIG record. The parser does not require received RRSIG TTLs to equal the received covered-RRset TTL, nor does it require separate RRSIG records to have equal received TTLs. A validating resolver applies the RFC 4035 §5.3.3 TTL cap using the received RRset TTL, received RRSIG TTL, Original TTL, and signature-expiration bound. This project does not perform that validation step. Canonical serialization still uses only the unambiguous RRSIG Original TTL; received TTLs never replace it.

## Supported owner-name presentation profile

The owner-name normalizer accepts a deliberate ASCII presentation subset, not every DNS wire name or every master-file presentation form.

- Input may be a relative-looking name or have one terminal root dot; output is lowercase and absolute.
- The root name `.` is supported.
- Labels are 1–63 ASCII characters. Ordinary labels must match `[A-Za-z0-9_](?:[A-Za-z0-9_-]*[A-Za-z0-9_])?`.
- A complete `*` label is accepted as a literal wildcard label.
- Underscore labels are accepted for DNS service labels.
- The presentation name is limited to 253 characters excluding the optional terminal root dot; the encoded wire name is limited to 255 octets.
- ASCII A-label-shaped text is treated as ordinary ASCII label content. The engine does not perform IDNA conversion, Punycode validation, or Unicode normalization.
- Non-ASCII input, backslash escapes (including decimal `\DDD` presentation escapes), whitespace/control characters, slash syntax, empty labels, and unsupported label characters are rejected.

DNS wire labels can represent arbitrary octets, and DNS master-file presentation syntax can escape them. This engine intentionally does not attempt to parse those representations. It fails closed rather than guessing how escaped or non-ASCII input should map to wire octets.

## Cross-engine root-name compatibility

The current exported DNSSEC name APIs do not have identical empty-string behavior:

- RRset `canonicalWireName("")` rejects the empty string.
- DS `canonicalWireName("")` rejects the empty string.
- NSEC `compareCanonicalNames("", ".")` accepts the empty string as an alias for the root name.
- NSEC3 `canonicalWireName("")` accepts the empty string as an alias for the root name.
- The explicit root presentation name `.` is accepted by all four APIs.

This is the observed compatibility contract of the current implementations, not a claim that an empty string is a valid DNS presentation name. Resolver-facing names should use the explicit root form `.`. The shared name-canonicalization regression test pins the existing API distinction. Do not harmonize these APIs by changing runtime behavior until all call sites and downstream consumers have been audited.

## Evidence and acceptance boundaries

A successful canonicalization result proves only that the input satisfied this engine's documented A-record subset and was serialized using the supplied Original TTL. It does not prove that the resolver response is authentic, that an RRSIG is cryptographically valid, or that a DNSSEC chain of trust is established.

Acceptance requires fixed wire-octet vectors, positive and negative owner-name profile tests, distinct resolver-TTL versus Original-TTL integration coverage, conflicting Original TTL rejection, A-RDATA boundary tests, RRset ordering/duplicate tests, and repository-wide CI on the exact final commit.

## Standards references

- RFC 4034 §§3.1.4, 6.2, and 6.3: RRSIG Original TTL, canonical RR form, and RRset ordering.
- RFC 4035 §§2.2, 5.3.2, and 5.3.3: authoritative-zone RRSIG constraints, reconstruction of signed data, and the post-validation minimum-TTL cap.
- RFC 2181 §8: TTL values are unsigned and range from 0 through 2^31-1.
- RFC 1035 §§2.3.4 and 5.1: DNS label octets and master-file presentation syntax.


## Application integration contract

The browser application loads `dnssec-rrset-canonicalization-v1-0.js` through the versioned Bootstrap module list after DNS Intelligence is loaded. The Runtime Contracts module requires the canonicalizer API before application startup can pass validation. Browser Smoke verifies module load order, required API availability, a negative missing-module contract, and parser-to-canonicalizer interoperability with distinct resolver-observed RRSIG TTLs.

This integration coverage proves module availability and interoperability for the tested parsed-response shape. It does not mean ordinary DNS lookup output is automatically rewritten to canonical records, does not establish authenticated DNS data, and does not perform RRSIG cryptographic verification or trust-chain validation.
