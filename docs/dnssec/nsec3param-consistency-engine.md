# NSEC3PARAM & Parameter Consistency Engine

Status: active engineering unit; closure requires repository-wide regression CI on the exact final commit and completion of the unit audit.

## Original milestone scope

- Verify NSEC3 parameter consistency.
- Check NSEC3PARAM at the DNS zone apex.
- Check NSEC3 records in the Authority section.
- Compare Hash Algorithm.
- Compare Iterations.
- Compare Salt.
- Validate Flags.
- Prevent conflicting or unassessable parameter evidence from being accepted as a valid structural proof candidate.

## Protocol constraints (RFC 5155)

- Section 4: the NSEC3PARAM owner name is the zone apex.
- Section 4.1.2: NSEC3PARAM Flags MUST be zero; records with non-zero Flags MUST be ignored.
- Section 3.1.2: the only defined NSEC3 flag is Opt-Out; all undefined bits MUST be zero.
- Section 7.1: the NSEC3 RR type itself MUST NOT appear in an NSEC3 Type Bit Maps field.
- Section 7.2: multiple NSEC3 RRs in one response MUST use the same hash algorithm, iterations, and salt; their Flags value MUST be zero or one.
- Section 8.2: a validator MAY treat a response as bogus when NSEC3 RRs for the same zone disagree on hash algorithm, iterations, or salt.
- Sections 4 and 7.1: multiple NSEC3PARAM RRs can advertise multiple valid NSEC3 chains. The authoritative server chooses one parameter set when selecting NSEC3 RRs to serve. The response's NSEC3 chain must match one usable apex parameter set.
- NSEC3PARAM is authoritative-server configuration metadata. It is not a cryptographic signature and does not authenticate a response.

## Operational policy guidance (RFC 9276 / BCP 236)

- Section 3.1 (Best Practice for Zone Publishers) says that, if NSEC3 is used, an iteration count of zero MUST be used.
- Section 3.1 also recommends not using an additional salt; the zero-length salt is represented as "-" in the presentation format.
- Section 3.2 concerns validating-resolver behavior and iteration limits; it is not the source of the zone-publisher salt recommendation.
- These recommendations concern zone parameter selection. They are distinct from wire-format parsing and response-consistency checks.
- This engine currently reports parameter consistency and structural candidates; it does not certify that a zone follows all operational policy recommendations.
- The NSEC3 hash engine's iteration ceiling is a local computational safety bound, not a recommended operating value.

## Evidence and decision boundary

The engine reports configuration consistency only. It never sets `cryptographicallyValidated` or `proofComplete` to true.

Structural NSEC3 analysis is allowed only when the observed chain matches a usable apex NSEC3PARAM tuple, when NSEC3PARAM was not observed in the response, or when all observed NSEC3PARAM records were ignored under RFC 5155.

Structural analysis is blocked for mismatched, misplaced, malformed, type-conflicted, or otherwise unassessable evidence. A blocked result must not include positive coverage or proof candidates.

## Absence semantics

An Authority section without NSEC3PARAM means only that the RR was not observed in that response. It does not establish zone-wide absence.

## Acceptance checks

1. Hash Algorithm, Iterations, and Salt comparison.
2. Correct NSEC3PARAM apex ownership.
3. Multiple advertised apex parameter sets, with matching against the observed chain.
4. NSEC3PARAM non-zero Flags handling.
5. NSEC3 undefined Flags-bit handling.
6. Missing, malformed, contradictory, and mislocated evidence.
7. Mixed NSEC3 parameter tuples in one response are rejected.
8. Proof-analysis blocking on mismatched or unassessable metadata.
9. Dedicated unit and integration regressions.
10. Full repository CI on the exact final commit.

RRSIG cryptographic validation, DNSKEY trust-chain validation, and DS delegation validation are outside this unit.
