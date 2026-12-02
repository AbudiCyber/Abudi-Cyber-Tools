# NSEC3PARAM & Parameter Consistency Engine

Status: active engineering unit; not approved for closure until repository-wide regression CI passes on the final commit and the unit audit is complete.

## Original milestone scope

This document records the agreed milestone from the project planning note:

- Verify NSEC3 parameter consistency.
- Check NSEC3PARAM at the DNS zone apex.
- Check NSEC3 records in the Authority section.
- Compare Hash Algorithm.
- Compare Iterations.
- Compare Salt.
- Validate Flags.
- Prevent conflicting or unassessable parameter evidence from being accepted as a valid structural proof candidate.

## Protocol constraints

- NSEC3PARAM belongs at the zone apex.
- NSEC3PARAM Flags must be zero; non-zero Flags records are ignored.
- NSEC3PARAM is authoritative-server configuration metadata, not DNSSEC validator input and not proof of authentication.
- Multiple apex NSEC3PARAM RRs may advertise multiple NSEC3 chains; additional advertised parameter sets alone are not a mismatch.
- NSEC3 Flags 0 and 1 are usable; values outside this set are ignored for NSEC3 proof analysis.
- NSEC3 records with differing parameter tuples in one response are not combined into one chain. Mixed evidence is treated conservatively as inconsistent.

## Evidence and decision boundary

The engine reports configuration consistency only. It never sets `cryptographicallyValidated` or `proofComplete` to true.

Structural NSEC3 analysis is allowed only when the observed chain matches a usable apex NSEC3PARAM tuple, or NSEC3PARAM was not observed, or all observed NSEC3PARAM records were ignored under RFC 5155.

Structural analysis is blocked for mismatched, misplaced, malformed, type-conflicted, or otherwise unassessable evidence. Blocked results must not include positive coverage or proof candidates.

## Absence semantics

An Authority section without NSEC3PARAM means only that the RR was not observed in this response. It does not establish zone-wide absence.

## Acceptance checks

1. Hash Algorithm, Iterations, and Salt comparison.
2. Correct NSEC3PARAM apex ownership.
3. Multiple advertised apex parameter sets.
4. NSEC3PARAM non-zero Flags handling.
5. NSEC3 Flags handling.
6. Missing, malformed, contradictory, and mislocated evidence.
7. Proof-analysis blocking on mismatched or unassessable metadata.
8. Clear report formatting.
9. Dedicated unit and integration regressions.
10. Full repository CI on the exact final commit.

RRSIG cryptographic validation, DNSKEY trust-chain validation, and DS delegation validation are outside this unit.
