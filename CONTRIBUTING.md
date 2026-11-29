# Contributing to Abudi Cyber Tools

Thank you for your interest in improving Abudi Cyber Tools. The project welcomes ideas and carefully reviewed contributions while keeping the official repository under maintainer control.

## Project governance

- The official repository is maintained by `@AbudiCyber`.
- Do not push directly to `main` or attempt to bypass repository protections.
- Changes enter the official project only through a pull request reviewed and explicitly accepted by the maintainer.
- Opening an issue or pull request does not grant permission to make changes to the official repository, and does not guarantee acceptance.
- The maintainer may request revisions or close proposals that do not meet the project's correctness, consistency, resilience, security, observability, and maintainability standards.

## Propose a feature before implementing it

For a new feature or architectural change, open an issue first. Do not begin substantial implementation for the official project until the maintainer has reviewed the proposal and invited or approved the work.

A useful proposal explains:

1. The problem and users affected.
2. The intended behavior and boundaries.
3. The proposed design and affected modules.
4. Security, privacy, performance, and compatibility implications.
5. Failure modes and observability.
6. Reproducible tests and acceptance criteria.

Wait for explicit maintainer feedback before treating the proposal as accepted. The maintainer may choose to implement an approved feature independently.

## Pull request requirements

- Keep each pull request focused on one coherent change.
- Link the approved proposal or issue.
- Explain the root cause for bug fixes and provide a minimal reproduction where practical.
- Add or update regression tests that measure the intended behavior, not merely the implementation shape.
- Run the relevant tests and report the exact commands and results. Do not claim CI success before GitHub Actions reports success for the exact commit.
- Document behavior changes, security implications, third-party data, and compatibility impact.
- Preserve existing copyright, license, attribution, and third-party notices.
- Never include credentials, tokens, personal data, or unrelated generated files.

## Review and acceptance

The maintainer is the final decision-maker for changes to the official repository. A pull request is not accepted until the maintainer explicitly approves and merges it. Passing CI is necessary evidence, but does not itself constitute approval.

## License for contributions

Unless a separate written agreement says otherwise, contributions intentionally submitted for inclusion in this project are submitted under the Apache License, Version 2.0, consistent with Section 5 of that license. Contributors retain their copyright; no copyright assignment or separate Contributor License Agreement is created by this policy. By submitting a contribution, you confirm that you have the right to submit it under these terms.

This contribution policy governs participation in the official repository. It does not prohibit independent forks or modifications that are otherwise permitted by the applicable open-source licenses. The Apache License does not grant permission to use project trademarks or imply endorsement.

## Security reports

Do not disclose exploitable vulnerabilities in public issues or pull requests. Follow the private reporting guidance in [SECURITY.md](SECURITY.md).

## Third-party materials

Third-party components and datasets may have different licenses. Review [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) and preserve all applicable notices. In particular, the Public Suffix List-derived data file remains under MPL-2.0; it is not relicensed under Apache-2.0 by this repository's project license.
