# Contributing to TrustMesh Auth

Thank you for considering a contribution. TrustMesh is an active research prototype; precise evidence and small, reviewable changes are more valuable than broad claims.

## Before starting

1. Read the root [README](README.md), [Architecture](docs/ARCHITECTURE.md), and [Security Policy](SECURITY.md).
2. Check open issues and existing branches to avoid duplicate work.
3. For substantial changes, open an issue first and agree on scope.
4. Do not assume the repository has an open-source license. No license has been selected yet.

## Contribution workflow

1. Fork the repository or create a focused branch.
2. Keep changes small and scoped to one concern.
3. Add or update tests for behavior changes.
4. Run the relevant checks locally and include the exact commands and results.
5. Open a pull request describing the problem, design choice, test evidence, limitations, and any security/privacy impact.
6. Never merge your own change into the default branch without maintainer review.

## Evidence standard

When reporting a result, identify:
- Commit SHA and branch.
- Exact command or workflow run.
- Runtime/device model and Android version when relevant.
- Test count and pass/fail result.
- Whether the result is a unit test, emulator test, or physical-device test.
- Sanitized logs and reproducibility steps.

Do not describe a fixture, emulator result, feature flag, or capability check as proof of physical TEE/StrongBox attestation.

## Security and privacy

- Never commit API keys, tokens, passwords, signing keystores, private keys, certificates containing private material, or production secrets.
- Never add biometric templates, raw biometric data, device serial numbers, or unnecessary personal identifiers to logs or telemetry.
- Do not weaken certificate validation, revocation checks, challenge validation, or fail-closed behavior to make tests pass.
- Use synthetic test data unless a dataset's license and provenance have been checked.

## Useful contribution areas

See [docs/CONTRIBUTOR_TASKS.md](docs/CONTRIBUTOR_TASKS.md) for scoped tasks. Android CI currently has a documented Debug signing issue; check the latest Actions result before starting work on it.

## Pull request checklist

- [ ] Scope is focused and linked to an issue where appropriate.
- [ ] Tests were added or updated.
- [ ] Relevant test commands and outcomes are included.
- [ ] No secrets or sensitive user/device data were added.
- [ ] Security assumptions and failure modes are documented.
- [ ] Documentation reflects the actual implementation.
- [ ] No production-readiness or hardware-attestation claim exceeds the evidence.
