# Security Policy

## Project status

TrustMesh Auth is an evolving research prototype, not a production-certified authentication service. Do not rely on it as the sole control protecting real accounts, financial transactions, or sensitive systems.

## Reporting a vulnerability

Please do not publish exploitable vulnerability details, credentials, personal data, or working attack instructions in a public issue.

If GitHub Private Vulnerability Reporting is enabled for this repository, use the repository's **Security → Advisories → Report a vulnerability** flow.

If private reporting is unavailable, contact the repository maintainer through the contact options on the maintainer's GitHub profile and ask for a private disclosure channel. Share only the minimum information needed to reproduce the issue.

Please include:
- Affected commit SHA / branch.
- Component and environment.
- Security impact and preconditions.
- Minimal reproduction steps or a proof of concept that does not expose real data.
- Suggested mitigation, if known.

Do not include live tokens, passwords, private keys, production certificates with private material, or real user/device identifiers.

## Scope

Security-relevant areas include Android Keystore and biometric authorization, Key Attestation parsing and policy, certificate-chain and revocation handling, challenge generation and replay prevention, backend/verifier trust boundaries, API authentication, telemetry/logging, and RBA feature leakage.

## Response expectations

This is a volunteer research project. A response or remediation timeline is not guaranteed. Reports will be reviewed as resources permit. Please allow maintainers time to investigate before public disclosure.

## Safe testing

Only test systems and devices you own or have explicit permission to assess. Use synthetic accounts and data. Do not conduct denial-of-service, credential-stuffing, or destructive tests against public infrastructure.
