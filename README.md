# TrustMesh Auth

**Device-bound authentication research for Android — combining hardware-backed keys, biometric authorization, server-side Key Attestation, and risk-based signals.**

[![Verifier CI](https://github.com/alqayadhia123/TrustMesh-Auth/actions/workflows/attestation-verifier-ci.yml/badge.svg?branch=build/gradle-monorepo)](https://github.com/alqayadhia123/TrustMesh-Auth/actions/workflows/attestation-verifier-ci.yml)
[![Android CI](https://github.com/alqayadhia123/TrustMesh-Auth/actions/workflows/android-app-ci.yml/badge.svg?branch=integration/trustmesh-full-stack)](https://github.com/alqayadhia123/TrustMesh-Auth/actions/workflows/android-app-ci.yml)

> **Project status: active research prototype — not production-ready.**
> The verifier and its backend integration have passing CI evidence. The Android CI workflow is currently blocked by a missing CI debug keystore. Physical-device TEE/StrongBox acceptance has not yet been demonstrated in the published evidence.

## Why TrustMesh?

Passwords and one-time codes do not, by themselves, establish that an authentication request comes from a trustworthy device. TrustMesh explores a layered approach: create a device-bound cryptographic key, require strong biometric authorization for signing, obtain Android Key Attestation evidence, and verify that evidence on a trusted server before using it in an authentication decision.

The project is intended for security engineers, Android developers, backend engineers, and researchers who want to inspect and test this design—not as a claim that account takeover can be eliminated.

## What is in the repository?

| Component | Technology | Current evidence |
|---|---|---|
| Android client | Kotlin, Jetpack Compose, Android Keystore, BiometricPrompt | Source and unit/instrumentation tests exist; current CI build is blocked at Debug signing configuration |
| Attestation verifier | Kotlin/JVM, Google Android Key Attestation verifier | Gradle build and tests passed in CI |
| Backend integration | Python client calling the loopback-only Kotlin verifier | HTTP integration test passed in CI; negative/rejection path is covered |
| Risk-based authentication research | Python / machine-learning experiments | RBA unit-test workflow passed; research metrics must be interpreted within each dataset's limits |

Explore the code:
- [Android application](android-app/)
- [Kotlin attestation verifier](attestation-verifier/)
- [Python backend integration](backend/)
- [Architecture and trust boundaries](docs/ARCHITECTURE.md)
- [Device evidence plan](docs/DEVICE_ATTESTATION_EVIDENCE.md)

## Policy interface prototype

A hosted policy interface prototype is available at [TrustMesh Policies](https://swinging-trust-mesh-guard.base44.app/policies).

This is an externally hosted companion prototype supplied by the project owner. It is linked here for policy review and demonstration only; this repository does not currently establish that the hosted interface is connected to the TrustMesh backend, that its settings are enforced by the verifier, or that changes are persisted as production policy. The server-side verifier and backend remain the security enforcement boundary.

## How the verification flow is intended to work

1. The client requests a fresh, server-generated challenge.
2. Android Keystore creates a P-256 key with an attestation challenge.
3. The client requests a strong biometric and signs the challenge with the device-bound key.
4. The client submits the certificate chain and signed evidence to the backend.
5. The backend sends the certificate chain to the internal Kotlin verifier over loopback.
6. The verifier checks certificate trust/revocation, challenge, application identity, hardware security properties, boot state, key properties, and public-key consistency.
7. The backend uses the server-side result as one input to its authentication/risk policy.

The Android client must never be trusted to declare its own attestation as valid. A UI capability indicator is not proof of a hardware-backed key. See [Architecture](docs/ARCHITECTURE.md) for boundaries and known gaps.

## Verified engineering evidence

The following are specific CI results, not claims of production readiness:

- [Kotlin verifier + backend HTTP integration — successful CI run](https://github.com/alqayadhia123/TrustMesh-Auth/actions/runs/50134475694): Gradle build/tests, live Google revocation endpoint checks, Kotlin verifier startup, and Python-to-Kotlin HTTP integration all completed successfully.
- [RBA unit-test workflow — successful CI run](https://github.com/alqayadhia123/TrustMesh-Auth/actions/runs/50342537332).
- [Android CI — latest run failed](https://github.com/alqayadhia123/TrustMesh-Auth/actions/runs/50407159412): `:app:validateSigningDebug` could not find `android-app/debug.keystore`. This is an identified CI configuration issue, not a passing Android build.

**Not yet demonstrated:** successful Android CI build after signing fix; physical-device positive attestation accepted by the server; separate real TEE and StrongBox evidence; end-to-end production identity configuration; independent security assessment.

## Run the verifier tests

Requirements: JDK 21 and Gradle 8.10.

From the repository root:

```bash
gradle clean test build
```

The root Gradle build covers the Kotlin/JVM verifier. The Python backend has a separate test environment:

```bash
python -m pip install -e "backend[dev]"
pytest -q backend/tests
```

For Android-specific setup, signing requirements, and device-testing steps, see [android-app/README.md](android-app/README.md). The Android CI signing issue described above must be resolved before treating the current Android workflow as green.

## Where we need contributors

We are looking for practical, reviewable contributions—not vague endorsements.

- **Android / Gradle:** fix reproducible Debug signing in CI without committing private signing material; run unit and instrumentation tests.
- **Android security:** review Keystore key-generation parameters, biometric authorization, attestation parsing, and failure handling.
- **Device lab:** test on physical devices and submit sanitized TEE/StrongBox evidence with device model, Android version, build fingerprint where safe, and test procedure.
- **Backend:** review challenge lifecycle, verifier boundary, request validation, and replay protections.
- **ML / RBA:** audit feature timing and leakage, reproduce baselines, and document dataset limitations.
- **Privacy / QA:** review telemetry minimization, logging, negative tests, and reproducibility.

Start with [good first contribution ideas](docs/CONTRIBUTOR_TASKS.md), read [CONTRIBUTING.md](CONTRIBUTING.md), then open or comment on an issue.

## Project principles

- Server-side verification; never trust client-provided security claims.
- Fail closed when attestation or revocation verification is unavailable or malformed.
- Keep credentials, private keys, biometric data, and device identifiers out of telemetry.
- Separate test fixtures and simulated results from physical-device evidence.
- Publish reproducible results, limitations, and failed tests—not only successful screenshots.
- No production-readiness claim without end-to-end evidence and independent review.

## Current limitations

TrustMesh is an evolving research prototype. It is not a certified authentication product, a banking security guarantee, or a drop-in identity provider. RBA experiments are dataset-specific and do not establish production fraud-detection performance. Physical-device validation, broader threat modelling, deployment hardening, and external security review remain necessary.

## Join the work

If you work on Android security, Kotlin, Python backend systems, applied ML, or mobile QA, we would value a focused review or a small reproducible contribution.

**Repository:** https://github.com/alqayadhia123/TrustMesh-Auth  
**First step:** choose one task from [Contributor Tasks](docs/CONTRIBUTOR_TASKS.md), or open an issue with the device, environment, exact steps, expected result, and observed result.

Please be candid. Security review and constructive criticism are welcome.

---

**License:** No license has been selected in this repository yet. Until the owner adds an explicit license, do not assume that the source is available for unrestricted reuse, redistribution, or commercial use.
