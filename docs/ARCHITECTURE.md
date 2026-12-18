# TrustMesh Auth — Architecture and Trust Boundaries

## Purpose

TrustMesh explores device-bound Android authentication that combines Android Keystore keys, strong biometric authorization, Android Key Attestation, server-side verification, and risk-based authentication research.

This document describes the intended trust flow and the code currently present. It is not a claim that every integration path has passed end-to-end testing.

## Components

### 1. Android application — `android-app/`

Native Kotlin / Jetpack Compose client. The documented implementation includes:
- P-256 / secp256r1 key generation through Android Keystore.
- Attestation challenge configuration.
- Strong biometric authorization through BiometricPrompt and a signing CryptoObject.
- Certificate-chain and attestation-extension inspection.
- Client calls for challenge retrieval and evidence submission.
- Sanitized evidence export.

The app can report device capability, but capability detection alone does not prove that a key was generated in StrongBox or TEE. The observed attestation security level must come from server-validated certificate evidence.

### 2. Kotlin/JVM verifier — `attestation-verifier/`

Trusted server-side verifier. It uses Google's Android Key Attestation verification library and applies TrustMesh policy checks. The configured policy includes certificate trust and revocation, challenge matching, application identity, hardware-backed security level, verified boot/device lock, key origin and properties, biometric authorization, and public-key consistency.

The service is designed to bind to loopback and be called by the backend. Do not expose the internal verifier endpoint directly to the public internet.

### 3. Python backend integration — `backend/`

The Python integration client sends the certificate chain, expected challenge, and public key to the loopback Kotlin verifier. It treats the verifier as unavailable when the configured endpoint is not loopback HTTP, and fails closed on transport or response errors.

The current HTTP integration test demonstrates the backend calling the Kotlin process and handling a rejection response. It is not evidence of a successful physical-device enrollment.

### 4. Risk-based authentication research

The RBA research explores suspicious-login and account-takeover risk signals. Treat each dataset and experiment according to its provenance, sampling, target definition, temporal split, and feature availability. A model score is a risk signal, not proof of identity or fraud.

## Intended request flow

```mermaid
sequenceDiagram
    participant App as Android client
    participant API as Python backend
    participant V as Kotlin verifier
    participant Google as Google attestation status

    App->>API: Request fresh challenge
    API-->>App: Server-generated challenge
    App->>App: Generate Keystore key + attestation
    App->>App: Strong biometric authorizes signature
    App->>API: Submit chain + challenge + public key
    API->>V: Internal loopback verification request
    V->>Google: Check certificate revocation status
    Google-->>V: Revocation status
    V-->>API: Verified / rejected + reason
    API-->>App: Authentication decision
```

The sequence is a design-level view. Actual deployment topology, challenge persistence, and API authentication must be verified against the current backend implementation before production use.

## Trust boundaries and non-negotiable rules

- The Android client is untrusted for security verdicts; it may transport evidence but cannot decide that its own attestation is valid.
- Challenges must be server-generated, unpredictable, short-lived, bound to the intended operation, and single-use. Replay prevention must be enforced server-side.
- The internal verifier must not be publicly exposed or callable without a trusted backend boundary.
- Private keys and signing secrets must remain outside source control and telemetry.
- Revocation, parsing, malformed input, and verifier availability failures must not silently become successful verification.
- Hardware capability flags are not hardware attestation evidence.
- TEE and StrongBox results must be reported separately and backed by physical-device certificate chains.

## Evidence status

| Area | Evidence currently available | Still required |
|---|---|---|
| Kotlin verifier | Successful Gradle build/test CI and live revocation checks | Independent security review and broader negative-case review |
| Python → Kotlin HTTP | CI integration test passed on rejection path | Positive physical-device request through full deployed API |
| Android client | Source and tests present | Fix current CI Debug signing issue; green Android CI |
| TEE / StrongBox | Policy and test scaffolding exist | Separate positive chains generated on real devices and accepted server-side |
| RBA | Unit-test workflow passed | Reproducible evaluation with leakage audit and external benchmark comparison |

## Known integration issue

The current Android CI workflow failed at `:app:validateSigningDebug` because `android-app/debug.keystore` was absent on the runner. This must be fixed with a reproducible, non-secret Debug signing setup. Do not commit a personal or production keystore to resolve it.

## Further reading

- [Android application setup and device test procedure](../android-app/README.md)
- [Kotlin verifier details and CI evidence](../attestation-verifier/README.md)
- [Physical device evidence plan](DEVICE_ATTESTATION_EVIDENCE.md)
- [Contributor task list](CONTRIBUTOR_TASKS.md)
