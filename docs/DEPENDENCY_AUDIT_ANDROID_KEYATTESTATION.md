# Dependency Audit: Android Key Attestation Verifier

- Audit date: 2026-12-17
- Dependency: com.android.keyattestation:keyattestation:0.4
- Upstream: https://github.com/android/keyattestation
- License: Apache-2.0
- Test fixture source commit: be5bf3033a1403813ddb82ff25ba49a32dac8eb1

## Dependency decision

Keep the exact 0.4 pin pending a reviewed stable release. Upstream marks v0.4 as a test release. Do not follow untagged main snapshots silently.

## Security-relevant revocation finding

Review of the immutable v0.4 source file src/main/kotlin/GoogleRevocationList.kt shows getRevocationStatusFromWeb returns only entries with status == REVOKED. Google's official Android Key Attestation status schema permits REVOKED and SUSPENDED. The library helper therefore does not surface suspended serials to the verifier.

TrustMesh now fetches the official endpoint with bounded HTTP timeouts, validates the entries/status shape, and passes both REVOKED and SUSPENDED serials to the Google verifier's revoked-serial source. Unknown statuses and malformed data fail closed. The cache honors Cache-Control max-age; no-cache/no-store disables reuse; absent max-age uses a conservative 300-second fallback. Fresh cached data is used only until the published TTL expires.

Official documentation: https://developer.android.com/privacy-and-security/security-key-attestation#certificate-revocation-status-list
Pinned upstream implementation: https://github.com/android/keyattestation/blob/v0.4/src/main/kotlin/GoogleRevocationList.kt

## CI and live evidence

- Run: https://github.com/alqayadhia123/TrustMesh-Auth/actions/runs/50081376748
- Commit: a0bf02946d8408b42fd21ace8b29759ad6418221
- JDK: Temurin 21.0.13
- Gradle: 8.10
- Build: BUILD SUCCESSFUL
- Kotlin tests: 20 passed, 0 failed, 0 ignored
- Python-to-Kotlin HTTP test: 1 passed
- Artifact ID: 17129396898
- Artifact SHA-256: 1a5d3e364d80d303ad2c9d2ede6f73b227ec1d9c24d6a23f0ba0edcca95a685f

Live Google endpoint run:
- DNS resolved 16 addresses.
- TLSv1.3 certificate verification succeeded.
- Wrong-hostname TLS verification was rejected.
- Forced client timeout was observed.
- A subsequent real request returned HTTP 200, 1,836 entries and Cache-Control public, max-age=86400.
- The local test suite separately verified DNS failure, TLS handshake failure, HTTP read timeout, expired-cache failure and recovery.

## Policy test matrix

The extracted TrustMesh policy evaluates eight independent evidence gates:
- TEE or StrongBox.
- Verified boot.
- Locked device.
- Strict application identity.
- Hardware-generated key.
- Per-operation strong biometric.
- Hardware-enforced P-256/SHA-256 signing.
- Exact attested public-key match.

Each gate has a negative unit test; all 9 policy tests pass, including the positive all-gates test.

## Python/Kotlin integration scope

CI starts the Kotlin HTTP service, checks /health, and calls /verify using the Python backend client. The negative empty-chain request returns CERTIFICATE_CHAIN_LENGTH_INVALID and Python handles the server verdict. This proves the transport contract, not successful verification of a physical-device chain.

## Remaining hardware gate

A real positive TrustMesh certificate, TEE chain and StrongBox chain have not been generated. The CI environment cannot emulate hardware-backed Key Attestation. Use a signed app and real device evidence as specified in docs/DEVICE_ATTESTATION_EVIDENCE.md.

## Repository scope

The branch contains the verifier, a focused Python client/test, and CI. It does not contain the full Android app and full Python backend tree. No PR or merge was created; main remains unchanged.
