# Dependency Audit: Android Key Attestation Verifier

- Audit date: 2026-12-17
- Dependency: com.android.keyattestation:keyattestation:0.4
- Upstream: https://github.com/android/keyattestation
- Upstream license: Apache-2.0
- Upstream source commit used for test fixture provenance: be5bf3033a1403813ddb82ff25ba49a32dac8eb1

## Dependency decision

Keep the exact 0.4 pin. Upstream describes this as a pre-v1 test release. Do not silently follow main; review a tagged release, trust-anchor changes, and regression fixtures before upgrading.

## Build reproducibility

The verifier module uses JDK 21 and Kotlin JVM 2.2.0. GitHub Actions provisions Gradle 8.10 using gradle/actions/setup-gradle@v6; the action downloads and verifies the official distribution. The CI command is gradle clean test build.

## Integrated source

The branch now includes the TrustMesh Kotlin/JVM production adapter at attestation-verifier/src/main/kotlin/com/trustmesh/attestation/Main.kt. The adapter uses GoogleRevocationCache as the revokedSerialsSource for Google's Verifier. Parsing, network, and revocation exceptions fail closed.

The cache invokes Google's upstream getRevocationStatusFromWeb parser with a bounded connection timeout and read timeout. A fresh cache can be used during a temporary outage; when the cache is absent or expired, refresh failure propagates and no stale fallback is used.

## CI evidence

- Run: https://github.com/alqayadhia123/TrustMesh-Auth/actions/runs/50079326272
- Commit: 0f803aaa7587beb7aa66721b9338bc0639455910
- JDK: Temurin 21.0.13
- Gradle: 8.10
- Command: gradle clean test build
- Result: BUILD SUCCESSFUL
- Tests: 6 passed, 0 failed, 0 ignored
- Report artifact: 17126779263
- Artifact SHA-256: 16cb44dcb454a5786b36d5f5284df50c67882a394f424383cf13b1eb729da292

## Test scope

- Pinned upstream historical certificate-chain fixture verifies against Google's trust anchors at its fixture verification time.
- Mismatched challenge is rejected.
- Revocation JSON parsing is exercised over a local HTTP server using the actual upstream HTTP parser.
- The parser returns only REVOKED serials.
- HTTP 503 on first fetch fails closed.
- A fresh cache remains usable during simulated HTTP outage.
- Expired cache plus HTTP 503 fails closed and retries on subsequent call.
- Malformed JSON fails closed and is not cached.
- Production Main.kt is compiled and its Google verifier is wired to GoogleRevocationCache.

## Explicit limits

- The local HTTP server is a controlled simulation; Google's live production endpoint was not contacted.
- The /verify listener and Python-to-Kotlin loopback integration were compiled only, not end-to-end exercised.
- The historical upstream fixture is not a TrustMesh positive acceptance fixture. It does not establish the complete StrongBox/TEE, verified-boot, app identity, and per-operation biometric policy.
- No real Android-generated TEE or StrongBox chain has been tested.
- The branch does not contain the full Android app and Python backend source tree. Its GitHub main baseline originally contained only the root README; this branch intentionally adds the verifier module rather than claiming a full project publication.

## Remaining validation gates

1. TrustMesh-specific positive and negative certificate/policy fixtures.
2. Controlled live Google endpoint tests for DNS/TLS/timeout, cache expiry and recovery.
3. End-to-end /verify HTTP service and Python loopback integration tests.
4. Real Android-generated TEE and StrongBox chains on supported hardware.
5. Reconcile the complete source archive with GitHub and perform a reviewed diff before merge.
