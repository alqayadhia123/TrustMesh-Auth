# TrustMesh Android Key Attestation verifier

A Kotlin/JVM 21 service integrating Google's upstream Android Key Attestation verifier, artifact com.android.keyattestation:keyattestation:0.4. Verification runs on the trusted server, never on the Android client.

## Build

CI provisions Gradle 8.10 and Temurin JDK 21, then executes:

    gradle clean test build

For local development, install JDK 21 and Gradle 8.10, set the required environment variables below, then run:

    gradle clean test build
    gradle run

## Server configuration

Set these values only in the trusted server environment:

    TRUSTMESH_ANDROID_PACKAGE_NAME=com.trustmesh.auth
    TRUSTMESH_ANDROID_MIN_VERSION_CODE=1
    TRUSTMESH_ANDROID_SIGNING_CERT_SHA256_BASE64=<base64-of-32-byte-SHA256-signing-cert-digest>
    TRUSTMESH_ATTESTATION_PORT=8765

The signing digest is the SHA-256 digest of the Android app signing certificate encoded as standard Base64. Multiple accepted signing certificates may be comma-separated. Use the Play App Signing certificate for Play-distributed builds, not an unrelated upload key.

The service binds only to 127.0.0.1. The FastAPI backend should call http://127.0.0.1:8765/verify. Do not expose this unauthenticated internal endpoint publicly.

## Verification policy

The adapter configures Google's AttestationApplicationIdConstraint.STRICT using the expected package name, minimum version and signing-certificate digest. It also requires:
- Google-rooted certificate path, valid certificate time and non-revoked serials.
- Exact server challenge match.
- TEE or StrongBox security level.
- Verified boot and locked device.
- Hardware-generated key.
- Per-operation strong biometric authorization.
- Hardware-enforced P-256 / SHA-256 signing key.
- Equality between the attested public key and the enrollment public key.

Any parsing, revocation network, or verification exception fails closed.

## Google revocation behavior

GoogleRevocationCache calls the upstream library's getRevocationStatusFromWeb against Google's status endpoint. It caches a successful result for at most six hours.

- A fresh cache may be used during a temporary network outage.
- If there is no cache, or the cache has expired, a failed HTTP request or malformed response propagates as an error.
- Expired data is never served as a stale fallback.
- Failed refreshes are not cached.

The tests run the actual upstream HTTP/JSON parser against a local HTTP server. They cover revoked/GOOD/SUSPENDED entries, HTTP 503, malformed JSON, fresh-cache outage behavior, expired-cache fail-closed behavior, and retry after a failed refresh. They do not call Google's production endpoint.

## Test coverage

- UpstreamAttestationFixtureTest: pinned historical Google certificate chain verifies at its fixture verification time; mismatched challenge is rejected.
- GoogleRevocationCacheTest: controlled local HTTP endpoint and cache/outage cases.
- CI compiles the production Main.kt adapter and test sources, then runs clean test build.

## Fixture provenance and limits

src/test/resources/fixtures/blueline-TEE-EC-NONE.pem is copied from Google's android/keyattestation repository at immutable commit:

be5bf3033a1403813ddb82ff25ba49a32dac8eb1

Source: https://github.com/android/keyattestation/blob/be5bf3033a1403813ddb82ff25ba49a32dac8eb1/testdata/blueline/sdk28/TEE_EC_NONE.pem

This historical fixture proves the upstream path-validation and challenge APIs, not TrustMesh production acceptance. It is not expected to satisfy the strict biometric, locked-device, verified-boot, and application-identity policy.

## Evidence and remaining limitations

Latest CI: https://github.com/alqayadhia123/TrustMesh-Auth/actions/runs/50079326272

- Gradle 8.10, Temurin JDK 21.0.13.
- gradle clean test build: BUILD SUCCESSFUL.
- 6 tests, 0 failures, 0 ignored.
- Report artifact ID: 17126779263.

This branch contains the verifier module and adapter, not the full Android app and Python backend. The local HTTP tests do not establish live Google endpoint availability or hardware-backed attestation on a physical Android device. Real TEE/StrongBox chains and a TrustMesh-specific positive acceptance fixture remain required.
