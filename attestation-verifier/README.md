# TrustMesh Android Key Attestation verifier

This isolated Kotlin/JVM module pins Google's upstream verifier dependency:

- Artifact: `com.android.keyattestation:keyattestation:0.4`
- Upstream: https://github.com/android/keyattestation
- License: Apache-2.0
- Runtime: JDK 21
- CI Gradle distribution: 8.10 (provisioned and checksum-verified by the official Gradle GitHub Action)

## Build

The GitHub Actions workflow provisions Gradle 8.10, then runs:

```bash
gradle clean test build
```

For local development, install Gradle 8.10 and JDK 21, then run the same command from this directory.

## Tests

- `UpstreamAttestationFixtureTest` validates a pinned Google Android Key Attestation chain fixture and rejects a mismatched challenge.
- `GoogleRevocationCacheTest` exercises fresh-cache offline behavior, expired-cache fail-closed behavior, first-fetch outage, and failed refresh behavior.

The revocation tests use a deterministic fake clock and injected fetcher. They test the cache policy, not a live Google endpoint. A live endpoint outage test and an adapter integration test remain separate validation tasks.

## Fixture provenance

`src/test/resources/fixtures/blueline-TEE-EC-NONE.pem` is copied from Google's `android/keyattestation` repository at immutable commit:

`be5bf3033a1403813ddb82ff25ba49a32dac8eb1`

Source: https://github.com/android/keyattestation/blob/be5bf3033a1403813ddb82ff25ba49a32dac8eb1/testdata/blueline/sdk28/TEE_EC_NONE.pem

The fixture is historical and its attestation attributes are not expected to satisfy TrustMesh's stricter production policy (per-operation biometric authorization, locked device, verified boot, and app identity). It is used only to test certificate-path and challenge behavior in the upstream library.
