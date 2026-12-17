# Android Key Attestation CI Evidence

## Run

- Repository: https://github.com/alqayadhia123/TrustMesh-Auth
- Branch: `work/keyattestation-test-suite`
- Commit: `a3205c06d7e0620b7b1297c5d1282abe235a0108`
- Workflow run: https://github.com/alqayadhia123/TrustMesh-Auth/actions/runs/50078148752
- Result: **success**
- Runtime: GitHub-hosted Ubuntu runner, Temurin JDK 21.0.13
- Gradle: 8.10, downloaded and provisioned by `gradle/actions/setup-gradle@v6`
- Command: `gradle clean test build`
- Build output: `BUILD SUCCESSFUL`
- Test report: 6 tests, 0 failures, 0 ignored, 100% success
- Artifact: `attestation-verifier-test-reports` (artifact ID `17126774100`)

## Test breakdown

| Test class | Tests | Passed | Failed |
|---|---:|---:|---:|
| `UpstreamAttestationFixtureTest` | 2 | 2 | 0 |
| `GoogleRevocationCacheTest` | 4 | 4 | 0 |
| **Total** | **6** | **6** | **0** |

The upstream fixture tests establish that the pinned historical Google certificate chain validates against the library's Google trust anchors at the fixture's historical verification time, and that a mismatched challenge is rejected.

The revocation-cache tests establish:
- A fresh cached set remains usable while the fetcher is offline.
- An expired cache is not served if refresh fails.
- An initial fetch failure propagates.
- A failed refresh is not cached and the next request retries.

## Scope and limitations

This CI run validates the isolated Kotlin/JVM test harness and the pinned Google library dependency. It does **not** prove that the full TrustMesh HTTP adapter was compiled, because the GitHub repository's `main` branch originally contained only its root README and this branch intentionally adds only the verifier test harness.

The cache tests exercise an injected fetcher and fake clock. They do not call Google's live revocation endpoint, test Google's actual outage behavior, or prove that the cache class has been wired into the HTTP adapter.

The historical upstream fixture is not a TrustMesh production-acceptance fixture. Its key authorization and boot properties are not expected to meet TrustMesh's strict biometric, verified-boot, device-lock, and application identity policy.

## Next validation gates

1. Publish/reconcile the complete TrustMesh source tree in a separate reviewed patch before claiming adapter integration.
2. Wire `GoogleRevocationCache` into the production adapter and test the exact HTTP/JSON parser path.
3. Add TrustMesh-specific positive and negative certificate fixtures, including matching package/signing digest and per-operation strong biometric authorization.
4. Run controlled live-endpoint tests for timeout, malformed response, cache expiry, and recovery.
5. Test device-generated TEE and StrongBox chains on supported Android hardware.
