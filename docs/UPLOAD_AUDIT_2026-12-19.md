# TrustMesh upload audit — 2026-12-19

## Scope and provenance

Reviewed the three most recent v0.6.4 Stage A3 archives available in the project file library:

| Archive | SHA-256 | ZIP entries | Manifest |
|---|---|---:|---|
| `TrustMesh-Auth-v0.6.4-Stage-A3-keyattestation-audit.zip` | `bac9e7ebed7653e88e4ab7c7fd8c43c49ca854e09ece955c7d8ccd5410a80a4c` | 89 | 88/88 matched |
| `TrustMesh-Auth-v0.6.4-Stage-A3-android-attestation-gate.zip` | `0e91c4e40539cbfc0952789bed20f9d81ed5406ca7c7cd7877be20a22a605565` | 90 | 89/89 matched |
| `TrustMesh-Auth-v0.6.4-Stage-A3-validated.zip` | `4eda25f3eed43be6f2a3873f882014eb5f33d7c120f1aee617d2f28e00b526c0` | 131 | 87/87 matched |

All three ZIP archives passed structural integrity checks. No absolute paths, parent-directory traversal paths, or oversized entries were found. A heuristic scan found no obvious private-key blocks or common token formats; this is not a substitute for a full secret scan.

The separate checksum sidecar containing `182109f857981480f9795a95a9b55f3ffdecb6000d296c047bae89524b9c975a` names the base archive `TrustMesh-Auth-v0.6.4-Stage-A3.zip`; it is not the checksum for any of the three variant archives above.

## Differences between uploaded variants

- The key-attestation-audit variant includes `docs/DEPENDENCY_AUDIT_ANDROID_KEYATTESTATION.md`, but its validation report is an older v0.6.0 report and it does not include the physical-device gate documents.
- The android-attestation-gate variant includes `DEVICE_VALIDATION_PLAN.md` and `VALIDATION_UPDATE_ANDROID_ATTESTATION.md`, and its report records 54 backend tests passing. It omits the dependency audit document found in the first variant.
- The validated variant has an older CI configuration and omits the device-validation and dependency-audit documents.
- The archives use an `android/` Gradle module and workflows such as `.github/workflows/android-ci.yml`. The current integration branch uses `android-app/` and `.github/workflows/android-app-ci.yml`. They are not interchangeable repository snapshots; copying one archive over the branch would risk deleting or replacing newer application integration.

For that reason, the archive source trees were not bulk-copied into the active integration branch. Their audit findings are recorded here instead.

## Reproduced validation

On the android-attestation-gate archive:

- `MANIFEST.sha256`: 89 entries checked, 89 matched, 0 missing, 0 mismatched.
- Backend tests: `PYTHONPATH=src python -m pytest -q -p no:cacheprovider` — **54 passed**.
- This does not validate the Android build, JVM verifier build, production database, carrier APIs, or physical-device attestation.

## CI failure found on the current integration branch

GitHub Actions run [50417537069](https://github.com/alqayadhia123/TrustMesh-Auth/actions/runs/50417537069), commit `2fe7826cb1daac206dd1e42a271e7d4c5d5d1eaa`, completed with failure.

The temporary debug keystore step succeeded. Compilation then failed in generated `BuildConfig.java` because the empty example value generated invalid Java:

```java
public static final String POSTHOG_PROJECT_TOKEN = ;
```

The failure occurred in `:app:compileDebugJavaWithJavac`; no APK artifact was produced.

## Patch applied to integration branch

Two minimal changes were committed:

1. `android-app/.env.example`: set the non-secret placeholder to `POSTHOG_PROJECT_TOKEN=disabled`, so BuildConfig receives a valid string while telemetry remains disabled by default.
2. `android-app/app/src/main/java/com/trustmesh/auth/TrustMeshApplication.kt`: skip PostHog initialization for both an empty token and the explicit `disabled` sentinel.

Commits:
- `90c1c0a29fd9c1e225ee27c5691111529781dbba`
- `a9aa174d5346914700e5510f5c007a0c6e15bb60`

## Acceptance gates still open

- Re-run Android unit tests, instrumentation compilation, and debug APK assembly on the patched commit.
- Build and test the JVM verifier on the same reviewed commit.
- Verify Android app ID, signing-certificate digest, and verifier configuration match.
- Complete physical-device Key Attestation tests for TEE and StrongBox, including verified boot, locked-device state, biometric-per-operation signing, revocation, and replay rejection.
- Do not treat a CI build, client-reported security level, archive validation, or synthetic fixture as physical hardware evidence.
- No production deployment or release signing is established by this audit.

**Status:** source archives inspected; backend tests reproduced; Android CI defect patched on the integration branch; end-to-end and physical-device gates remain open.
