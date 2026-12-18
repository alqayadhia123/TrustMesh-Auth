# TrustMesh Auth — Native Android Hardware Attestation Client

Native Android security application written in Kotlin and Jetpack Compose for hardware-backed Android Keystore P-256 key attestation, StrongBox vs TEE separation, per-operation `BIOMETRIC_STRONG` cryptographic signing, sanitized evidence export, and TrustMesh verifier integration.

> **Phase 2 integration boundary:** this archived client expects a `GET /challenge` and app-evidence `POST /verify` API. The protected verifier in `../attestation-verifier` has a different internal contract and requires backend-only scoped bearer credentials. Do not put those credentials in this APK or connect the APK directly to the loopback verifier. A user/device-authenticated gateway that proxies challenge issuance and verification is not included yet.

## Unresolved External Inputs

- `https://github.com/alqayadhia123/TrustMesh-Auth` — Not publicly accessible / not present in workspace; built from the supplied workspace template and detailed requirements.
- `https://claude.ai/share/4f622541-67df-4ca1-96ae-9c96c4bc58f2` — Shared reference URL is inaccessible from this environment; no contents were fabricated or inferred.

## Application Identity & Signing Policy

- **Production Application ID:** `com.trustmesh.auth`
- **Signing Certificate Handling:** `ApkIdentityInspector` dynamically computes the runtime APK signing certificate SHA-256 digest from `PackageManager` (`GET_SIGNING_CERTIFICATES` on API 28+, `GET_SIGNATURES` on API 24–27) and explicitly flags `FLAG_DEBUGGABLE` / `CN=Android Debug` builds. Debug signing certificates are never labeled as production identity evidence.
- **Release Signing:** Configure a real release keystore via `KEYSTORE_PATH`, `STORE_PASSWORD`, and `KEY_PASSWORD` before claiming production identity evidence.

## Implemented Architecture & Screens

1. **Login Gate** — Arabic/English Compose login screen with local input validation. The displayed local validation is not account authentication and must not be presented as a secure login until a protected backend exists.
2. **Arabic/English UI** — `values/strings.xml` and `values-ar/strings.xml`, with an in-app language switch and RTL manifest support.
3. **Security Dashboard** (`Overview`) — Pipeline progress banner, device capability summary (API level, AndroidKeyStore, StrongBox, TEE, `BIOMETRIC_STRONG`), APK identity & runtime signing cert SHA-256, and session audit log.
2. **Hardware Capability** (`Hardware`) — Explicit `FEATURE_STRONGBOX_KEYSTORE` inspection, separate TEE status, StrongBox unsupported reason, and strict no-silent-fallback / no-software-downgrade enforcement.
3. **Attestation Enrollment** (`Enroll`) — Configurable verifier URL (`http://10.0.2.2:8765` for emulator development, `https://` enforced for remote/physical servers via `network_security_config.xml` and `ServerUrlValidator`), fresh challenge retrieval (`GET /challenge`), EC `secp256r1` / P-256 key generation (`SHA-256`, `SIGN | VERIFY`, `setAttestationChallenge`, `AUTH_BIOMETRIC_STRONG`, `0s` validity), leaf-first X.509 certificate chain inspection, and pure-Kotlin ASN.1 DER parsing of OID `1.3.6.1.4.1.11129.2.1.17`.
4. **Biometric Authentication** (`Biometric`) — `BiometricPrompt` bound to `CryptoObject(Signature)` with `BIOMETRIC_STRONG` only (no `DEVICE_CREDENTIAL` fallback), per-operation signing over exact challenge bytes, and explicit handling of cancellation, sample rejection, and lockout errors.
5. **Verification** (`Verify`) — Submits signed evidence to `POST /verify`, displays authoritative server verdict (`VERIFIED` / `REJECTED` / transport error — never fakes positive results), observed security level, server failure reasons, and a 12-rule local ASN.1 pre-flight diagnostic panel.
6. **Evidence Export** (`Export`) — Produces sanitized JSON (leaf-first cert chain, exact challenge bytes, SPKI public key, device model & API level, app version, actual signing cert SHA-256, StrongBox capability, observed security level) with clipboard copy and Android Sharesheet export. Strictly excludes private keys, credentials, biometric data, and device serial numbers.

## Build, Artifact & Verification Matrix

| Stage | Status | Details |
| :--- | :--- | :--- |
| **Implemented** | Complete | 6 Compose screens, Keystore P-256 + StrongBox/TEE engine, ASN.1 DER parser, 12-rule policy verifier, `BIOMETRIC_STRONG` prompt, OkHttp/Moshi client, sanitized JSON exporter, unit/Robolectric/instrumentation tests. |
| **Built** | Passed | `./gradlew :app:assembleDebug` and `:app:compileDebugAndroidTestKotlin` succeeded. |
| **Unit Tested (JVM + Robolectric)** | Passed (23/23) | `./gradlew :app:testDebugUnitTest`: `AttestationPolicyAndNegativeTest` (13/13), `TrustMeshServerIntegrationTest` (5/5), `TrustMeshRobolectricTest` (3/3), `ExampleRobolectricTest` (1/1), `ExampleUnitTest` (1/1). |
| **Emulator Tested** | Not Executed | No Android Emulator or `adb` is available in this container. |
| **Physical Device Tested** | Not Executed | Requires installation and execution on physical Android hardware. |
| **Server Verified** | Not Executed (Live) | Verified against `MockWebServer` in JVM integration tests; live physical-device `POST /verify` against the TrustMesh server remains pending physical device run. |

### Debug APK Artifact

- **Status:** Not produced in the repository audit/build environment.
- **Expected path after a successful build:** `app/build/outputs/apk/debug/app-debug.apk`
- Do not claim an APK exists or was tested unless the file is present and its SHA-256 is measured locally.

## Physical Device Testing Instructions

1. **Prepare the TrustMesh Verifier Server:**
   - Host the TrustMesh verifier behind a valid TLS certificate (`https://<verifier-domain>`). Cleartext HTTP is blocked by `network_security_config.xml` for all non-loopback hosts, and TLS certificate validation is never disabled.
   - Ensure the server trusts the actual signing certificate SHA-256 shown on the app's **Overview** screen (or configure a release build signed with your production keystore and register its SHA-256 on the server).
2. **Prepare the Physical Android Device:**
   - Use a bootloader-locked device running Android 9 (API 28+) or Android 11+ (API 30+) with Verified Boot intact (`VERIFIED`) and at least one **Class 3 (`BIOMETRIC_STRONG`)** biometric enrolled in **Settings > Security**.
   - Enable USB debugging and install the APK:
     ```bash
     adb install -r app/build/outputs/apk/debug/app-debug.apk
     ```
   - Verify installed package ID:
     ```bash
     adb shell pm list packages com.trustmesh.auth
     ```
3. **Run End-to-End Physical Hardware Attestation:**
   - Open **TrustMesh Auth** and inspect **Overview** and **Hardware** to verify `FEATURE_STRONGBOX_KEYSTORE` (reported separately from TEE).
   - Open **Enroll**, enter your `https://` TrustMesh verifier base URL, and tap **Fetch Fresh Server Challenge**.
   - Select **StrongBox** (or **TEE Only** on TEE-only devices; no silent fallback occurs), then tap **Generate Attested P-256 Key**. Confirm the observed security level and leaf-first certificate chain.
   - Open **Biometric**, tap **Authenticate (BIOMETRIC_STRONG) & Sign**, and complete the biometric prompt (also test pressing **Cancel Signing** to verify cancellation handling).
   - Open **Verify**, tap **Submit Attestation Evidence (POST /verify)**, and confirm the authoritative server verdict (`VERIFIED`), observed security level (`STRONGBOX` or `TEE`), and all 12 policy checks.
   - Open **Export** to inspect, copy, or share the sanitized JSON evidence bundle.
4. **Run Instrumentation Tests on Device:**
   ```bash
   ./gradlew :app:connectedDebugAndroidTest
   ```
