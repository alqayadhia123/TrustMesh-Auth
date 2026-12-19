# TrustMesh Auth — Native Android Hardware Attestation Client

Native Android security application written in Kotlin and Jetpack Compose for hardware-backed Android Keystore P-256 key attestation, StrongBox vs TEE separation, per-operation `BIOMETRIC_STRONG` cryptographic signing, sanitized evidence export, and TrustMesh verifier integration.

## Product Reference & Integration Boundary

- **Base44 product reference:** https://swinging-trust-mesh-guard.base44.app/
- **Source repository:** https://github.com/alqayadhia123/TrustMesh-Auth
- The Android client is a native companion application; it does not embed the Base44 website in a WebView.
- The Base44 sign-in action currently opens the hosted login page in the browser. This is navigation only, not verified SSO, token exchange, or shared-session integration.
- No Base44 API contract, OAuth/OIDC issuer configuration, or server-side session bridge is assumed. Implement that integration only after its official export/API/auth configuration is available and reviewed.
- The hosted website could not be inspected from the build environment; exact visual parity with its current pages is therefore not claimed.

## Localization

- English (`en`) and Arabic (`ar`) are declared as supported per-app locales through `res/xml/locales_config.xml` and the application manifest. Android 13+ exposes the app-language selector in system settings.
- Compose layout direction follows the active Android configuration, explicitly providing RTL for RTL locales and LTR otherwise.
- Arabic resources currently cover app navigation, screen titles, biometric prompt copy, and the evidence-share chooser.
- **Translation is not complete:** several screen-body labels, diagnostics, status messages, and action strings remain hard-coded in English. Do not describe the application as fully localized until these are moved into resources and reviewed in both locales.
- Visual RTL validation on physical phones and app-language switching tests remain outstanding.


- English remains the default resource set in `res/values/strings.xml`.
- Arabic navigation, screen titles, biometric prompt, and evidence-share chooser resources are provided in `res/values-ar/strings.xml`; Android selects them when the device locale is Arabic.
- The existing screen-body copy still contains English literals and requires a separate resource-extraction pass before claiming complete Arabic localization.
- The manifest enables RTL layout mirroring. Validate Arabic rendering on an Arabic-locale emulator and physical device before release.

## Application Identity & Signing Policy

- **Production Application ID:** `com.trustmesh.auth`
- **Signing Certificate Handling:** `ApkIdentityInspector` dynamically computes the runtime APK signing certificate SHA-256 digest from `PackageManager` (`GET_SIGNING_CERTIFICATES` on API 28+, `GET_SIGNATURES` on API 24–27) and explicitly flags `FLAG_DEBUGGABLE` / `CN=Android Debug` builds. Debug signing certificates are never labeled as production identity evidence.
- **Release Signing:** Configure a real release keystore via `KEYSTORE_PATH`, `STORE_PASSWORD`, and `KEY_PASSWORD` before claiming production identity evidence.

## Implemented Architecture & Screens

1. **Security Dashboard** (`Overview`) — Pipeline progress banner, device capability summary (API level, AndroidKeyStore, StrongBox, TEE, `BIOMETRIC_STRONG`), APK identity & runtime signing cert SHA-256, and session audit log.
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

- **Path:** `app/build/outputs/apk/debug/app-debug.apk`
- **Size:** `21,131,268` bytes
- **SHA-256:** `428bd95f1bb150bbb5764501f6b7ae40970baf2ec29161e42a59e0d78f8a640d`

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
