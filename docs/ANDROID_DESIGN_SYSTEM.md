# TrustMesh Android Design System (Provisional)

> Status: implementation inventory, not a verified extraction of the Base44 website. The hosted reference has not yet been captured and reviewed at phone breakpoints. Do not claim pixel parity until reference screenshots and a side-by-side review are attached.

## Product surface

- Native Android: Kotlin + Jetpack Compose; no WebView wrapper.
- Primary information architecture: Dashboard, Hardware Capability, Attestation Enrollment, Biometric Signing, Server Verification, Evidence Export.
- Adaptive navigation: bottom navigation on compact widths; navigation rail at widths of 700 dp and above.
- Content column is capped at 720 dp and uses vertically scrollable screen content.

## Existing visual tokens

Source: `ui/theme/Color.kt`, `Theme.kt`, and `SecurityComponents.kt`.

| Token | Dark | Light | Intended use |
|---|---|---|---|
| Background | `#070C14` | `#F4F7FA` | App canvas |
| Surface | `#0D1522` | `#FFFFFF` | Cards and navigation |
| Surface variant | `#142033` | `#E8EEF5` | Secondary/code surfaces |
| Primary | `#10B981` | `#047857` | Secure/primary actions |
| Secondary | `#38BDF8` | `#0369A1` | Informational accents |
| Tertiary | `#F59E0B` | `#B45309` | Warnings |
| Error | `#EF4444` | `#DC2626` | Failed policy/security states |
| Outline | `#23344D` | `#CBD5E1` | Card borders |

Shapes: 8 dp small, 14 dp medium, 18 dp large. Security cards use a 1 dp outline and 16 dp internal padding. The dashboard hero uses a subtle primary/secondary gradient.

## Localization and direction

- Supported app locales are declared as English (`en`) and Arabic (`ar`).
- Compose explicitly follows the active Android configuration's RTL/LTR direction.
- English and Arabic resources cover the navigation, screen titles, static labels and actions across the six screens, plus the shared attestation-pipeline component.
- Localization remains incomplete for some server-provided diagnostics and policy details, model-derived status labels, and dynamic errors. Technical identifiers, URLs, hashes, certificate data, and JSON remain unchanged by design.
- Source-level resource-key checks found matching keys in both locale files; Android compilation and physical-device visual validation are still required.
- Review numeric identifiers, URLs, hashes, certificate subjects, JSON, and cryptographic values for correct bidi isolation/readability. Never reverse or translate protocol values.

## Security UX invariants

- Never visually equate TEE with StrongBox. Show requested tier and observed security level separately.
- Software-backed keys must remain visibly failed, not green/successful.
- Biometric authorization is per operation; do not imply a reusable biometric session.
- Server verification remains authoritative; local ASN.1 inspection is diagnostic only.
- Export UI must retain redaction boundaries and must not display private keys or biometric material.

## Required visual QA before design sign-off

1. Capture the Base44 reference at compact phone width and compare its actual typography, spacing, color, surfaces, iconography, and navigation. This document does not assert those values match the site.
2. Capture all six native screens in English and Arabic on a physical phone.
3. Test app-language switching, RTL navigation order, back navigation, keyboard/IME, long diagnostics, large font scale, and dark/light themes.
4. Record device model, Android version, screen dimensions, screenshots, test outcome, and known deviations.
5. Attach screenshots and automated test output to the PR. Do not merge or release based only on emulator screenshots.
