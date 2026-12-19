# TrustMesh Auth

Research prototype for device-bound authentication and Android Key Attestation.

## Build with Gradle

The repository root is a Gradle multi-project build. It currently includes
`attestation-verifier` as the Kotlin/JVM subproject.

Requirements:
- JDK 21
- Gradle 8.10

Run from the repository root:

```bash
gradle projects
gradle clean
gradle test
gradle build
```

The root `test` task delegates to
`:attestation-verifier:test`; the root `build` task delegates to the
Kotlin verifier build. The Python backend remains managed by Python tooling
(`pip`/pytest); the CI workflow continues to run its HTTP integration tests
against the Kotlin verifier.

CI workflow: `.github/workflows/attestation-verifier-ci.yml`.

## Upload and validation audit

See [the 2026-12-19 upload audit](docs/UPLOAD_AUDIT_2026-12-19.md) for the reviewed v0.6.4 archives, reproducible backend test results, and the current Android CI blocker.
