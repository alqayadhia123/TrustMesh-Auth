plugins {
    base
}

/*
 * Root Gradle build for the TrustMesh monorepo.
 * The Kotlin/JVM verifier remains an independent subproject.
 * Backend Python tooling stays native to Python; Gradle orchestrates
 * the JVM lifecycle without replacing pip/pytest.
 */

tasks.register("test") {
    group = "verification"
    description = "Runs the Kotlin attestation-verifier test suite."
    dependsOn(":attestation-verifier:test")
}

tasks.named("clean") {
    dependsOn(":attestation-verifier:clean")
}

tasks.named("build") {
    dependsOn(":attestation-verifier:build")
}
