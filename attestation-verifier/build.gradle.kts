plugins {
    kotlin("jvm") version "2.2.0"
    application
}

kotlin {
    jvmToolchain(21)
}

application {
    mainClass.set("com.trustmesh.attestation.MainKt")
}

dependencies {
    implementation("com.android.keyattestation:keyattestation:0.4")
    implementation("com.google.code.gson:gson:2.11.0")

    testImplementation(kotlin("test-junit5"))
    testRuntimeOnly("org.junit.jupiter:junit-jupiter-engine:5.11.4")
}

tasks.test {
    useJUnitPlatform()
}
