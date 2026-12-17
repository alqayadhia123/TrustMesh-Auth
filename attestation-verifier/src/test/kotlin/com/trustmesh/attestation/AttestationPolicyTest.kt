package com.trustmesh.attestation

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class AttestationPolicyTest {
    private val valid = AttestationPolicyEvidence(
        hardwareBacked = true,
        verifiedBoot = true,
        deviceLocked = true,
        applicationIdVerified = true,
        keyGenerated = true,
        perOperationStrongBiometric = true,
        hardwareEnforcedP256Sha256Signing = true,
        publicKeyMatches = true,
    )

    @Test
    fun acceptsOnlyWhenEveryTrustMeshPolicyGatePasses() {
        val decision = AttestationPolicy.evaluate(valid)
        assertTrue(decision.accepted)
        assertEquals("ANDROID_KEY_ATTESTATION_VERIFIED", decision.reason)
    }

    @Test
    fun rejectsSoftwareBackedAttestation() = rejects(
        valid.copy(hardwareBacked = false),
        "ATTESTATION_SECURITY_LEVEL_NOT_HARDWARE_BACKED",
    )

    @Test
    fun rejectsUnverifiedBoot() = rejects(
        valid.copy(verifiedBoot = false),
        "DEVICE_BOOT_STATE_NOT_VERIFIED_OR_UNLOCKED",
    )

    @Test
    fun rejectsUnlockedBootloader() = rejects(
        valid.copy(deviceLocked = false),
        "DEVICE_BOOT_STATE_NOT_VERIFIED_OR_UNLOCKED",
    )

    @Test
    fun rejectsApplicationIdentityMismatch() = rejects(
        valid.copy(applicationIdVerified = false),
        "ATTESTATION_APPLICATION_ID_MISMATCH",
    )

    @Test
    fun rejectsImportedOrNonGeneratedKey() = rejects(
        valid.copy(keyGenerated = false),
        "KEY_ORIGIN_NOT_HARDWARE_GENERATED",
    )

    @Test
    fun rejectsMissingPerOperationBiometricAuthorization() = rejects(
        valid.copy(perOperationStrongBiometric = false),
        "PER_OPERATION_USER_AUTHORIZATION_NOT_ATTESTED",
    )

    @Test
    fun rejectsNonP256OrNonSigningKeyAttributes() = rejects(
        valid.copy(hardwareEnforcedP256Sha256Signing = false),
        "KEY_NOT_HARDWARE_ENFORCED_P256_SHA256_SIGNING",
    )

    @Test
    fun rejectsAttestedPublicKeyMismatch() = rejects(
        valid.copy(publicKeyMatches = false),
        "ATTESTED_PUBLIC_KEY_MISMATCH",
    )

    private fun rejects(evidence: AttestationPolicyEvidence, reason: String) {
        val decision = AttestationPolicy.evaluate(evidence)
        assertFalse(decision.accepted)
        assertEquals(reason, decision.reason)
    }
}
