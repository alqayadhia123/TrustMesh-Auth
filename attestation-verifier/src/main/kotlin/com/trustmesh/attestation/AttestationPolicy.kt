package com.trustmesh.attestation

internal data class AttestationPolicyEvidence(
    val hardwareBacked: Boolean,
    val verifiedBoot: Boolean,
    val deviceLocked: Boolean,
    val applicationIdVerified: Boolean,
    val keyGenerated: Boolean,
    val perOperationStrongBiometric: Boolean,
    val hardwareEnforcedP256Sha256Signing: Boolean,
    val publicKeyMatches: Boolean,
)

internal data class AttestationPolicyDecision(val accepted: Boolean, val reason: String)

internal object AttestationPolicy {
    fun evaluate(evidence: AttestationPolicyEvidence): AttestationPolicyDecision {
        val reason = when {
            !evidence.hardwareBacked -> "ATTESTATION_SECURITY_LEVEL_NOT_HARDWARE_BACKED"
            !evidence.verifiedBoot || !evidence.deviceLocked ->
                "DEVICE_BOOT_STATE_NOT_VERIFIED_OR_UNLOCKED"
            !evidence.applicationIdVerified -> "ATTESTATION_APPLICATION_ID_MISMATCH"
            !evidence.keyGenerated -> "KEY_ORIGIN_NOT_HARDWARE_GENERATED"
            !evidence.perOperationStrongBiometric ->
                "PER_OPERATION_USER_AUTHORIZATION_NOT_ATTESTED"
            !evidence.hardwareEnforcedP256Sha256Signing ->
                "KEY_NOT_HARDWARE_ENFORCED_P256_SHA256_SIGNING"
            !evidence.publicKeyMatches -> "ATTESTED_PUBLIC_KEY_MISMATCH"
            else -> "ANDROID_KEY_ATTESTATION_VERIFIED"
        }
        return AttestationPolicyDecision(
            accepted = reason == "ANDROID_KEY_ATTESTATION_VERIFIED",
            reason = reason,
        )
    }
}
