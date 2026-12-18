package com.trustmesh.auth.core.model

enum class SecurityLevel(val wireName: String, val displayName: String) {
  STRONGBOX("STRONGBOX", "StrongBox"),
  TEE("TEE", "Trusted Execution Environment (TEE)"),
  SOFTWARE("SOFTWARE", "Software (Insecure Fallback)"),
  UNKNOWN("UNKNOWN", "Unknown"),
}

enum class RequestedKeyTier(val displayName: String) {
  STRONGBOX("StrongBox Hardware Security Module"),
  TEE("Trusted Execution Environment (TEE)"),
}

enum class VerifiedBootState(val code: Int, val displayName: String) {
  VERIFIED(0, "Verified"),
  SELF_SIGNED(1, "Self-Signed"),
  UNVERIFIED(2, "Unverified"),
  FAILED(3, "Failed"),
  UNKNOWN(-1, "Unknown");

  companion object {
    fun fromCode(code: Int?): VerifiedBootState =
      entries.firstOrNull { it.code == code } ?: UNKNOWN
  }
}

enum class ChallengeSource(val label: String) {
  SERVER_ISSUED("Server-Issued Fresh Challenge"),
  MANUAL_INPUT("Manually Supplied Challenge (Unverified Freshness)"),
}

enum class PipelineState(val label: String) {
  NOT_STARTED("Ready for Attestation"),
  CAPABILITY_CHECKED("Capabilities Inspected"),
  CHALLENGE_FETCHED("Server Challenge Ready"),
  KEY_GENERATED("Key Pair & Chain Generated"),
  KEY_POLICY_FAILED("Key Policy / Hardware Failure"),
  BIOMETRIC_SIGNED("Biometric Signature Ready"),
  BIOMETRIC_CANCELLED("Biometric Cancelled / Failed"),
  SERVER_VERIFIED("Server Verified"),
  SERVER_REJECTED("Server Rejected"),
  VERIFIER_ERROR("Verifier Communication Error"),
}

data class ApkIdentityInfo(
  val applicationId: String,
  val versionName: String,
  val versionCode: Long,
  val primarySigningCertSha256: String,
  val allSigningCertSha256: List<String>,
  val signingSubjectDn: String,
  val isDebuggableFlag: Boolean,
  val isDebugCertificateSubject: Boolean,
) {
  val isProductionSigned: Boolean
    get() = !isDebuggableFlag && !isDebugCertificateSubject && primarySigningCertSha256.isNotBlank()
}

data class BiometricCapability(
  val statusCode: Int,
  val isStrongAvailable: Boolean,
  val label: String,
  val detail: String,
)

data class DeviceCapabilityReport(
  val androidApiLevel: Int,
  val androidRelease: String,
  val deviceManufacturer: String,
  val deviceModel: String,
  val keystoreAvailable: Boolean,
  val strongBoxFeatureSupported: Boolean,
  val strongBoxAvailable: Boolean,
  val strongBoxUnsupportedReason: String?,
  val teeAvailable: Boolean,
  val teeStatusDetail: String,
  val biometricCapability: BiometricCapability,
) {
  val safeDeviceModelLabel: String
    get() = "$deviceManufacturer $deviceModel".trim()
}

data class AttestationChallenge(
  val challengeBytes: ByteArray,
  val challengeBase64: String,
  val challengeHex: String,
  val challengeId: String?,
  val issuedAtEpochMs: Long,
  val expiresAtEpochMs: Long?,
  val source: ChallengeSource,
)

data class CertificateSummary(
  val indexLeafFirst: Int,
  val role: String,
  val subjectDn: String,
  val issuerDn: String,
  val serialNumberHex: String,
  val notBeforeIso: String,
  val notAfterIso: String,
  val sha256Fingerprint: String,
  val publicKeyAlgorithm: String,
)

data class ParsedAttestationExtension(
  val rawExtensionPresent: Boolean,
  val attestationVersion: Int?,
  val attestationSecurityLevel: SecurityLevel,
  val keymasterVersion: Int?,
  val keymasterSecurityLevel: SecurityLevel,
  val attestationChallengeBytes: ByteArray?,
  val purposes: List<Int>,
  val algorithm: Int?,
  val keySizeBits: Int?,
  val digests: List<Int>,
  val ecCurve: Int?,
  val keyOrigin: Int?,
  val noAuthRequired: Boolean,
  val userAuthTypeMask: Int?,
  val authTimeoutSeconds: Int?,
  val verifiedBootState: VerifiedBootState,
  val deviceLocked: Boolean?,
  val attestedPackages: List<Pair<String, Long>>,
  val attestedSigningDigestsSha256: List<String>,
  val parseErrors: List<String> = emptyList(),
)

data class EnrolledKeyRecord(
  val alias: String,
  val requestedTier: RequestedKeyTier,
  val observedSecurityLevel: SecurityLevel,
  val keyInfoInsideSecureHardware: Boolean?,
  val keyInfoSecurityLevelLabel: String,
  val publicKeySpkiBase64: String,
  val publicKeySpkiSha256: String,
  val certificateChainBase64: List<String>,
  val certificateSummaries: List<CertificateSummary>,
  val parsedExtension: ParsedAttestationExtension?,
  val createdAtEpochMs: Long,
  val policyFailureReason: String?,
) {
  val hasHardwareFailure: Boolean
    get() = policyFailureReason != null || observedSecurityLevel == SecurityLevel.SOFTWARE
}

data class BiometricSignatureResult(
  val signatureBase64: String,
  val signatureHex: String,
  val algorithm: String,
  val challengeBase64: String,
  val localPublicKeyVerified: Boolean,
  val signedAtEpochMs: Long,
)

data class PolicyCheckItem(
  val id: String,
  val name: String,
  val passed: Boolean,
  val detail: String,
)

data class ServerVerificationResult(
  val verified: Boolean,
  val statusLabel: String,
  val observedSecurityLevel: SecurityLevel,
  val failureReasons: List<String>,
  val policyChecks: List<PolicyCheckItem>,
  val verifierUrl: String,
  val httpStatusCode: Int?,
  val serverRequestId: String?,
  val serverTimestamp: String?,
  val isTransportOrProtocolError: Boolean,
)

data class SanitizedEvidencePayload(
  val schemaVersion: String = "trustmesh.attestation.v1",
  val packageName: String,
  val appVersionName: String,
  val appVersionCode: Long,
  val signingCertificateSha256: String,
  val signingCertificateIsDebug: Boolean,
  val deviceModel: String,
  val androidApiLevel: Int,
  val strongBoxSupported: Boolean,
  val requestedSecurityLevel: String,
  val observedSecurityLevel: String,
  val challengeBase64: String,
  val challengeHex: String,
  val challengeSource: String,
  val signatureAlgorithm: String,
  val signatureBase64: String?,
  val publicKeySpkiBase64: String,
  val certificateChainLeafFirstBase64: List<String>,
  val generatedAtEpochMs: Long,
)
