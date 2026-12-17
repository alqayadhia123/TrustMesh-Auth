package com.trustmesh.auth.core.network

import com.squareup.moshi.JsonClass

@JsonClass(generateAdapter = true)
data class ChallengeResponseDto(
  val challengeBase64: String? = null,
  val challenge: String? = null,
  val challengeId: String? = null,
  val issuedAtEpochMs: Long? = null,
  val expiresAtEpochMs: Long? = null,
)

@JsonClass(generateAdapter = true)
data class VerifyEvidenceRequestDto(
  val schemaVersion: String,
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
  val challengeId: String? = null,
  val signatureAlgorithm: String,
  val signatureBase64: String,
  val publicKeySpkiBase64: String,
  val certificateChainBase64: List<String>,
)

@JsonClass(generateAdapter = true)
data class VerifyPolicyCheckDto(
  val id: String? = null,
  val name: String,
  val passed: Boolean,
  val detail: String = "",
)

@JsonClass(generateAdapter = true)
data class VerifyEvidenceResponseDto(
  val verified: Boolean = false,
  val status: String? = null,
  val securityLevel: String? = null,
  val observedSecurityLevel: String? = null,
  val failureReasons: List<String> = emptyList(),
  val reason: String? = null,
  val policyChecks: List<VerifyPolicyCheckDto> = emptyList(),
  val requestId: String? = null,
  val verifiedAt: String? = null,
)
