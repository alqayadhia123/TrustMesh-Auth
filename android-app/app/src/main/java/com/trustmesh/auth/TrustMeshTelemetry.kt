package com.trustmesh.auth

import com.posthog.PostHog

/** Typed allow-list. Never pass raw payloads, identifiers, challenges, certificates, credentials, biometrics, phone/SIM data, or exception messages. */
internal object TrustMeshTelemetry {
  enum class OperationType(val value: String) { STRONGBOX("strongbox"), TEE("tee") }
  enum class Outcome(val value: String) { SUCCESS("success"), FAILURE("failure") }
  enum class AttestationLevel(val value: String) { STRONGBOX("strongbox"), TEE("tee"), SOFTWARE("software"), UNKNOWN("unknown") }
  enum class SafeErrorCode(val value: String) {
    NETWORK_UNAVAILABLE("network_unavailable"),
    INVALID_SERVER_RESPONSE("invalid_server_response"),
    VERIFIER_REJECTED("verifier_rejected"),
    UNKNOWN("unknown")
  }

  fun enrollmentStarted(type: OperationType) = PostHog.capture("trustmesh_enrollment_started", properties = mapOf("operation_type" to type.value))
  fun enrollmentCompleted(outcome: Outcome) = PostHog.capture("trustmesh_enrollment_completed", properties = mapOf("result" to outcome.value))
  fun attestationResult(level: AttestationLevel) = PostHog.capture("trustmesh_attestation_result", properties = mapOf("attestation_level" to level.value))
  fun verificationCompleted(outcome: Outcome, durationMs: Long) = PostHog.capture("trustmesh_verification_completed", properties = mapOf("result" to outcome.value, "duration_ms" to durationMs.coerceIn(0L, 300000L)))
  fun errorOccurred(code: SafeErrorCode) = PostHog.capture("trustmesh_error_occurred", properties = mapOf("error_code" to code.value))
}
