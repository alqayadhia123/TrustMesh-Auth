package com.trustmesh.auth.core.network

import com.trustmesh.auth.core.model.AttestationChallenge
import com.trustmesh.auth.core.model.ChallengeSource
import com.trustmesh.auth.core.model.PolicyCheckItem
import com.trustmesh.auth.core.model.SecurityLevel
import com.trustmesh.auth.core.model.ServerVerificationResult
import com.squareup.moshi.Moshi
import com.squareup.moshi.kotlin.reflect.KotlinJsonAdapterFactory
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.logging.HttpLoggingInterceptor
import java.util.Base64
import java.util.concurrent.TimeUnit

class TrustMeshNetworkClient(
  private val okHttpClient: OkHttpClient = buildDefaultSecureClient(),
) {
  private val moshi: Moshi = Moshi.Builder().addLast(KotlinJsonAdapterFactory()).build()
  private val challengeAdapter = moshi.adapter(ChallengeResponseDto::class.java)
  private val verifyRequestAdapter = moshi.adapter(VerifyEvidenceRequestDto::class.java)
  private val verifyResponseAdapter = moshi.adapter(VerifyEvidenceResponseDto::class.java)

  companion object {
    private val JSON_MEDIA_TYPE = "application/json; charset=utf-8".toMediaType()

    /**
     * Uses system default SSLSocketFactory and HostnameVerifier.
     * Never disables certificate validation or hostname verification.
     */
    fun buildDefaultSecureClient(): OkHttpClient {
      val logger = HttpLoggingInterceptor().apply {
        level = HttpLoggingInterceptor.Level.BASIC
      }
      return OkHttpClient.Builder()
        .connectTimeout(15, TimeUnit.SECONDS)
        .readTimeout(20, TimeUnit.SECONDS)
        .writeTimeout(20, TimeUnit.SECONDS)
        .addInterceptor(logger)
        .build()
    }
  }

  suspend fun fetchServerChallenge(baseUrlInput: String): Result<AttestationChallenge> =
    withContext(Dispatchers.IO) {
      val validation = ServerUrlValidator.validate(baseUrlInput)
      if (validation is ServerUrlValidation.Invalid) {
        return@withContext Result.failure(IllegalArgumentException(validation.reason))
      }
      val valid = validation as ServerUrlValidation.Valid

      val request = Request.Builder()
        .url(valid.challengeUrl)
        .get()
        .header("Accept", "application/json")
        .build()

      try {
        okHttpClient.newCall(request).execute().use { response ->
          val bodyString = response.body?.string().orEmpty()
          if (!response.isSuccessful) {
            return@withContext Result.failure(
              IllegalStateException("Challenge endpoint HTTP ${response.code}: ${bodyString.take(200)}")
            )
          }
          val dto = challengeAdapter.fromJson(bodyString)
            ?: return@withContext Result.failure(IllegalStateException("Empty challenge JSON from server."))
          val b64 = dto.challengeBase64 ?: dto.challenge
            ?: return@withContext Result.failure(IllegalStateException("Server response missing challengeBase64."))

          val rawBytes = Base64.getDecoder().decode(b64)
          if (rawBytes.isEmpty()) {
            return@withContext Result.failure(IllegalStateException("Server returned zero-length challenge."))
          }
          Result.success(
            AttestationChallenge(
              challengeBytes = rawBytes,
              challengeBase64 = Base64.getEncoder().encodeToString(rawBytes),
              challengeHex = rawBytes.joinToString("") { "%02x".format(it) },
              challengeId = dto.challengeId,
              issuedAtEpochMs = dto.issuedAtEpochMs ?: System.currentTimeMillis(),
              expiresAtEpochMs = dto.expiresAtEpochMs,
              source = ChallengeSource.SERVER_ISSUED,
            )
          )
        }
      } catch (e: Exception) {
        Result.failure(
          IllegalStateException("Failed to fetch challenge from ${valid.challengeUrl}: ${e.message}", e)
        )
      }
    }

  suspend fun submitVerification(
    baseUrlInput: String,
    payload: VerifyEvidenceRequestDto,
  ): ServerVerificationResult = withContext(Dispatchers.IO) {
    val validation = ServerUrlValidator.validate(baseUrlInput)
    if (validation is ServerUrlValidation.Invalid) {
      return@withContext ServerVerificationResult(
        verified = false,
        statusLabel = "INVALID SERVER URL",
        observedSecurityLevel = SecurityLevel.UNKNOWN,
        failureReasons = listOf(validation.reason),
        policyChecks = emptyList(),
        verifierUrl = baseUrlInput,
        httpStatusCode = null,
        serverRequestId = null,
        serverTimestamp = null,
        isTransportOrProtocolError = true,
      )
    }
    val valid = validation as ServerUrlValidation.Valid
    val jsonBody = verifyRequestAdapter.toJson(payload)

    val request = Request.Builder()
      .url(valid.verifyUrl)
      .post(jsonBody.toRequestBody(JSON_MEDIA_TYPE))
      .header("Accept", "application/json")
      .build()

    try {
      okHttpClient.newCall(request).execute().use { response ->
        val rawBody = response.body?.string().orEmpty()
        val parsed = try {
          if (rawBody.isNotBlank()) verifyResponseAdapter.fromJson(rawBody) else null
        } catch (_: Exception) {
          null
        }

        if (parsed != null) {
          val wireLevel = parsed.observedSecurityLevel ?: parsed.securityLevel
          val parsedLevel = parseSecurityLevel(wireLevel)
          val reasons = buildList {
            addAll(parsed.failureReasons)
            if (!parsed.reason.isNullOrBlank() && parsed.reason !in parsed.failureReasons) {
              add(parsed.reason)
            }
          }
          val isVerified = response.isSuccessful && parsed.verified
          return@withContext ServerVerificationResult(
            verified = isVerified,
            statusLabel = when {
              isVerified -> parsed.status ?: "VERIFIED"
              else -> parsed.status ?: "REJECTED"
            },
            observedSecurityLevel = parsedLevel,
            failureReasons = if (!isVerified && reasons.isEmpty()) {
              listOf("Verifier returned HTTP ${response.code} without explicit failure reason.")
            } else {
              reasons
            },
            policyChecks = parsed.policyChecks.mapIndexed { idx, chk ->
              PolicyCheckItem(
                id = chk.id ?: "server_check_$idx",
                name = chk.name,
                passed = chk.passed,
                detail = chk.detail,
              )
            },
            verifierUrl = valid.verifyUrl,
            httpStatusCode = response.code,
            serverRequestId = parsed.requestId,
            serverTimestamp = parsed.verifiedAt,
            isTransportOrProtocolError = false,
          )
        }

        ServerVerificationResult(
          verified = false,
          statusLabel = "VERIFIER ERROR (HTTP ${response.code})",
          observedSecurityLevel = SecurityLevel.UNKNOWN,
          failureReasons = listOf(
            "Server returned HTTP ${response.code} with non-JSON or empty response: ${rawBody.take(180)}"
          ),
          policyChecks = emptyList(),
          verifierUrl = valid.verifyUrl,
          httpStatusCode = response.code,
          serverRequestId = null,
          serverTimestamp = null,
          isTransportOrProtocolError = true,
        )
      }
    } catch (e: Exception) {
      ServerVerificationResult(
        verified = false,
        statusLabel = "CONNECTION FAILED",
        observedSecurityLevel = SecurityLevel.UNKNOWN,
        failureReasons = listOf(
          "Could not reach ${valid.verifyUrl} (${e::class.simpleName}): ${e.message}"
        ),
        policyChecks = emptyList(),
        verifierUrl = valid.verifyUrl,
        httpStatusCode = null,
        serverRequestId = null,
        serverTimestamp = null,
        isTransportOrProtocolError = true,
      )
    }
  }

  private fun parseSecurityLevel(value: String?): SecurityLevel =
    when (value?.trim()?.uppercase()) {
      "STRONGBOX", "STRONG_BOX" -> SecurityLevel.STRONGBOX
      "TEE", "TRUSTED_ENVIRONMENT" -> SecurityLevel.TEE
      "SOFTWARE" -> SecurityLevel.SOFTWARE
      else -> SecurityLevel.UNKNOWN
    }
}
