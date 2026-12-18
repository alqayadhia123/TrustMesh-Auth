package com.trustmesh.auth.ui

import android.app.Application
import android.os.Build
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.trustmesh.auth.core.crypto.ApkIdentityInspector
import com.trustmesh.auth.core.crypto.AttestationPolicyConfig
import com.trustmesh.auth.core.crypto.AttestationPolicyVerifier
import com.trustmesh.auth.core.crypto.BiometricAuthController
import com.trustmesh.auth.core.crypto.BiometricSigningOutcome
import com.trustmesh.auth.core.crypto.KeystoreAttestationManager
import com.trustmesh.auth.core.crypto.LocalPolicyEvaluation
import com.trustmesh.auth.core.export.EvidenceSanitizer
import com.trustmesh.auth.core.model.ApkIdentityInfo
import com.trustmesh.auth.core.model.AttestationChallenge
import com.trustmesh.auth.core.model.BiometricSignatureResult
import com.trustmesh.auth.core.model.ChallengeSource
import com.trustmesh.auth.core.model.DeviceCapabilityReport
import com.trustmesh.auth.core.model.EnrolledKeyRecord
import com.trustmesh.auth.core.model.PipelineState
import com.trustmesh.auth.core.model.RequestedKeyTier
import com.trustmesh.auth.core.model.SanitizedEvidencePayload
import com.trustmesh.auth.core.model.SecurityLevel
import com.trustmesh.auth.core.model.ServerVerificationResult
import com.trustmesh.auth.core.network.ServerConfigRepository
import com.trustmesh.auth.core.network.ServerUrlValidation
import com.trustmesh.auth.core.network.ServerUrlValidator
import com.trustmesh.auth.core.network.TrustMeshNetworkClient
import com.trustmesh.auth.core.network.VerifyEvidenceRequestDto
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.security.Signature
import java.util.Base64

data class TrustMeshUiState(
  val pipelineState: PipelineState = PipelineState.NOT_STARTED,
  val apkIdentity: ApkIdentityInfo? = null,
  val capabilities: DeviceCapabilityReport? = null,
  val serverUrlInput: String = ServerUrlValidator.DEFAULT_EMULATOR_BASE_URL,
  val serverUrlValidation: ServerUrlValidation = ServerUrlValidator.validate(ServerUrlValidator.DEFAULT_EMULATOR_BASE_URL),
  val requestedKeyTier: RequestedKeyTier = RequestedKeyTier.STRONGBOX,
  val challenge: AttestationChallenge? = null,
  val isFetchingChallenge: Boolean = false,
  val challengeError: String? = null,
  val isGeneratingKey: Boolean = false,
  val enrolledKey: EnrolledKeyRecord? = null,
  val keyGenerationError: String? = null,
  val biometricSignature: BiometricSignatureResult? = null,
  val biometricStatusMessage: String? = null,
  val isBiometricFailure: Boolean = false,
  val isSubmittingVerification: Boolean = false,
  val serverVerification: ServerVerificationResult? = null,
  val localPreFlightEvaluation: LocalPolicyEvaluation? = null,
  val sanitizedEvidenceJson: String? = null,
  val evidenceRedactionPassed: Boolean = false,
  val minAppVersionCode: Long = 1L,
  val auditLog: List<String> = emptyList(),
)

class TrustMeshViewModel(application: Application) : AndroidViewModel(application) {

  private val keystoreManager = KeystoreAttestationManager(application)
  private val serverConfigRepo = ServerConfigRepository(application)
  private val networkClient = TrustMeshNetworkClient()

  private val _uiState = MutableStateFlow(TrustMeshUiState())
  val uiState: StateFlow<TrustMeshUiState> = _uiState.asStateFlow()

  init {
    viewModelScope.launch {
      val savedUrl = serverConfigRepo.serverBaseUrlFlow.first()
      _uiState.update {
        it.copy(
          serverUrlInput = savedUrl,
          serverUrlValidation = ServerUrlValidator.validate(savedUrl),
        )
      }
      refreshCapabilitiesAndIdentity()
    }
  }

  fun refreshCapabilitiesAndIdentity() {
    viewModelScope.launch {
      val ctx = getApplication<Application>()
      val identity = withContext(Dispatchers.Default) { ApkIdentityInspector.inspect(ctx) }
      val hwProbe = withContext(Dispatchers.Default) { keystoreManager.probeHardwareCapabilities() }
      val bioCap = BiometricAuthController.inspectCapability(ctx)

      val report = DeviceCapabilityReport(
        androidApiLevel = Build.VERSION.SDK_INT,
        androidRelease = Build.VERSION.RELEASE ?: "unknown",
        deviceManufacturer = Build.MANUFACTURER ?: "unknown",
        deviceModel = Build.MODEL ?: "unknown",
        keystoreAvailable = hwProbe.keystoreAvailable,
        strongBoxFeatureSupported = hwProbe.strongBoxFeatureSupported,
        strongBoxAvailable = hwProbe.strongBoxAvailable,
        strongBoxUnsupportedReason = hwProbe.strongBoxUnsupportedReason,
        teeAvailable = hwProbe.teeAvailable,
        teeStatusDetail = hwProbe.teeStatusDetail,
        biometricCapability = bioCap,
      )

      _uiState.update { state ->
        val nextPipeline =
          if (state.pipelineState == PipelineState.NOT_STARTED) PipelineState.CAPABILITY_CHECKED
          else state.pipelineState
        state.copy(
          apkIdentity = identity,
          capabilities = report,
          pipelineState = nextPipeline,
          minAppVersionCode = identity.versionCode,
          auditLog = appendLog(
            state.auditLog,
            "Capability scan: API ${report.androidApiLevel}, StrongBox=${report.strongBoxAvailable}, BiometricStrong=${bioCap.isStrongAvailable}",
          ),
        )
      }
      rebuildEvidenceAndPreFlight()
    }
  }

  fun updateServerUrl(newUrl: String) {
    val validation = ServerUrlValidator.validate(newUrl)
    _uiState.update {
      it.copy(
        serverUrlInput = newUrl,
        serverUrlValidation = validation,
      )
    }
    if (validation is ServerUrlValidation.Valid) {
      viewModelScope.launch { serverConfigRepo.saveServerBaseUrl(newUrl) }
    }
  }

  fun selectRequestedKeyTier(tier: RequestedKeyTier) {
    _uiState.update {
      it.copy(
        requestedKeyTier = tier,
        keyGenerationError = null,
      )
    }
  }

  fun fetchServerChallenge() {
    val currentUrl = _uiState.value.serverUrlInput
    viewModelScope.launch {
      _uiState.update {
        it.copy(
          isFetchingChallenge = true,
          challengeError = null,
        )
      }
      val result = networkClient.fetchServerChallenge(currentUrl)
      result.fold(
        onSuccess = { challenge ->
          _uiState.update { state ->
            state.copy(
              isFetchingChallenge = false,
              challenge = challenge,
              challengeError = null,
              enrolledKey = null,
              biometricSignature = null,
              serverVerification = null,
              pipelineState = PipelineState.CHALLENGE_FETCHED,
              auditLog = appendLog(
                state.auditLog,
                "Fetched server challenge (${challenge.challengeBytes.size} bytes, id=${challenge.challengeId ?: "none"}).",
              ),
            )
          }
          rebuildEvidenceAndPreFlight()
        },
        onFailure = { error ->
          _uiState.update { state ->
            state.copy(
              isFetchingChallenge = false,
              challengeError = error.message ?: "Unable to fetch server challenge.",
              auditLog = appendLog(state.auditLog, "Challenge fetch failed: ${error.message}"),
            )
          }
        },
      )
    }
  }

  fun applyManualChallengeBase64(base64Input: String) {
    val cleaned = base64Input.trim()
    if (cleaned.isEmpty()) {
      _uiState.update { it.copy(challengeError = "Enter a Base64 server-issued challenge.") }
      return
    }
    try {
      val bytes = Base64.getDecoder().decode(cleaned)
      if (bytes.size < 8) {
        _uiState.update { it.copy(challengeError = "Challenge must be at least 8 bytes.") }
        return
      }
      val challenge = AttestationChallenge(
        challengeBytes = bytes,
        challengeBase64 = Base64.getEncoder().encodeToString(bytes),
        challengeHex = bytes.joinToString("") { "%02x".format(it) },
        challengeId = null,
        issuedAtEpochMs = System.currentTimeMillis(),
        expiresAtEpochMs = null,
        source = ChallengeSource.MANUAL_INPUT,
      )
      _uiState.update { state ->
        state.copy(
          challenge = challenge,
          challengeError = null,
          enrolledKey = null,
          biometricSignature = null,
          serverVerification = null,
          pipelineState = PipelineState.CHALLENGE_FETCHED,
          auditLog = appendLog(state.auditLog, "Loaded manual Base64 challenge (${bytes.size} bytes)."),
        )
      }
      rebuildEvidenceAndPreFlight()
    } catch (e: Exception) {
      _uiState.update { it.copy(challengeError = "Invalid Base64 challenge: ${e.message}") }
    }
  }

  fun generateAttestedKey() {
    val challenge = _uiState.value.challenge
    if (challenge == null) {
      _uiState.update { it.copy(keyGenerationError = "Fetch a fresh server challenge before generating a key.") }
      return
    }
    val tier = _uiState.value.requestedKeyTier
    viewModelScope.launch {
      _uiState.update {
        it.copy(
          isGeneratingKey = true,
          keyGenerationError = null,
          biometricSignature = null,
          serverVerification = null,
        )
      }
      val result = withContext(Dispatchers.Default) {
        keystoreManager.generateAttestedKey(tier, challenge.challengeBytes)
      }
      result.fold(
        onSuccess = { record ->
          _uiState.update { state ->
            val nextStage =
              if (record.hasHardwareFailure) PipelineState.KEY_POLICY_FAILED
              else PipelineState.KEY_GENERATED
            state.copy(
              isGeneratingKey = false,
              enrolledKey = record,
              keyGenerationError = record.policyFailureReason,
              pipelineState = nextStage,
              auditLog = appendLog(
                state.auditLog,
                "Key generated (requested=${tier.name}, observed=${record.observedSecurityLevel.wireName}, chain=${record.certificateChainBase64.size} certs).",
              ),
            )
          }
          rebuildEvidenceAndPreFlight()
        },
        onFailure = { error ->
          _uiState.update { state ->
            state.copy(
              isGeneratingKey = false,
              enrolledKey = null,
              keyGenerationError = error.message ?: "Key generation failed.",
              pipelineState = PipelineState.KEY_POLICY_FAILED,
              auditLog = appendLog(state.auditLog, "Key generation failure: ${error.message}"),
            )
          }
          rebuildEvidenceAndPreFlight()
        },
      )
    }
  }

  fun prepareBiometricSignatureObject(): Result<Signature> {
    val keyRecord = _uiState.value.enrolledKey
      ?: return Result.failure(IllegalStateException("Generate an attested Keystore key first."))
    return keystoreManager.createSigningSignature(keyRecord.alias)
  }

  fun onBiometricAttemptFailed(message: String) {
    _uiState.update { state ->
      state.copy(
        biometricStatusMessage = message,
        isBiometricFailure = true,
        auditLog = appendLog(state.auditLog, "Biometric mismatch: $message"),
      )
    }
  }

  fun onBiometricOutcome(outcome: BiometricSigningOutcome) {
    val challenge = _uiState.value.challenge ?: return
    val keyRecord = _uiState.value.enrolledKey ?: return

    when (outcome) {
      is BiometricSigningOutcome.Succeeded -> {
        val localVerify = keystoreManager.verifySignatureLocally(
          alias = keyRecord.alias,
          challengeBytes = challenge.challengeBytes,
          signatureBytes = outcome.signatureBytes,
        )
        val result = BiometricSignatureResult(
          signatureBase64 = Base64.getEncoder().encodeToString(outcome.signatureBytes),
          signatureHex = outcome.signatureBytes.joinToString("") { "%02x".format(it) },
          algorithm = KeystoreAttestationManager.SIGNATURE_ALGORITHM,
          challengeBase64 = challenge.challengeBase64,
          localPublicKeyVerified = localVerify,
          signedAtEpochMs = System.currentTimeMillis(),
        )
        _uiState.update { state ->
          state.copy(
            biometricSignature = result,
            biometricStatusMessage =
              if (localVerify) "Per-operation BIOMETRIC_STRONG signature verified locally against leaf SPKI."
              else "Signed with Keystore, but local SPKI signature check failed.",
            isBiometricFailure = !localVerify,
            pipelineState = if (keyRecord.hasHardwareFailure) PipelineState.KEY_POLICY_FAILED else PipelineState.BIOMETRIC_SIGNED,
            auditLog = appendLog(state.auditLog, "Biometric signing succeeded (localVerify=$localVerify)."),
          )
        }
        rebuildEvidenceAndPreFlight()
      }
      is BiometricSigningOutcome.Cancelled -> {
        _uiState.update { state ->
          state.copy(
            biometricSignature = null,
            biometricStatusMessage = "Authentication cancelled (${outcome.code}): ${outcome.message}",
            isBiometricFailure = true,
            pipelineState = PipelineState.BIOMETRIC_CANCELLED,
            auditLog = appendLog(state.auditLog, "Biometric cancelled (${outcome.code}): ${outcome.message}"),
          )
        }
      }
      is BiometricSigningOutcome.Error -> {
        _uiState.update { state ->
          state.copy(
            biometricSignature = null,
            biometricStatusMessage = "Biometric error (${outcome.code}): ${outcome.message}",
            isBiometricFailure = true,
            pipelineState = PipelineState.BIOMETRIC_CANCELLED,
            auditLog = appendLog(state.auditLog, "Biometric error (${outcome.code}): ${outcome.message}"),
          )
        }
      }
      is BiometricSigningOutcome.BiometricRejected -> {
        onBiometricAttemptFailed(outcome.attemptMessage)
      }
    }
  }

  fun submitEvidenceToVerifier() {
    val state = _uiState.value
    val identity = state.apkIdentity ?: return
    val caps = state.capabilities ?: return
    val challenge = state.challenge ?: return
    val key = state.enrolledKey ?: return
    val sig = state.biometricSignature ?: return

    viewModelScope.launch {
      _uiState.update { it.copy(isSubmittingVerification = true) }

      val requestDto = VerifyEvidenceRequestDto(
        schemaVersion = "trustmesh.attestation.v1",
        packageName = identity.applicationId,
        appVersionName = identity.versionName,
        appVersionCode = identity.versionCode,
        signingCertificateSha256 = identity.primarySigningCertSha256,
        signingCertificateIsDebug = identity.isDebugCertificateSubject || identity.isDebuggableFlag,
        deviceModel = caps.safeDeviceModelLabel,
        androidApiLevel = caps.androidApiLevel,
        strongBoxSupported = caps.strongBoxFeatureSupported,
        requestedSecurityLevel = key.requestedTier.name,
        observedSecurityLevel = key.observedSecurityLevel.wireName,
        challengeBase64 = challenge.challengeBase64,
        challengeId = challenge.challengeId,
        signatureAlgorithm = sig.algorithm,
        signatureBase64 = sig.signatureBase64,
        publicKeySpkiBase64 = key.publicKeySpkiBase64,
        certificateChainBase64 = key.certificateChainBase64,
      )

      val result = networkClient.submitVerification(state.serverUrlInput, requestDto)
      _uiState.update { cur ->
        val nextStage = when {
          result.verified -> PipelineState.SERVER_VERIFIED
          result.isTransportOrProtocolError -> PipelineState.VERIFIER_ERROR
          else -> PipelineState.SERVER_REJECTED
        }
        cur.copy(
          isSubmittingVerification = false,
          serverVerification = result,
          pipelineState = nextStage,
          auditLog = appendLog(
            cur.auditLog,
            "Verifier result: ${result.statusLabel} (observed=${result.observedSecurityLevel.wireName}, http=${result.httpStatusCode}).",
          ),
        )
      }
    }
  }

  private fun rebuildEvidenceAndPreFlight() {
    val state = _uiState.value
    val identity = state.apkIdentity
    val caps = state.capabilities
    val challenge = state.challenge
    val key = state.enrolledKey
    val sig = state.biometricSignature

    if (identity == null || caps == null || challenge == null || key == null) {
      _uiState.update {
        it.copy(
          sanitizedEvidenceJson = null,
          evidenceRedactionPassed = false,
          localPreFlightEvaluation = null,
        )
      }
      return
    }

    val payload = SanitizedEvidencePayload(
      packageName = identity.applicationId,
      appVersionName = identity.versionName,
      appVersionCode = identity.versionCode,
      signingCertificateSha256 = identity.primarySigningCertSha256,
      signingCertificateIsDebug = identity.isDebugCertificateSubject || identity.isDebuggableFlag,
      deviceModel = caps.safeDeviceModelLabel,
      androidApiLevel = caps.androidApiLevel,
      strongBoxSupported = caps.strongBoxFeatureSupported,
      requestedSecurityLevel = key.requestedTier.name,
      observedSecurityLevel = key.observedSecurityLevel.wireName,
      challengeBase64 = challenge.challengeBase64,
      challengeHex = challenge.challengeHex,
      challengeSource = challenge.source.name,
      signatureAlgorithm = sig?.algorithm ?: KeystoreAttestationManager.SIGNATURE_ALGORITHM,
      signatureBase64 = sig?.signatureBase64,
      publicKeySpkiBase64 = key.publicKeySpkiBase64,
      certificateChainLeafFirstBase64 = key.certificateChainBase64,
      generatedAtEpochMs = System.currentTimeMillis(),
    )

    val json = EvidenceSanitizer.toSanitizedPrettyJson(payload)
    val redactionOk = !EvidenceSanitizer.containsForbiddenSensitiveKeys(json)

    val preFlight = AttestationPolicyVerifier.evaluate(
      certificateChainBase64 = key.certificateChainBase64,
      publicKeySpkiBase64 = key.publicKeySpkiBase64,
      signatureBase64 = sig?.signatureBase64,
      config = AttestationPolicyConfig(
        expectedPackageName = identity.applicationId,
        expectedSigningCertSha256 = identity.primarySigningCertSha256,
        minAppVersionCode = state.minAppVersionCode,
        expectedChallengeBytes = challenge.challengeBytes,
        challengeIssuedAtEpochMs = challenge.issuedAtEpochMs,
        requireStrongBox = key.requestedTier == RequestedKeyTier.STRONGBOX,
        requireVerifiedBoot = true,
        requireLockedDevice = true,
      ),
    )

    _uiState.update {
      it.copy(
        sanitizedEvidenceJson = json,
        evidenceRedactionPassed = redactionOk,
        localPreFlightEvaluation = preFlight,
      )
    }
  }

  private fun appendLog(current: List<String>, entry: String): List<String> =
    (listOf(entry) + current).take(25)
}
