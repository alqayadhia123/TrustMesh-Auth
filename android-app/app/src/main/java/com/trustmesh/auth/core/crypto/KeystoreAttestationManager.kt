package com.trustmesh.auth.core.crypto

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import com.trustmesh.auth.core.model.CertificateSummary
import com.trustmesh.auth.core.model.EnrolledKeyRecord
import com.trustmesh.auth.core.model.RequestedKeyTier
import com.trustmesh.auth.core.model.SecurityLevel
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.Signature
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.text.SimpleDateFormat
import java.util.Base64
import java.util.Locale
import java.util.TimeZone

data class HardwareProbeResult(
  val strongBoxFeatureSupported: Boolean,
  val strongBoxAvailable: Boolean,
  val strongBoxUnsupportedReason: String?,
  val teeAvailable: Boolean,
  val teeStatusDetail: String,
  val keystoreAvailable: Boolean,
)

class KeystoreAttestationManager(private val context: Context) {

  companion object {
    const val ANDROID_KEYSTORE = "AndroidKeyStore"
    const val KEY_ALIAS_STRONGBOX = "trustmesh_attestation_p256_strongbox"
    const val KEY_ALIAS_TEE = "trustmesh_attestation_p256_tee"
    const val EC_CURVE = "secp256r1"
    const val SIGNATURE_ALGORITHM = "SHA256withECDSA"
  }

  fun probeHardwareCapabilities(): HardwareProbeResult {
    val keystoreAvailable = try {
      KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
      true
    } catch (_: Exception) {
      false
    }

    val strongBoxFeatureSupported =
      Build.VERSION.SDK_INT >= Build.VERSION_CODES.P &&
        context.packageManager.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)

    val strongBoxUnsupportedReason: String? =
      when {
        Build.VERSION.SDK_INT < Build.VERSION_CODES.P ->
          "Android API ${Build.VERSION.SDK_INT} is below API 28 (StrongBox introduced in Android 9)."
        !strongBoxFeatureSupported ->
          "PackageManager reports FEATURE_STRONGBOX_KEYSTORE = false on this device."
        else -> null
      }

    // Note: Do not generate or overwrite user keys during passive capability inspection;
    // actual StrongBox vs TEE key generation is tested explicitly on user request without silent fallback.
    val teeAvailable = keystoreAvailable
    val teeDetail =
      if (teeAvailable) {
        "AndroidKeyStore provider available; TEE backing will be verified via KeyInfo & X.509 attestation upon key generation."
      } else {
        "AndroidKeyStore provider could not be initialized."
      }

    return HardwareProbeResult(
      strongBoxFeatureSupported = strongBoxFeatureSupported,
      strongBoxAvailable = strongBoxFeatureSupported && keystoreAvailable,
      strongBoxUnsupportedReason = strongBoxUnsupportedReason,
      teeAvailable = teeAvailable,
      teeStatusDetail = teeDetail,
      keystoreAvailable = keystoreAvailable,
    )
  }

  /**
   * Generates a P-256 hardware-attested key in Android Keystore.
   * Never silently falls back from StrongBox to TEE and never labels TEE/Software as StrongBox.
   */
  fun generateAttestedKey(
    requestedTier: RequestedKeyTier,
    challengeBytes: ByteArray,
  ): Result<EnrolledKeyRecord> {
    if (challengeBytes.isEmpty()) {
      return Result.failure(IllegalArgumentException("Attestation challenge must not be empty."))
    }
    if (requestedTier == RequestedKeyTier.STRONGBOX) {
      if (Build.VERSION.SDK_INT < Build.VERSION_CODES.P) {
        return Result.failure(
          IllegalStateException("StrongBox requires Android 9 (API 28+); current API is ${Build.VERSION.SDK_INT}. No silent fallback performed.")
        )
      }
      if (!context.packageManager.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)) {
        return Result.failure(
          IllegalStateException("Device does not advertise FEATURE_STRONGBOX_KEYSTORE. Select TEE explicitly if permitted; no silent fallback performed.")
        )
      }
    }

    val alias =
      if (requestedTier == RequestedKeyTier.STRONGBOX) KEY_ALIAS_STRONGBOX else KEY_ALIAS_TEE

    return try {
      val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
      if (keyStore.containsAlias(alias)) {
        keyStore.deleteEntry(alias)
      }

      val kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, ANDROID_KEYSTORE)
      val specBuilder = KeyGenParameterSpec.Builder(
        alias,
        KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY,
      )
        .setAlgorithmParameterSpec(ECGenParameterSpec(EC_CURVE))
        .setDigests(KeyProperties.DIGEST_SHA256)
        .setAttestationChallenge(challengeBytes)
        .setUserAuthenticationRequired(true)
        .setInvalidatedByBiometricEnrollment(true)

      if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
        specBuilder.setUserAuthenticationParameters(
          0, // 0 seconds: enforce per-operation authentication
          KeyProperties.AUTH_BIOMETRIC_STRONG,
        )
      } else {
        @Suppress("DEPRECATION")
        specBuilder.setUserAuthenticationValidityDurationSeconds(-1)
      }

      if (requestedTier == RequestedKeyTier.STRONGBOX && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
        specBuilder.setIsStrongBoxBacked(true)
      }

      kpg.initialize(specBuilder.build())
      val keyPair = kpg.generateKeyPair()

      val rawChain = keyStore.getCertificateChain(alias)
        ?: return Result.failure(IllegalStateException("Keystore returned null attestation certificate chain."))
      val x509Chain = rawChain.map { it as X509Certificate }

      val keyFactory = KeyFactory.getInstance(keyPair.private.algorithm, ANDROID_KEYSTORE)
      val keyInfo = keyFactory.getKeySpec(keyPair.private, KeyInfo::class.java)

      val parsedExt = AndroidAttestationExtensionParser.parseFromCertificate(x509Chain.first())
      val keyInfoClassification = classifyKeyInfoSecurityLevel(keyInfo)
      val observedLevel =
        if (parsedExt.attestationSecurityLevel != SecurityLevel.UNKNOWN) {
          parsedExt.attestationSecurityLevel
        } else {
          keyInfoClassification.first
        }

      val policyFailureReason = determineHardwarePolicyFailure(
        requestedTier = requestedTier,
        observedLevel = observedLevel,
        keyInfo = keyInfo,
        parsedExtPresent = parsedExt.rawExtensionPresent,
      )

      val isoFmt = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss'Z'", Locale.US).apply {
        timeZone = TimeZone.getTimeZone("UTC")
      }

      val certSummaries = x509Chain.mapIndexed { idx, cert ->
        val role = when (idx) {
          0 -> "Leaf (Attested Key)"
          x509Chain.lastIndex -> "Root CA"
          else -> "Intermediate CA #$idx"
        }
        CertificateSummary(
          indexLeafFirst = idx,
          role = role,
          subjectDn = cert.subjectX500Principal.name,
          issuerDn = cert.issuerX500Principal.name,
          serialNumberHex = cert.serialNumber.toString(16).lowercase(),
          notBeforeIso = isoFmt.format(cert.notBefore),
          notAfterIso = isoFmt.format(cert.notAfter),
          sha256Fingerprint = sha256Hex(cert.encoded),
          publicKeyAlgorithm = cert.publicKey.algorithm,
        )
      }

      val spkiBytes = keyPair.public.encoded
      val record = EnrolledKeyRecord(
        alias = alias,
        requestedTier = requestedTier,
        observedSecurityLevel = observedLevel,
        keyInfoInsideSecureHardware = keyInfo.isInsideSecureHardwareCompatibility(),
        keyInfoSecurityLevelLabel = keyInfoClassification.second,
        publicKeySpkiBase64 = Base64.getEncoder().encodeToString(spkiBytes),
        publicKeySpkiSha256 = sha256Hex(spkiBytes),
        certificateChainBase64 = x509Chain.map { Base64.getEncoder().encodeToString(it.encoded) },
        certificateSummaries = certSummaries,
        parsedExtension = parsedExt,
        createdAtEpochMs = System.currentTimeMillis(),
        policyFailureReason = policyFailureReason,
      )

      Result.success(record)
    } catch (e: StrongBoxUnavailableException) {
      Result.failure(
        IllegalStateException("StrongBoxUnavailableException: Hardware StrongBox HSM could not generate key (${e.message}). No silent fallback to TEE.", e)
      )
    } catch (e: Exception) {
      Result.failure(
        IllegalStateException("Key generation failed (${e::class.simpleName}): ${e.message}", e)
      )
    }
  }

  fun createSigningSignature(alias: String): Result<Signature> =
    try {
      val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
      val entry = keyStore.getEntry(alias, null) as? KeyStore.PrivateKeyEntry
        ?: return Result.failure(IllegalStateException("No PrivateKeyEntry found for alias $alias"))
      val signature = Signature.getInstance(SIGNATURE_ALGORITHM)
      signature.initSign(entry.privateKey)
      Result.success(signature)
    } catch (e: Exception) {
      Result.failure(e)
    }

  fun verifySignatureLocally(alias: String, challengeBytes: ByteArray, signatureBytes: ByteArray): Boolean =
    try {
      val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
      val entry = keyStore.getEntry(alias, null) as? KeyStore.PrivateKeyEntry
      if (entry == null) {
        false
      } else {
        Signature.getInstance(SIGNATURE_ALGORITHM).run {
          initVerify(entry.certificate.publicKey)
          update(challengeBytes)
          verify(signatureBytes)
        }
      }
    } catch (_: Exception) {
      false
    }

  private fun classifyKeyInfoSecurityLevel(keyInfo: KeyInfo): Pair<SecurityLevel, String> {
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
      return when (keyInfo.securityLevel) {
        KeyProperties.SECURITY_LEVEL_STRONGBOX ->
          SecurityLevel.STRONGBOX to "SECURITY_LEVEL_STRONGBOX"
        KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT ->
          SecurityLevel.TEE to "SECURITY_LEVEL_TRUSTED_ENVIRONMENT"
        KeyProperties.SECURITY_LEVEL_SOFTWARE ->
          SecurityLevel.SOFTWARE to "SECURITY_LEVEL_SOFTWARE"
        KeyProperties.SECURITY_LEVEL_UNKNOWN_SECURE ->
          SecurityLevel.TEE to "SECURITY_LEVEL_UNKNOWN_SECURE"
        else ->
          SecurityLevel.UNKNOWN to "SECURITY_LEVEL_UNKNOWN (${keyInfo.securityLevel})"
      }
    }
    @Suppress("DEPRECATION")
    val inHardware = keyInfo.isInsideSecureHardware
    return if (inHardware) {
      SecurityLevel.TEE to "isInsideSecureHardware=true (pre-API 31)"
    } else {
      SecurityLevel.SOFTWARE to "isInsideSecureHardware=false (Software)"
    }
  }

  @Suppress("DEPRECATION")
  private fun KeyInfo.isInsideSecureHardwareCompatibility(): Boolean =
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
      securityLevel == KeyProperties.SECURITY_LEVEL_STRONGBOX ||
        securityLevel == KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT ||
        securityLevel == KeyProperties.SECURITY_LEVEL_UNKNOWN_SECURE
    } else {
      isInsideSecureHardware
    }

  private fun determineHardwarePolicyFailure(
    requestedTier: RequestedKeyTier,
    observedLevel: SecurityLevel,
    keyInfo: KeyInfo,
    parsedExtPresent: Boolean,
  ): String? {
    if (!parsedExtPresent) {
      return "Leaf certificate lacks Android Key Attestation extension (1.3.6.1.4.1.11129.2.1.17)."
    }
    if (observedLevel == SecurityLevel.SOFTWARE) {
      return "Security policy failure: Key downgraded to SOFTWARE-backed storage; hardware backing is required."
    }
    if (requestedTier == RequestedKeyTier.STRONGBOX && observedLevel != SecurityLevel.STRONGBOX) {
      return "StrongBox was requested, but observed security level is ${observedLevel.displayName}."
    }
    if (!keyInfo.isInsideSecureHardwareCompatibility()) {
      return "KeyInfo reports key is not inside secure hardware."
    }
    return null
  }

  private fun sha256Hex(bytes: ByteArray): String =
    MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }
}
