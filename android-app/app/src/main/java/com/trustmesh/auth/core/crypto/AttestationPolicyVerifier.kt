package com.trustmesh.auth.core.crypto

import com.trustmesh.auth.core.model.ParsedAttestationExtension
import com.trustmesh.auth.core.model.PolicyCheckItem
import com.trustmesh.auth.core.model.SecurityLevel
import com.trustmesh.auth.core.model.VerifiedBootState
import com.squareup.moshi.Moshi
import com.squareup.moshi.Types
import com.squareup.moshi.kotlin.reflect.KotlinJsonAdapterFactory
import java.io.ByteArrayInputStream
import java.security.KeyFactory
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.spec.X509EncodedKeySpec
import java.util.Base64

data class AttestationPolicyConfig(
  val expectedPackageName: String = "com.trustmesh.auth",
  val expectedSigningCertSha256: String,
  val minAppVersionCode: Long = 1L,
  val expectedChallengeBytes: ByteArray,
  val challengeIssuedAtEpochMs: Long,
  val challengeMaxAgeMs: Long = 5 * 60 * 1000L,
  val nowEpochMs: Long = System.currentTimeMillis(),
  val requireStrongBox: Boolean = false,
  val requireVerifiedBoot: Boolean = true,
  val requireLockedDevice: Boolean = true,
  val crlEntries: Map<String, CrlEntry> = emptyMap(),
)

data class CrlEntry(
  val status: String,
  val reason: String? = null,
  val comment: String? = null,
)

data class LocalPolicyEvaluation(
  val allPassed: Boolean,
  val observedSecurityLevel: SecurityLevel,
  val checks: List<PolicyCheckItem>,
  val failureReasons: List<String>,
)

/**
 * Evaluates the 12 TrustMesh attestation policy rules locally for pre-flight diagnostics and
 * deterministic negative unit testing. Note: Final authoritative verification always comes from
 * the TrustMesh server POST /verify endpoint.
 */
object AttestationPolicyVerifier {

  private const val KM_ALGORITHM_EC = 3
  private const val KM_ORIGIN_GENERATED = 0
  private const val HW_AUTH_BIOMETRIC = 2

  private val moshi: Moshi = Moshi.Builder().addLast(KotlinJsonAdapterFactory()).build()
  private val crlMapType = Types.newParameterizedType(
    Map::class.java,
    String::class.java,
    Any::class.java,
  )

  @Suppress("UNCHECKED_CAST")
  fun parseGoogleCrlJson(crlJson: String): Map<String, CrlEntry> {
    val adapter = moshi.adapter<Map<String, Any?>>(crlMapType)
    val root = adapter.fromJson(crlJson) ?: return emptyMap()
    val entriesObj = root["entries"] as? Map<String, Any?> ?: return emptyMap()
    val result = mutableMapOf<String, CrlEntry>()
    for ((serial, rawEntry) in entriesObj) {
      val obj = rawEntry as? Map<String, Any?> ?: continue
      result[serial.lowercase()] = CrlEntry(
        status = (obj["status"] as? String) ?: "UNKNOWN",
        reason = (obj["reason"] as? String)?.ifBlank { null },
        comment = (obj["comment"] as? String)?.ifBlank { null },
      )
    }
    return result
  }

  fun evaluate(
    certificateChainBase64: List<String>,
    publicKeySpkiBase64: String,
    signatureBase64: String?,
    config: AttestationPolicyConfig,
    overrideExtension: ParsedAttestationExtension? = null,
  ): LocalPolicyEvaluation {
    val checks = mutableListOf<PolicyCheckItem>()
    val failures = mutableListOf<String>()

    fun record(id: String, name: String, passed: Boolean, detail: String) {
      checks.add(PolicyCheckItem(id = id, name = name, passed = passed, detail = detail))
      if (!passed) failures.add("$name: $detail")
    }

    val factory = CertificateFactory.getInstance("X.509")
    val certs: List<X509Certificate> = try {
      certificateChainBase64.map { b64 ->
        val raw = Base64.getDecoder().decode(b64)
        factory.generateCertificate(ByteArrayInputStream(raw)) as X509Certificate
      }
    } catch (e: Exception) {
      record(
        id = "cert_chain",
        name = "Certificate Chain Validity",
        passed = false,
        detail = "Failed to decode X.509 chain: ${e.message}",
      )
      return LocalPolicyEvaluation(
        allPassed = false,
        observedSecurityLevel = SecurityLevel.UNKNOWN,
        checks = checks,
        failureReasons = failures,
      )
    }

    // 5. Certificate chain validity (leaf-first cryptographic signatures)
    val chainValid = validateChainSignatures(certs)
    record(
      id = "cert_chain",
      name = "Certificate Chain Validity",
      passed = chainValid.first,
      detail = chainValid.second,
    )

    val leafCert = certs.firstOrNull()
    val parsedExt = overrideExtension ?: leafCert?.let {
      AndroidAttestationExtensionParser.parseFromCertificate(it)
    }

    val observedLevel = parsedExt?.attestationSecurityLevel ?: SecurityLevel.UNKNOWN

    // 1. Package identity
    val pkgOk = parsedExt?.attestedPackages?.any { it.first == config.expectedPackageName } == true
    val pkgDetail = if (pkgOk) {
      "Attested package ${config.expectedPackageName}"
    } else {
      val found = parsedExt?.attestedPackages?.joinToString { it.first }.orEmpty().ifBlank { "none" }
      "Expected ${config.expectedPackageName}, found $found"
    }
    record("package_identity", "Package Identity", pkgOk, pkgDetail)

    // 2. Signing certificate digest
    val expectedDigest = config.expectedSigningCertSha256.lowercase()
    val digestOk = expectedDigest.isNotBlank() &&
      parsedExt?.attestedSigningDigestsSha256?.any { it.equals(expectedDigest, ignoreCase = true) } == true
    val digestDetail = if (digestOk) {
      "Signing SHA-256 matches ${expectedDigest.take(16)}..."
    } else {
      val found = parsedExt?.attestedSigningDigestsSha256?.joinToString().orEmpty().ifBlank { "none" }
      "Signing digest mismatch (expected ${expectedDigest.take(12)}..., found ${found.take(12)}...)"
    }
    record("signing_digest", "Signing Certificate Digest", digestOk, digestDetail)

    // 3. Minimum app version
    val attestedVersion = parsedExt?.attestedPackages
      ?.firstOrNull { it.first == config.expectedPackageName }
      ?.second
    val versionOk = attestedVersion != null && attestedVersion >= config.minAppVersionCode
    record(
      id = "min_version",
      name = "Minimum App Version",
      passed = versionOk,
      detail = if (versionOk) {
        "Version $attestedVersion >= ${config.minAppVersionCode}"
      } else {
        "Attested version ${attestedVersion ?: "missing"} < required ${config.minAppVersionCode}"
      },
    )

    // 4. Challenge freshness & exact byte match
    val challengeAge = config.nowEpochMs - config.challengeIssuedAtEpochMs
    val challengeFresh = challengeAge in 0..config.challengeMaxAgeMs
    val challengeMatches = parsedExt?.attestationChallengeBytes?.contentEquals(config.expectedChallengeBytes) == true
    val challengeOk = challengeFresh && challengeMatches
    record(
      id = "challenge_freshness",
      name = "Challenge Freshness & Match",
      passed = challengeOk,
      detail = when {
        !challengeMatches -> "Attestation challenge bytes do not match issued challenge"
        !challengeFresh -> "Challenge expired or clock skewed (age=${challengeAge}ms)"
        else -> "Exact challenge matched within freshness window"
      },
    )

    // 6. Google revocation status (CRL serial check, lowercase hex without leading zeros)
    val crlHits = certs.mapNotNull { cert ->
      val serialHex = cert.serialNumber.toString(16).lowercase()
      config.crlEntries[serialHex]?.let { serialHex to it }
    }
    val crlOk = crlHits.isEmpty()
    record(
      id = "google_crl",
      name = "Google Revocation Status",
      passed = crlOk,
      detail = if (crlOk) {
        "No certificates in chain flagged in Google CRL"
      } else {
        crlHits.joinToString { (serial, entry) ->
          "Serial $serial ${entry.status}${entry.reason?.let { " ($it)" }.orEmpty()}"
        }
      },
    )

    // 7. Verified boot
    val bootState = parsedExt?.verifiedBootState ?: VerifiedBootState.UNKNOWN
    val bootOk = !config.requireVerifiedBoot || bootState == VerifiedBootState.VERIFIED
    record(
      id = "verified_boot",
      name = "Verified Boot",
      passed = bootOk,
      detail = "Boot state: ${bootState.displayName}",
    )

    // 8. Locked device
    val deviceLocked = parsedExt?.deviceLocked
    val lockOk = !config.requireLockedDevice || deviceLocked == true
    record(
      id = "locked_device",
      name = "Locked Device",
      passed = lockOk,
      detail = when (deviceLocked) {
        true -> "Bootloader locked"
        false -> "Bootloader UNLOCKED"
        null -> "Device lock state absent in RootOfTrust"
      },
    )

    // 9. Key origin
    val originOk = parsedExt?.keyOrigin == KM_ORIGIN_GENERATED
    record(
      id = "key_origin",
      name = "Key Origin",
      passed = originOk,
      detail = if (originOk) {
        "Key generated inside Keystore (KM_ORIGIN_GENERATED)"
      } else {
        "Unexpected key origin: ${parsedExt?.keyOrigin ?: "missing"}"
      },
    )

    // 10. Security level
    val secLevelOk = when {
      observedLevel == SecurityLevel.SOFTWARE || observedLevel == SecurityLevel.UNKNOWN -> false
      config.requireStrongBox && observedLevel != SecurityLevel.STRONGBOX -> false
      else -> true
    }
    record(
      id = "security_level",
      name = "Hardware Security Level",
      passed = secLevelOk,
      detail = if (secLevelOk) {
        "Observed ${observedLevel.displayName}"
      } else {
        "Observed ${observedLevel.displayName} (required ${if (config.requireStrongBox) "StrongBox" else "TEE or StrongBox"})"
      },
    )

    // 11. Biometric policy
    val authType = parsedExt?.userAuthTypeMask ?: 0
    val hasStrongBiometricAuth = (authType and HW_AUTH_BIOMETRIC) != 0
    val timeoutOk = parsedExt?.authTimeoutSeconds == null || parsedExt.authTimeoutSeconds == 0
    val bioOk = parsedExt != null && !parsedExt.noAuthRequired && hasStrongBiometricAuth && timeoutOk
    record(
      id = "biometric_policy",
      name = "Biometric Auth Policy",
      passed = bioOk,
      detail = if (bioOk) {
        "BIOMETRIC_STRONG enforced per-operation (0s validity)"
      } else {
        "Policy violation (noAuth=${parsedExt?.noAuthRequired}, authMask=$authType, timeout=${parsedExt?.authTimeoutSeconds})"
      },
    )

    // 12. Public key & signature consistency
    val pubKeyConsistency = verifyPublicKeyAndSignature(
      leafCert = leafCert,
      publicKeySpkiBase64 = publicKeySpkiBase64,
      challengeBytes = config.expectedChallengeBytes,
      signatureBase64 = signatureBase64,
      algorithm = parsedExt?.algorithm,
    )
    record(
      id = "pubkey_consistency",
      name = "Public Key & Signature Consistency",
      passed = pubKeyConsistency.first,
      detail = pubKeyConsistency.second,
    )

    return LocalPolicyEvaluation(
      allPassed = failures.isEmpty(),
      observedSecurityLevel = observedLevel,
      checks = checks,
      failureReasons = failures,
    )
  }

  private fun validateChainSignatures(certs: List<X509Certificate>): Pair<Boolean, String> {
    if (certs.isEmpty()) return false to "Empty certificate chain"
    for (i in 0 until certs.size - 1) {
      val child = certs[i]
      val issuer = certs[i + 1]
      if (child.issuerX500Principal != issuer.subjectX500Principal) {
        return false to "Issuer mismatch at cert index $i"
      }
      try {
        child.verify(issuer.publicKey)
      } catch (e: Exception) {
        return false to "Signature verification failed at cert index $i: ${e.message}"
      }
    }
    val root = certs.last()
    if (root.issuerX500Principal == root.subjectX500Principal) {
      try {
        root.verify(root.publicKey)
      } catch (e: Exception) {
        return false to "Root self-signature failed: ${e.message}"
      }
    }
    return true to "Verified ${certs.size}-cert leaf-first chain"
  }

  private fun verifyPublicKeyAndSignature(
    leafCert: X509Certificate?,
    publicKeySpkiBase64: String,
    challengeBytes: ByteArray,
    signatureBase64: String?,
    algorithm: Int?,
  ): Pair<Boolean, String> {
    if (leafCert == null) return false to "Missing leaf certificate"
    if (algorithm != null && algorithm != KM_ALGORITHM_EC) {
      return false to "Expected EC algorithm ($KM_ALGORITHM_EC), found $algorithm"
    }
    val spkiBytes = try {
      Base64.getDecoder().decode(publicKeySpkiBase64)
    } catch (_: Exception) {
      return false to "Invalid SPKI Base64"
    }
    if (!leafCert.publicKey.encoded.contentEquals(spkiBytes)) {
      return false to "Exported SPKI public key does not match leaf certificate public key"
    }
    if (signatureBase64.isNullOrBlank()) {
      return false to "Missing biometric ECDSA signature over challenge"
    }
    return try {
      val parsedPubKey = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(spkiBytes))
      val sigBytes = Base64.getDecoder().decode(signatureBase64)
      val sig = Signature.getInstance("SHA256withECDSA")
      sig.initVerify(parsedPubKey)
      sig.update(challengeBytes)
      if (sig.verify(sigBytes)) {
        true to "SPKI matches leaf certificate and SHA256withECDSA signature verified"
      } else {
        false to "SHA256withECDSA signature verification failed"
      }
    } catch (e: Exception) {
      false to "Signature verification error: ${e.message}"
    }
  }
}
