package com.trustmesh.auth

import com.trustmesh.auth.core.crypto.AttestationPolicyConfig
import com.trustmesh.auth.core.crypto.AttestationPolicyVerifier
import com.trustmesh.auth.core.model.SecurityLevel
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.math.BigInteger
import java.util.Base64

class AttestationPolicyAndNegativeTest {

  private val defaultSigningDigest = ByteArray(32) { 0xAB.toByte() }
  private val defaultSigningDigestHex = defaultSigningDigest.joinToString("") { "%02x".format(it) }
  private val defaultChallenge = "trustmesh-challenge-nonce-2026".toByteArray()

  private fun baseConfig(
    challenge: ByteArray = defaultChallenge,
    issuedAt: Long = 1_000_000L,
    now: Long = 1_010_000L,
    requireStrongBox: Boolean = false,
    crlJson: String? = null,
  ) = AttestationPolicyConfig(
    expectedPackageName = "com.trustmesh.auth",
    expectedSigningCertSha256 = defaultSigningDigestHex,
    minAppVersionCode = 1L,
    expectedChallengeBytes = challenge,
    challengeIssuedAtEpochMs = issuedAt,
    challengeMaxAgeMs = 60_000L,
    nowEpochMs = now,
    requireStrongBox = requireStrongBox,
    requireVerifiedBoot = true,
    requireLockedDevice = true,
    crlEntries = crlJson?.let { AttestationPolicyVerifier.parseGoogleCrlJson(it) }.orEmpty(),
  )

  @Test
  fun `valid StrongBox attestation passes all 12 policy checks`() {
    val kp = AttestationTestFixtures.generateEcP256KeyPair()
    val ext = AttestationTestFixtures.buildAttestationExtensionPayload(
      attestationSecurityLevel = 2,
      challenge = defaultChallenge,
      signingDigestBytes = defaultSigningDigest,
    )
    val chain = AttestationTestFixtures.createLeafFirstChain(kp, ext)
    val chainB64 = chain.map { Base64.getEncoder().encodeToString(it.encoded) }
    val spkiB64 = Base64.getEncoder().encodeToString(kp.public.encoded)
    val sigB64 = AttestationTestFixtures.signChallenge(kp.private, defaultChallenge)

    val result = AttestationPolicyVerifier.evaluate(chainB64, spkiB64, sigB64, baseConfig(requireStrongBox = true))
    assertTrue("Expected all checks to pass: ${result.failureReasons}", result.allPassed)
    assertEquals(SecurityLevel.STRONGBOX, result.observedSecurityLevel)
  }

  @Test
  fun `valid TEE attestation is classified distinctly as TEE and passes TEE policy`() {
    val kp = AttestationTestFixtures.generateEcP256KeyPair()
    val ext = AttestationTestFixtures.buildAttestationExtensionPayload(
      attestationSecurityLevel = 1,
      challenge = defaultChallenge,
      signingDigestBytes = defaultSigningDigest,
    )
    val chain = AttestationTestFixtures.createLeafFirstChain(kp, ext)
    val chainB64 = chain.map { Base64.getEncoder().encodeToString(it.encoded) }
    val spkiB64 = Base64.getEncoder().encodeToString(kp.public.encoded)
    val sigB64 = AttestationTestFixtures.signChallenge(kp.private, defaultChallenge)

    val result = AttestationPolicyVerifier.evaluate(chainB64, spkiB64, sigB64, baseConfig(requireStrongBox = false))
    assertTrue(result.allPassed)
    assertEquals(SecurityLevel.TEE, result.observedSecurityLevel)
  }

  @Test
  fun `negative - unsupported StrongBox rejects TEE key when StrongBox is required`() {
    val kp = AttestationTestFixtures.generateEcP256KeyPair()
    val ext = AttestationTestFixtures.buildAttestationExtensionPayload(
      attestationSecurityLevel = 1,
      challenge = defaultChallenge,
      signingDigestBytes = defaultSigningDigest,
    )
    val chain = AttestationTestFixtures.createLeafFirstChain(kp, ext)
    val chainB64 = chain.map { Base64.getEncoder().encodeToString(it.encoded) }
    val spkiB64 = Base64.getEncoder().encodeToString(kp.public.encoded)
    val sigB64 = AttestationTestFixtures.signChallenge(kp.private, defaultChallenge)

    val result = AttestationPolicyVerifier.evaluate(chainB64, spkiB64, sigB64, baseConfig(requireStrongBox = true))
    assertFalse(result.allPassed)
    assertEquals(SecurityLevel.TEE, result.observedSecurityLevel)
    assertTrue(result.checks.any { it.id == "security_level" && !it.passed })
  }

  @Test
  fun `negative - software-backed key is explicitly rejected`() {
    val kp = AttestationTestFixtures.generateEcP256KeyPair()
    val ext = AttestationTestFixtures.buildAttestationExtensionPayload(
      attestationSecurityLevel = 0, // SOFTWARE
      challenge = defaultChallenge,
      signingDigestBytes = defaultSigningDigest,
    )
    val chain = AttestationTestFixtures.createLeafFirstChain(kp, ext)
    val chainB64 = chain.map { Base64.getEncoder().encodeToString(it.encoded) }
    val spkiB64 = Base64.getEncoder().encodeToString(kp.public.encoded)
    val sigB64 = AttestationTestFixtures.signChallenge(kp.private, defaultChallenge)

    val result = AttestationPolicyVerifier.evaluate(chainB64, spkiB64, sigB64, baseConfig())
    assertFalse(result.allPassed)
    assertEquals(SecurityLevel.SOFTWARE, result.observedSecurityLevel)
    assertTrue(result.checks.any { it.id == "security_level" && !it.passed })
  }

  @Test
  fun `negative - wrong challenge fails challenge freshness and match`() {
    val kp = AttestationTestFixtures.generateEcP256KeyPair()
    val ext = AttestationTestFixtures.buildAttestationExtensionPayload(
      challenge = "wrong-challenge-bytes".toByteArray(),
      signingDigestBytes = defaultSigningDigest,
    )
    val chain = AttestationTestFixtures.createLeafFirstChain(kp, ext)
    val chainB64 = chain.map { Base64.getEncoder().encodeToString(it.encoded) }
    val spkiB64 = Base64.getEncoder().encodeToString(kp.public.encoded)
    val sigB64 = AttestationTestFixtures.signChallenge(kp.private, defaultChallenge)

    val result = AttestationPolicyVerifier.evaluate(chainB64, spkiB64, sigB64, baseConfig())
    assertFalse(result.allPassed)
    assertTrue(result.checks.any { it.id == "challenge_freshness" && !it.passed })
  }

  @Test
  fun `negative - wrong signing digest fails signing_digest check`() {
    val kp = AttestationTestFixtures.generateEcP256KeyPair()
    val wrongDigest = ByteArray(32) { 0xCD.toByte() }
    val ext = AttestationTestFixtures.buildAttestationExtensionPayload(
      challenge = defaultChallenge,
      signingDigestBytes = wrongDigest,
    )
    val chain = AttestationTestFixtures.createLeafFirstChain(kp, ext)
    val chainB64 = chain.map { Base64.getEncoder().encodeToString(it.encoded) }
    val spkiB64 = Base64.getEncoder().encodeToString(kp.public.encoded)
    val sigB64 = AttestationTestFixtures.signChallenge(kp.private, defaultChallenge)

    val result = AttestationPolicyVerifier.evaluate(chainB64, spkiB64, sigB64, baseConfig())
    assertFalse(result.allPassed)
    assertTrue(result.checks.any { it.id == "signing_digest" && !it.passed })
  }

  @Test
  fun `negative - package mismatch fails package_identity check`() {
    val kp = AttestationTestFixtures.generateEcP256KeyPair()
    val ext = AttestationTestFixtures.buildAttestationExtensionPayload(
      challenge = defaultChallenge,
      packageName = "com.attacker.impostor",
      signingDigestBytes = defaultSigningDigest,
    )
    val chain = AttestationTestFixtures.createLeafFirstChain(kp, ext)
    val chainB64 = chain.map { Base64.getEncoder().encodeToString(it.encoded) }
    val spkiB64 = Base64.getEncoder().encodeToString(kp.public.encoded)
    val sigB64 = AttestationTestFixtures.signChallenge(kp.private, defaultChallenge)

    val result = AttestationPolicyVerifier.evaluate(chainB64, spkiB64, sigB64, baseConfig())
    assertFalse(result.allPassed)
    assertTrue(result.checks.any { it.id == "package_identity" && !it.passed })
  }

  @Test
  fun `negative - public key mismatch fails pubkey_consistency check`() {
    val kp = AttestationTestFixtures.generateEcP256KeyPair()
    val otherKp = AttestationTestFixtures.generateEcP256KeyPair()
    val ext = AttestationTestFixtures.buildAttestationExtensionPayload(
      challenge = defaultChallenge,
      signingDigestBytes = defaultSigningDigest,
    )
    val chain = AttestationTestFixtures.createLeafFirstChain(kp, ext)
    val chainB64 = chain.map { Base64.getEncoder().encodeToString(it.encoded) }
    val mismatchedSpkiB64 = Base64.getEncoder().encodeToString(otherKp.public.encoded)
    val sigB64 = AttestationTestFixtures.signChallenge(otherKp.private, defaultChallenge)

    val result = AttestationPolicyVerifier.evaluate(chainB64, mismatchedSpkiB64, sigB64, baseConfig())
    assertFalse(result.allPassed)
    assertTrue(result.checks.any { it.id == "pubkey_consistency" && !it.passed })
  }

  @Test
  fun `negative - invalid certificate chain fails cert_chain check`() {
    val kp = AttestationTestFixtures.generateEcP256KeyPair()
    val ext = AttestationTestFixtures.buildAttestationExtensionPayload(
      challenge = defaultChallenge,
      signingDigestBytes = defaultSigningDigest,
    )
    val chain = AttestationTestFixtures.createLeafFirstChain(kp, ext)
    // Reverse order (root first instead of leaf first) breaks signature parent chain
    val brokenOrderB64 = chain.reversed().map { Base64.getEncoder().encodeToString(it.encoded) }
    val spkiB64 = Base64.getEncoder().encodeToString(kp.public.encoded)
    val sigB64 = AttestationTestFixtures.signChallenge(kp.private, defaultChallenge)

    val result = AttestationPolicyVerifier.evaluate(brokenOrderB64, spkiB64, sigB64, baseConfig())
    assertFalse(result.allPassed)
    assertTrue(result.checks.any { it.id == "cert_chain" && !it.passed })
  }

  @Test
  fun `negative - revoked certificate status in Google CRL is rejected`() {
    val kp = AttestationTestFixtures.generateEcP256KeyPair()
    val ext = AttestationTestFixtures.buildAttestationExtensionPayload(
      challenge = defaultChallenge,
      signingDigestBytes = defaultSigningDigest,
    )
    val serial = BigInteger("2c8cdddfd5e03bfc", 16)
    val chain = AttestationTestFixtures.createLeafFirstChain(kp, ext, intermediateSerial = serial)
    val chainB64 = chain.map { Base64.getEncoder().encodeToString(it.encoded) }
    val spkiB64 = Base64.getEncoder().encodeToString(kp.public.encoded)
    val sigB64 = AttestationTestFixtures.signChallenge(kp.private, defaultChallenge)

    val crlJson = """
      {
        "entries": {
          "2c8cdddfd5e03bfc": {
            "status": "REVOKED",
            "reason": "KEY_COMPROMISE",
            "comment": "Compromised test intermediate"
          }
        }
      }
    """.trimIndent()

    val result = AttestationPolicyVerifier.evaluate(chainB64, spkiB64, sigB64, baseConfig(crlJson = crlJson))
    assertFalse(result.allPassed)
    val crlCheck = result.checks.first { it.id == "google_crl" }
    assertFalse(crlCheck.passed)
    assertTrue(crlCheck.detail.contains("REVOKED"))
  }

  @Test
  fun `negative - suspended certificate status in Google CRL is rejected`() {
    val kp = AttestationTestFixtures.generateEcP256KeyPair()
    val ext = AttestationTestFixtures.buildAttestationExtensionPayload(
      challenge = defaultChallenge,
      signingDigestBytes = defaultSigningDigest,
    )
    val serial = BigInteger("c8966fcb2fbb0d7a", 16)
    val chain = AttestationTestFixtures.createLeafFirstChain(kp, ext, intermediateSerial = serial)
    val chainB64 = chain.map { Base64.getEncoder().encodeToString(it.encoded) }
    val spkiB64 = Base64.getEncoder().encodeToString(kp.public.encoded)
    val sigB64 = AttestationTestFixtures.signChallenge(kp.private, defaultChallenge)

    val crlJson = """
      {
        "entries": {
          "c8966fcb2fbb0d7a": {
            "status": "SUSPENDED",
            "reason": "SOFTWARE_FLAW",
            "comment": "Suspended test intermediate"
          }
        }
      }
    """.trimIndent()

    val result = AttestationPolicyVerifier.evaluate(chainB64, spkiB64, sigB64, baseConfig(crlJson = crlJson))
    assertFalse(result.allPassed)
    val crlCheck = result.checks.first { it.id == "google_crl" }
    assertFalse(crlCheck.passed)
    assertTrue(crlCheck.detail.contains("SUSPENDED"))
  }

  @Test
  fun `negative - unlocked bootloader and unverified boot fail policy`() {
    val kp = AttestationTestFixtures.generateEcP256KeyPair()
    val ext = AttestationTestFixtures.buildAttestationExtensionPayload(
      challenge = defaultChallenge,
      signingDigestBytes = defaultSigningDigest,
      verifiedBootState = 2, // UNVERIFIED
      deviceLocked = false,
    )
    val chain = AttestationTestFixtures.createLeafFirstChain(kp, ext)
    val chainB64 = chain.map { Base64.getEncoder().encodeToString(it.encoded) }
    val spkiB64 = Base64.getEncoder().encodeToString(kp.public.encoded)
    val sigB64 = AttestationTestFixtures.signChallenge(kp.private, defaultChallenge)

    val result = AttestationPolicyVerifier.evaluate(chainB64, spkiB64, sigB64, baseConfig())
    assertFalse(result.allPassed)
    assertTrue(result.checks.any { it.id == "verified_boot" && !it.passed })
    assertTrue(result.checks.any { it.id == "locked_device" && !it.passed })
  }

  @Test
  fun `negative - missing biometric auth or non-zero timeout fails biometric policy`() {
    val kp = AttestationTestFixtures.generateEcP256KeyPair()
    val ext = AttestationTestFixtures.buildAttestationExtensionPayload(
      challenge = defaultChallenge,
      signingDigestBytes = defaultSigningDigest,
      noAuthRequired = true,
      authTimeoutSeconds = 30,
    )
    val chain = AttestationTestFixtures.createLeafFirstChain(kp, ext)
    val chainB64 = chain.map { Base64.getEncoder().encodeToString(it.encoded) }
    val spkiB64 = Base64.getEncoder().encodeToString(kp.public.encoded)
    val sigB64 = AttestationTestFixtures.signChallenge(kp.private, defaultChallenge)

    val result = AttestationPolicyVerifier.evaluate(chainB64, spkiB64, sigB64, baseConfig())
    assertFalse(result.allPassed)
    assertTrue(result.checks.any { it.id == "biometric_policy" && !it.passed })
  }
}
