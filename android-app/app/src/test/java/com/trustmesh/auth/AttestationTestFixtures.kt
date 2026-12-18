package com.trustmesh.auth

import com.trustmesh.auth.core.crypto.AndroidAttestationExtensionParser
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.math.BigInteger
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.PrivateKey
import java.security.PublicKey
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.text.SimpleDateFormat
import java.util.Base64
import java.util.Date
import java.util.Locale
import java.util.TimeZone

/**
 * Pure-Kotlin X.509 v3 & Android Key Attestation extension DER generator for deterministic unit tests.
 */
object AttestationTestFixtures {

  fun generateEcP256KeyPair(): KeyPair =
    KeyPairGenerator.getInstance("EC").apply {
      initialize(ECGenParameterSpec("secp256r1"))
    }.generateKeyPair()

  fun signChallenge(privateKey: PrivateKey, challenge: ByteArray): String {
    val sig = Signature.getInstance("SHA256withECDSA").apply {
      initSign(privateKey)
      update(challenge)
    }.sign()
    return Base64.getEncoder().encodeToString(sig)
  }

  fun buildAttestationExtensionPayload(
    attestationSecurityLevel: Int = 2, // 0=SW, 1=TEE, 2=StrongBox
    keymasterSecurityLevel: Int = attestationSecurityLevel,
    challenge: ByteArray,
    packageName: String = "com.trustmesh.auth",
    appVersion: Long = 1L,
    signingDigestBytes: ByteArray = ByteArray(32) { 0xAB.toByte() },
    verifiedBootState: Int = 0, // 0=Verified
    deviceLocked: Boolean = true,
    keyOrigin: Int = 0, // 0=Generated
    noAuthRequired: Boolean = false,
    userAuthType: Int = 2, // HW_AUTH_BIOMETRIC
    authTimeoutSeconds: Int? = null,
    algorithm: Int = 3, // EC
  ): ByteArray {
    // AttestationApplicationId ::= SEQUENCE { packageInfos SET OF PackageInfo, signatureDigests SET OF OCTET STRING }
    val pkgInfoSeq = derSeq(
      derOctetString(packageName.toByteArray(Charsets.UTF_8)),
      derInteger(appVersion),
    )
    val appIdDer = derSeq(
      derSet(pkgInfoSeq),
      derSet(derOctetString(signingDigestBytes)),
    )

    // RootOfTrust ::= SEQUENCE { verifiedBootKey, deviceLocked, verifiedBootState, verifiedBootHash }
    val rootOfTrustSeq = derSeq(
      derOctetString(ByteArray(32) { 0x11 }),
      derBoolean(deviceLocked),
      derEnumerated(verifiedBootState),
      derOctetString(ByteArray(32) { 0x22 }),
    )

    val authItems = mutableListOf(
      derContextExplicit(1, derSet(derInteger(2), derInteger(3))), // SIGN, VERIFY
      derContextExplicit(2, derInteger(algorithm.toLong())),
      derContextExplicit(3, derInteger(256)),
      derContextExplicit(5, derSet(derInteger(4))), // SHA-256
      derContextExplicit(10, derInteger(1)), // P-256
      derContextExplicit(702, derInteger(keyOrigin.toLong())),
      derContextExplicit(704, rootOfTrustSeq),
      derContextExplicit(709, derOctetString(appIdDer)),
    )

    if (noAuthRequired) {
      authItems.add(derContextExplicit(503, derNull()))
    } else {
      authItems.add(derContextExplicit(504, derInteger(userAuthType.toLong())))
    }
    if (authTimeoutSeconds != null) {
      authItems.add(derContextExplicit(505, derInteger(authTimeoutSeconds.toLong())))
    }

    val softwareEnforced = derSeq()
    val teeEnforced = derSeq(*authItems.toTypedArray())

    val keyDescription = derSeq(
      derInteger(300),
      derEnumerated(attestationSecurityLevel),
      derInteger(300),
      derEnumerated(keymasterSecurityLevel),
      derOctetString(challenge),
      derOctetString(ByteArray(0)),
      softwareEnforced,
      teeEnforced,
    )
    return keyDescription
  }

  fun buildSignedX509Certificate(
    subjectCn: String,
    issuerCn: String,
    serialNumber: BigInteger,
    subjectPublicKey: PublicKey,
    issuerPrivateKey: PrivateKey,
    isCa: Boolean = false,
    attestationExtensionDer: ByteArray? = null,
  ): X509Certificate {
    val now = System.currentTimeMillis()
    val notBefore = Date(now - 60_000L)
    val notAfter = Date(now + 86_400_000L)

    val extensions = mutableListOf<ByteArray>()
    if (isCa) {
      // BasicConstraints OID 2.5.29.19 -> cA=TRUE
      extensions.add(
        derSeq(
          derOid(intArrayOf(2, 5, 29, 19)),
          derBoolean(true),
          derOctetString(derSeq(derBoolean(true))),
        )
      )
    }
    if (attestationExtensionDer != null) {
      val oidParts = AndroidAttestationExtensionParser.KEY_ATTESTATION_OID.split(".").map { it.toInt() }.toIntArray()
      extensions.add(
        derSeq(
          derOid(oidParts),
          derOctetString(attestationExtensionDer),
        )
      )
    }

    val ecdsaWithSha256AlgId = derSeq(derOid(intArrayOf(1, 2, 840, 10045, 4, 3, 2)))
    val tbsParts = mutableListOf(
      derContextExplicit(0, derInteger(2)), // v3
      derBigInteger(serialNumber),
      ecdsaWithSha256AlgId,
      derNameCn(issuerCn),
      derSeq(derUtcTime(notBefore), derUtcTime(notAfter)),
      derNameCn(subjectCn),
      subjectPublicKey.encoded,
    )
    if (extensions.isNotEmpty()) {
      tbsParts.add(derContextExplicit(3, derSeq(*extensions.toTypedArray())))
    }

    val tbsCert = derSeq(*tbsParts.toTypedArray())
    val sigBytes = Signature.getInstance("SHA256withECDSA").apply {
      initSign(issuerPrivateKey)
      update(tbsCert)
    }.sign()

    val fullCertDer = derSeq(
      tbsCert,
      ecdsaWithSha256AlgId,
      derBitString(sigBytes),
    )

    val factory = CertificateFactory.getInstance("X.509")
    return factory.generateCertificate(ByteArrayInputStream(fullCertDer)) as X509Certificate
  }

  fun createLeafFirstChain(
    leafKeyPair: KeyPair,
    attestationExtDer: ByteArray,
    leafSerial: BigInteger = BigInteger("123456789abcdef", 16),
    intermediateSerial: BigInteger = BigInteger("99887766554433", 16),
  ): List<X509Certificate> {
    val rootKp = generateEcP256KeyPair()
    val interKp = generateEcP256KeyPair()

    val rootCert = buildSignedX509Certificate(
      subjectCn = "TrustMesh Test Root CA",
      issuerCn = "TrustMesh Test Root CA",
      serialNumber = BigInteger.valueOf(1),
      subjectPublicKey = rootKp.public,
      issuerPrivateKey = rootKp.private,
      isCa = true,
    )
    val interCert = buildSignedX509Certificate(
      subjectCn = "TrustMesh Test Intermediate CA",
      issuerCn = "TrustMesh Test Root CA",
      serialNumber = intermediateSerial,
      subjectPublicKey = interKp.public,
      issuerPrivateKey = rootKp.private,
      isCa = true,
    )
    val leafCert = buildSignedX509Certificate(
      subjectCn = "Android Keystore Key",
      issuerCn = "TrustMesh Test Intermediate CA",
      serialNumber = leafSerial,
      subjectPublicKey = leafKeyPair.public,
      issuerPrivateKey = interKp.private,
      isCa = false,
      attestationExtensionDer = attestationExtDer,
    )
    return listOf(leafCert, interCert, rootCert)
  }

  // --- Minimal DER encoders ---
  private fun derSeq(vararg items: ByteArray) = encodeTlv(0x30, concat(*items))
  private fun derSet(vararg items: ByteArray) = encodeTlv(0x31, concat(*items))
  private fun derOctetString(bytes: ByteArray) = encodeTlv(0x04, bytes)
  private fun derNull() = encodeTlv(0x05, ByteArray(0))
  private fun derBoolean(value: Boolean) = encodeTlv(0x01, byteArrayOf(if (value) 0xFF.toByte() else 0x00))
  private fun derInteger(value: Long) = encodeTlv(0x02, BigInteger.valueOf(value).toByteArray())
  private fun derBigInteger(value: BigInteger) = encodeTlv(0x02, value.toByteArray())
  private fun derEnumerated(value: Int) = encodeTlv(0x0A, BigInteger.valueOf(value.toLong()).toByteArray())
  private fun derBitString(bytes: ByteArray) = encodeTlv(0x03, byteArrayOf(0x00) + bytes)

  private fun derNameCn(cn: String): ByteArray {
    val attr = derSeq(derOid(intArrayOf(2, 5, 4, 3)), encodeTlv(0x0C, cn.toByteArray(Charsets.UTF_8)))
    return derSeq(derSet(attr))
  }

  private fun derUtcTime(date: Date): ByteArray {
    val fmt = SimpleDateFormat("yyMMddHHmmss'Z'", Locale.US).apply {
      timeZone = TimeZone.getTimeZone("UTC")
    }
    return encodeTlv(0x17, fmt.format(date).toByteArray(Charsets.US_ASCII))
  }

  private fun derOid(parts: IntArray): ByteArray {
    val out = ByteArrayOutputStream()
    out.write(parts[0] * 40 + parts[1])
    for (i in 2 until parts.size) {
      var v = parts[i]
      val stack = mutableListOf<Int>()
      stack.add(v and 0x7F)
      v = v ushr 7
      while (v > 0) {
        stack.add((v and 0x7F) or 0x80)
        v = v ushr 7
      }
      for (j in stack.indices.reversed()) {
        out.write(stack[j])
      }
    }
    return encodeTlv(0x06, out.toByteArray())
  }

  private fun derContextExplicit(tagNum: Int, inner: ByteArray): ByteArray {
    val tagBytes =
      if (tagNum < 31) {
        byteArrayOf((0xA0 or tagNum).toByte())
      } else {
        val parts = mutableListOf<Int>()
        var v = tagNum
        parts.add(v and 0x7F)
        v = v ushr 7
        while (v > 0) {
          parts.add((v and 0x7F) or 0x80)
          v = v ushr 7
        }
        byteArrayOf(0xBF.toByte()) + parts.reversed().map { it.toByte() }.toByteArray()
      }
    return tagBytes + encodeLength(inner.size) + inner
  }

  private fun encodeTlv(tag: Int, content: ByteArray): ByteArray =
    byteArrayOf(tag.toByte()) + encodeLength(content.size) + content

  private fun encodeLength(len: Int): ByteArray =
    when {
      len < 128 -> byteArrayOf(len.toByte())
      len <= 0xFF -> byteArrayOf(0x81.toByte(), len.toByte())
      len <= 0xFFFF -> byteArrayOf(0x82.toByte(), (len shr 8).toByte(), len.toByte())
      else -> byteArrayOf(
        0x83.toByte(),
        (len shr 16).toByte(),
        (len shr 8).toByte(),
        len.toByte(),
      )
    }

  private fun concat(vararg arrays: ByteArray): ByteArray {
    val out = ByteArrayOutputStream()
    arrays.forEach { out.write(it) }
    return out.toByteArray()
  }
}
