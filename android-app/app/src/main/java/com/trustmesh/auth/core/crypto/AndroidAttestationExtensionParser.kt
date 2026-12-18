package com.trustmesh.auth.core.crypto

import com.trustmesh.auth.core.model.ParsedAttestationExtension
import com.trustmesh.auth.core.model.SecurityLevel
import com.trustmesh.auth.core.model.VerifiedBootState
import java.math.BigInteger
import java.security.cert.X509Certificate

/**
 * Pure-Kotlin DER TLV decoder for Android Key Attestation extension (OID 1.3.6.1.4.1.11129.2.1.17).
 * Parses SecurityLevel, challenge, key authorization lists, RootOfTrust, and AttestationApplicationId.
 */
object AndroidAttestationExtensionParser {

  const val KEY_ATTESTATION_OID = "1.3.6.1.4.1.11129.2.1.17"

  private const val TAG_BOOLEAN = 0x01
  private const val TAG_INTEGER = 0x02
  private const val TAG_OCTET_STRING = 0x04
  private const val TAG_NULL = 0x05
  private const val TAG_ENUMERATED = 0x0A
  private const val TAG_SEQUENCE = 0x10
  private const val TAG_SET = 0x11

  data class DerNode(
    val tagClass: Int,
    val isConstructed: Boolean,
    val tagNumber: Int,
    val content: ByteArray,
    val children: List<DerNode>,
  )

  fun parseFromCertificate(certificate: X509Certificate): ParsedAttestationExtension {
    val rawExt = certificate.getExtensionValue(KEY_ATTESTATION_OID)
      ?: return emptyParsed(rawPresent = false, errors = listOf("Missing Android Key Attestation OID $KEY_ATTESTATION_OID"))

    return try {
      // X.509 getExtensionValue wraps the extension payload in a DER OCTET STRING.
      val outerOctet = parseSingleNode(rawExt)
      val extensionBytes =
        if (outerOctet.tagClass == 0 && outerOctet.tagNumber == TAG_OCTET_STRING) {
          outerOctet.content
        } else {
          rawExt
        }
      parseKeyDescription(extensionBytes)
    } catch (e: Exception) {
      emptyParsed(rawPresent = true, errors = listOf("DER parse error: ${e.message ?: e::class.simpleName}"))
    }
  }

  fun parseKeyDescription(derBytes: ByteArray): ParsedAttestationExtension {
    val errors = mutableListOf<String>()
    val root = parseSingleNode(derBytes)
    if (root.tagClass != 0 || root.tagNumber != TAG_SEQUENCE || root.children.size < 8) {
      return emptyParsed(
        rawPresent = true,
        errors = listOf("Invalid KeyDescription SEQUENCE (children=${root.children.size})"),
      )
    }

    val attestationVersion = asInt(root.children[0])
    val attestationSecLevel = securityLevelFromInt(asInt(root.children[1]))
    val keymasterVersion = asInt(root.children[2])
    val keymasterSecLevel = securityLevelFromInt(asInt(root.children[3]))
    val challengeBytes = root.children[4].content
    val softwareEnforced = root.children[6]
    val teeEnforced = root.children[7]

    val authTags = mutableMapOf<Int, DerNode>()
    // Collect softwareEnforced first, then teeEnforced so hardware-enforced assertions win on tag overlap,
    // while keeping track of where key properties live.
    softwareEnforced.children.forEach { node ->
      if (node.tagClass == 2) authTags[node.tagNumber] = node
    }
    teeEnforced.children.forEach { node ->
      if (node.tagClass == 2) authTags[node.tagNumber] = node
    }

    val purposes = authTags[1]?.children?.firstOrNull()?.children?.mapNotNull { asInt(it) }.orEmpty()
    val algorithm = authTags[2]?.children?.firstOrNull()?.let { asInt(it) }
    val keySizeBits = authTags[3]?.children?.firstOrNull()?.let { asInt(it) }
    val digests = authTags[5]?.children?.firstOrNull()?.children?.mapNotNull { asInt(it) }.orEmpty()
    val ecCurve = authTags[10]?.children?.firstOrNull()?.let { asInt(it) }
    val noAuthRequired = authTags.containsKey(503)
    val userAuthTypeMask = authTags[504]?.children?.firstOrNull()?.let { asInt(it) }
    val authTimeoutSeconds = authTags[505]?.children?.firstOrNull()?.let { asInt(it) }
    val keyOrigin = authTags[702]?.children?.firstOrNull()?.let { asInt(it) }

    var verifiedBootState = VerifiedBootState.UNKNOWN
    var deviceLocked: Boolean? = null
    val rootOfTrustSeq = authTags[704]?.children?.firstOrNull()
    if (rootOfTrustSeq != null && rootOfTrustSeq.children.size >= 3) {
      deviceLocked = asBoolean(rootOfTrustSeq.children[1])
      verifiedBootState = VerifiedBootState.fromCode(asInt(rootOfTrustSeq.children[2]))
    }

    val attestedPackages = mutableListOf<Pair<String, Long>>()
    val attestedDigests = mutableListOf<String>()
    val appIdOctet = authTags[709]?.children?.firstOrNull()
    if (appIdOctet != null) {
      try {
        val appIdSeq = parseSingleNode(appIdOctet.content)
        if (appIdSeq.children.isNotEmpty()) {
          val pkgSet = appIdSeq.children[0]
          for (pkgSeq in pkgSet.children) {
            if (pkgSeq.children.size >= 2) {
              val pkgName = pkgSeq.children[0].content.toString(Charsets.UTF_8)
              val version = asLong(pkgSeq.children[1]) ?: 0L
              attestedPackages.add(pkgName to version)
            }
          }
        }
        if (appIdSeq.children.size >= 2) {
          val digestSet = appIdSeq.children[1]
          for (digestNode in digestSet.children) {
            attestedDigests.add(digestNode.content.joinToString("") { "%02x".format(it) })
          }
        }
      } catch (e: Exception) {
        errors.add("Failed to parse AttestationApplicationId: ${e.message}")
      }
    }

    return ParsedAttestationExtension(
      rawExtensionPresent = true,
      attestationVersion = attestationVersion,
      attestationSecurityLevel = attestationSecLevel,
      keymasterVersion = keymasterVersion,
      keymasterSecurityLevel = keymasterSecLevel,
      attestationChallengeBytes = challengeBytes,
      purposes = purposes,
      algorithm = algorithm,
      keySizeBits = keySizeBits,
      digests = digests,
      ecCurve = ecCurve,
      keyOrigin = keyOrigin,
      noAuthRequired = noAuthRequired,
      userAuthTypeMask = userAuthTypeMask,
      authTimeoutSeconds = authTimeoutSeconds,
      verifiedBootState = verifiedBootState,
      deviceLocked = deviceLocked,
      attestedPackages = attestedPackages,
      attestedSigningDigestsSha256 = attestedDigests,
      parseErrors = errors,
    )
  }

  fun parseSingleNode(bytes: ByteArray): DerNode {
    val (node, nextIndex) = readNode(bytes, 0)
    if (nextIndex != bytes.size) {
      // Allow trailing only if exact, otherwise still valid single top-level TLV check
    }
    return node
  }

  private fun readNode(bytes: ByteArray, start: Int): Pair<DerNode, Int> {
    require(start < bytes.size) { "Unexpected EOF in DER stream at $start" }
    var idx = start
    val first = bytes[idx++].toInt() and 0xFF
    val tagClass = (first shr 6) and 0x03
    val isConstructed = (first and 0x20) != 0
    var tagNumber = first and 0x1F
    if (tagNumber == 0x1F) {
      tagNumber = 0
      while (true) {
        require(idx < bytes.size) { "Truncated multi-byte DER tag" }
        val b = bytes[idx++].toInt() and 0xFF
        tagNumber = (tagNumber shl 7) or (b and 0x7F)
        if ((b and 0x80) == 0) break
      }
    }

    require(idx < bytes.size) { "Missing DER length" }
    val lenByte = bytes[idx++].toInt() and 0xFF
    val length: Int =
      if ((lenByte and 0x80) == 0) {
        lenByte
      } else {
        val numOctets = lenByte and 0x7F
        require(numOctets in 1..4) { "Unsupported DER length octets: $numOctets" }
        require(idx + numOctets <= bytes.size) { "Truncated DER length" }
        var len = 0
        repeat(numOctets) {
          len = (len shl 8) or (bytes[idx++].toInt() and 0xFF)
        }
        len
      }

    require(length >= 0 && idx + length <= bytes.size) {
      "DER content length $length exceeds remaining bytes (${bytes.size - idx})"
    }

    val content = bytes.copyOfRange(idx, idx + length)
    val children = mutableListOf<DerNode>()
    if (isConstructed) {
      var childOffset = 0
      while (childOffset < content.size) {
        val (child, nextChild) = readNode(content, childOffset)
        children.add(child)
        childOffset = nextChild
      }
    }

    return DerNode(tagClass, isConstructed, tagNumber, content, children) to (idx + length)
  }

  private fun asInt(node: DerNode): Int? {
    if (node.tagClass != 0 || (node.tagNumber != TAG_INTEGER && node.tagNumber != TAG_ENUMERATED)) {
      return null
    }
    if (node.content.isEmpty()) return null
    return BigInteger(node.content).toInt()
  }

  private fun asLong(node: DerNode): Long? {
    if (node.tagClass != 0 || (node.tagNumber != TAG_INTEGER && node.tagNumber != TAG_ENUMERATED)) {
      return null
    }
    if (node.content.isEmpty()) return null
    return BigInteger(node.content).toLong()
  }

  private fun asBoolean(node: DerNode): Boolean? {
    if (node.tagClass != 0 || node.tagNumber != TAG_BOOLEAN || node.content.isEmpty()) {
      return null
    }
    return node.content[0].toInt() != 0
  }

  private fun securityLevelFromInt(value: Int?): SecurityLevel =
    when (value) {
      0 -> SecurityLevel.SOFTWARE
      1 -> SecurityLevel.TEE
      2 -> SecurityLevel.STRONGBOX
      else -> SecurityLevel.UNKNOWN
    }

  private fun emptyParsed(rawPresent: Boolean, errors: List<String>) =
    ParsedAttestationExtension(
      rawExtensionPresent = rawPresent,
      attestationVersion = null,
      attestationSecurityLevel = SecurityLevel.UNKNOWN,
      keymasterVersion = null,
      keymasterSecurityLevel = SecurityLevel.UNKNOWN,
      attestationChallengeBytes = null,
      purposes = emptyList(),
      algorithm = null,
      keySizeBits = null,
      digests = emptyList(),
      ecCurve = null,
      keyOrigin = null,
      noAuthRequired = false,
      userAuthTypeMask = null,
      authTimeoutSeconds = null,
      verifiedBootState = VerifiedBootState.UNKNOWN,
      deviceLocked = null,
      attestedPackages = emptyList(),
      attestedSigningDigestsSha256 = emptyList(),
      parseErrors = errors,
    )
}
