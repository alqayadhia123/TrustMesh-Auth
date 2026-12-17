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
  private const val MAX_DER_BYTES = 1024 * 1024
  private const val MAX_DER_DEPTH = 32
  private const val MAX_DER_NODES = 10_000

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
      requireUniversal(outerOctet, TAG_OCTET_STRING, "X.509 extension wrapper")
      parseKeyDescription(outerOctet.content)
    } catch (e: Exception) {
      emptyParsed(rawPresent = true, errors = listOf("DER parse error: ${e.message ?: e::class.simpleName}"))
    }
  }

  fun parseKeyDescription(derBytes: ByteArray): ParsedAttestationExtension {
    val errors = mutableListOf<String>()
    val root = parseSingleNode(derBytes)
    if (root.tagClass != 0 || root.tagNumber != TAG_SEQUENCE || root.children.size != 8) {
      return emptyParsed(
        rawPresent = true,
        errors = listOf("Invalid KeyDescription SEQUENCE (children=${root.children.size}, expected=8)"),
      )
    }

    requireUniversal(root.children[0], TAG_INTEGER, "attestationVersion")
    requireUniversal(root.children[1], TAG_ENUMERATED, "attestationSecurityLevel")
    requireUniversal(root.children[2], TAG_INTEGER, "keymasterVersion")
    requireUniversal(root.children[3], TAG_ENUMERATED, "keymasterSecurityLevel")
    requireUniversal(root.children[4], TAG_OCTET_STRING, "attestationChallenge")
    requireUniversal(root.children[5], TAG_OCTET_STRING, "uniqueId")
    requireUniversal(root.children[6], TAG_SEQUENCE, "softwareEnforced")
    requireUniversal(root.children[7], TAG_SEQUENCE, "teeEnforced")

    requireUniversal(root, TAG_SEQUENCE, "KeyDescription")
    val attestationVersion = asInt(root.children[0])
      ?: throw IllegalArgumentException("Invalid attestationVersion integer")
    val attestationSecLevel = securityLevelFromInt(asInt(root.children[1]))
    val keymasterVersion = asInt(root.children[2])
      ?: throw IllegalArgumentException("Invalid keymasterVersion integer")
    val keymasterSecLevel = securityLevelFromInt(asInt(root.children[3]))
    val challengeBytes = root.children[4].content
    val softwareEnforced = root.children[6]
    val teeEnforced = root.children[7]

    val authTags = mutableMapOf<Int, DerNode>()
    // Collect softwareEnforced first, then teeEnforced so hardware-enforced assertions win on tag overlap,
    // while keeping track of where key properties live.
    fun collectAuthorizationList(list: DerNode) {
      val seen = mutableSetOf<Int>()
      list.children.forEach { node ->
        require(node.tagClass == 2 && node.isConstructed) { "Invalid authorization-list tag" }
        require(seen.add(node.tagNumber)) { "Duplicate authorization-list tag ${node.tagNumber}" }
        authTags[node.tagNumber] = node
      }
    }
    collectAuthorizationList(softwareEnforced)
    collectAuthorizationList(teeEnforced)

    fun explicitValue(tag: Int): DerNode? = authTags[tag]?.also {
      require(it.children.size == 1) { "Invalid explicit authorization tag $tag" }
    }?.children?.singleOrNull()
    val purposeSet = explicitValue(1)
    val digestSet = explicitValue(5)
    if (purposeSet != null) requireUniversal(purposeSet, TAG_SET, "purposes")
    if (digestSet != null) requireUniversal(digestSet, TAG_SET, "digests")

    val purposes = purposeSet?.children?.mapNotNull { asInt(it) }.orEmpty()
    val algorithm = explicitValue(2)?.let { asInt(it) }
    val keySizeBits = explicitValue(3)?.let { asInt(it) }
    val digests = digestSet?.children?.mapNotNull { asInt(it) }.orEmpty()
    val ecCurve = explicitValue(10)?.let { asInt(it) }
    val noAuthRequired = authTags.containsKey(503)
    if (noAuthRequired) {
      requireNotNull(explicitValue(503)) { "Invalid noAuthRequired authorization tag" }
        .also { requireUniversal(it, TAG_NULL, "noAuthRequired") }
    }
    val userAuthTypeMask = explicitValue(504)?.let { asInt(it) }
    val authTimeoutSeconds = explicitValue(505)?.let { asInt(it) }
    val keyOrigin = explicitValue(702)?.let { asInt(it) }

    var verifiedBootState = VerifiedBootState.UNKNOWN
    var deviceLocked: Boolean? = null
    val rootOfTrustSeq = explicitValue(704)
    if (rootOfTrustSeq != null) {
      requireUniversal(rootOfTrustSeq, TAG_SEQUENCE, "RootOfTrust")
      require(rootOfTrustSeq.children.size in 3..4) { "Invalid RootOfTrust field count" }
      requireUniversal(rootOfTrustSeq.children[0], TAG_OCTET_STRING, "verified boot key")
      requireUniversal(rootOfTrustSeq.children[1], TAG_BOOLEAN, "device lock state")
      requireUniversal(rootOfTrustSeq.children[2], TAG_ENUMERATED, "verified boot state")
      if (rootOfTrustSeq.children.size == 4) {
        requireUniversal(rootOfTrustSeq.children[3], TAG_OCTET_STRING, "verified boot hash")
      }
      deviceLocked = asBoolean(rootOfTrustSeq.children[1])
        ?: throw IllegalArgumentException("Invalid RootOfTrust device lock value")
      verifiedBootState = VerifiedBootState.fromCode(asInt(rootOfTrustSeq.children[2]))
    }

    val attestedPackages = mutableListOf<Pair<String, Long>>()
    val attestedDigests = mutableListOf<String>()
    val appIdOctet = explicitValue(709)
    if (appIdOctet != null) {
      try {
        requireUniversal(appIdOctet, TAG_OCTET_STRING, "AttestationApplicationId")
        val appIdSeq = parseSingleNode(appIdOctet.content)
        requireUniversal(appIdSeq, TAG_SEQUENCE, "AttestationApplicationId sequence")
        require(appIdSeq.children.size == 2) { "Invalid AttestationApplicationId field count" }
        if (appIdSeq.children.isNotEmpty()) {
          val pkgSet = appIdSeq.children[0]
          requireUniversal(pkgSet, TAG_SET, "AttestationApplicationId packages")
          for (pkgSeq in pkgSet.children) {
            requireUniversal(pkgSeq, TAG_SEQUENCE, "AttestationApplicationId package")
            if (pkgSeq.children.size >= 2) {
              require(pkgSeq.children.size == 2) { "Invalid AttestationApplicationId package field count" }
              requireUniversal(pkgSeq.children[0], TAG_OCTET_STRING, "package name")
              requireUniversal(pkgSeq.children[1], TAG_INTEGER, "package version")
              val pkgName = pkgSeq.children[0].content.toString(Charsets.UTF_8)
              val version = asLong(pkgSeq.children[1])
                ?: throw IllegalArgumentException("Invalid package version integer")
              attestedPackages.add(pkgName to version)
            } else {
              throw IllegalArgumentException("Truncated AttestationApplicationId package")
            }
          }
        }
        if (appIdSeq.children.size >= 2) {
          val digestSet = appIdSeq.children[1]
          requireUniversal(digestSet, TAG_SET, "AttestationApplicationId signing digests")
          for (digestNode in digestSet.children) {
            requireUniversal(digestNode, TAG_OCTET_STRING, "AttestationApplicationId signing digest")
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
    require(bytes.size <= MAX_DER_BYTES) { "DER value exceeds $MAX_DER_BYTES bytes" }
    val budget = intArrayOf(0)
    val (node, nextIndex) = readNode(bytes, 0, 0, budget)
    require(nextIndex == bytes.size) { "Trailing bytes after DER value (${bytes.size - nextIndex})" }
    return node
  }

  private fun readNode(
    bytes: ByteArray,
    start: Int,
    depth: Int,
    nodeBudget: IntArray,
  ): Pair<DerNode, Int> {
    require(depth < MAX_DER_DEPTH) { "DER nesting exceeds $MAX_DER_DEPTH levels" }
    nodeBudget[0] += 1
    require(nodeBudget[0] <= MAX_DER_NODES) { "DER value contains too many nodes" }
    require(start < bytes.size) { "Unexpected EOF in DER stream at $start" }
    var idx = start
    val first = bytes[idx++].toInt() and 0xFF
    val tagClass = (first shr 6) and 0x03
    val isConstructed = (first and 0x20) != 0
    var tagNumber = first and 0x1F
    if (tagNumber == 0x1F) {
      tagNumber = 0
      var firstTagOctet = true
      while (true) {
        require(idx < bytes.size) { "Truncated multi-byte DER tag" }
        val b = bytes[idx++].toInt() and 0xFF
        require(!firstTagOctet || (b and 0x7F) != 0) { "Non-minimal multi-byte DER tag" }
        require(tagNumber <= (Int.MAX_VALUE shr 7)) { "DER tag number overflow" }
        tagNumber = (tagNumber shl 7) or (b and 0x7F)
        firstTagOctet = false
        if ((b and 0x80) == 0) break
      }
      require(tagNumber >= 0x1F) { "Non-minimal high-tag-number form" }
    }
    require(tagClass != 0 || tagNumber != 0) { "End-of-contents is not valid in DER" }

    require(idx < bytes.size) { "Missing DER length" }
    val lenByte = bytes[idx++].toInt() and 0xFF
    val length: Int =
      if ((lenByte and 0x80) == 0) {
        lenByte
      } else {
        val numOctets = lenByte and 0x7F
        require(numOctets in 1..4) { "Invalid DER length octets: $numOctets" }
        require(idx + numOctets <= bytes.size) { "Truncated DER length" }
        require((bytes[idx].toInt() and 0xFF) != 0) { "Non-minimal DER length" }
        var len = 0
        repeat(numOctets) {
          require(len <= (Int.MAX_VALUE shr 8)) { "DER length overflow" }
          len = (len shl 8) or (bytes[idx++].toInt() and 0xFF)
        }
        require(len >= 128) { "Long-form DER length used for short value" }
        len
      }

    require(length >= 0 && length <= bytes.size - idx) {
      "DER content length $length exceeds remaining bytes (${bytes.size - idx})"
    }

    val content = bytes.copyOfRange(idx, idx + length)
    val children = mutableListOf<DerNode>()
    if (isConstructed) {
      var childOffset = 0
      while (childOffset < content.size) {
        val (child, nextChild) = readNode(content, childOffset, depth + 1, nodeBudget)
        children.add(child)
        childOffset = nextChild
      }
    }

    return DerNode(tagClass, isConstructed, tagNumber, content, children) to (idx + length)
  }

  private fun asInt(node: DerNode): Int? {
    if (node.tagClass != 0 || node.isConstructed ||
      (node.tagNumber != TAG_INTEGER && node.tagNumber != TAG_ENUMERATED)) {
      return null
    }
    if (node.content.isEmpty()) return null
    if (node.content.size > 1 &&
      ((node.content[0] == 0.toByte() && node.content[1].toInt() >= 0) ||
        (node.content[0] == 0xFF.toByte() && node.content[1].toInt() < 0))) {
      return null
    }
    return BigInteger(node.content).takeIf { it.bitLength() <= 31 }?.toInt()
  }

  private fun asLong(node: DerNode): Long? {
    if (node.tagClass != 0 || node.isConstructed ||
      (node.tagNumber != TAG_INTEGER && node.tagNumber != TAG_ENUMERATED)) {
      return null
    }
    if (node.content.isEmpty()) return null
    if (node.content.size > 1 &&
      ((node.content[0] == 0.toByte() && node.content[1].toInt() >= 0) ||
        (node.content[0] == 0xFF.toByte() && node.content[1].toInt() < 0))) {
      return null
    }
    return BigInteger(node.content).takeIf { it.bitLength() <= 63 }?.toLong()
  }

  private fun requireUniversal(node: DerNode, tag: Int, field: String) {
    val constructed = tag == TAG_SEQUENCE || tag == TAG_SET
    require(node.tagClass == 0 && node.tagNumber == tag && node.isConstructed == constructed) {
      "Invalid KeyDescription field: $field"
    }
  }

  private fun asBoolean(node: DerNode): Boolean? {
    if (node.tagClass != 0 || node.isConstructed || node.tagNumber != TAG_BOOLEAN ||
      node.content.size != 1 || (node.content[0] != 0.toByte() && node.content[0] != 0xFF.toByte())) {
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
