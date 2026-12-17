package com.trustmesh.attestation

import com.android.keyattestation.verifier.AttestationApplicationId
import com.android.keyattestation.verifier.AttestationPackageInfo
import com.android.keyattestation.verifier.AttestationApplicationIdConstraint
import com.android.keyattestation.verifier.ConstraintConfig
import com.android.keyattestation.verifier.GoogleTrustAnchors
import com.android.keyattestation.verifier.KeyDescription
import com.android.keyattestation.verifier.SecurityLevel
import com.android.keyattestation.verifier.VerificationResult
import com.android.keyattestation.verifier.VerifiedBootState
import com.android.keyattestation.verifier.Verifier
import com.android.keyattestation.verifier.challengecheckers.ChallengeMatcher
import com.google.gson.Gson
import com.google.gson.JsonParseException
import com.google.protobuf.ByteString
import com.sun.net.httpserver.HttpExchange
import com.sun.net.httpserver.HttpServer
import java.math.BigInteger
import java.net.InetSocketAddress
import java.security.MessageDigest
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.time.Instant
import java.util.Base64
import java.util.concurrent.Executors

private const val MAX_BODY_BYTES = 160_000
private val gson = Gson()

private data class VerifyRequest(
    val certificate_chain_base64: List<String> = emptyList(),
    val expected_challenge_base64: String = "",
    val public_key_x509_base64: String = "",
)

private data class VerifyResponse(
    val verified: Boolean,
    val reason: String,
    val security_level: String? = null,
    val verified_boot_state: String? = null,
    val device_locked: Boolean? = null,
    val application_id_verified: Boolean = false,
    val key_origin_generated: Boolean = false,
    val user_authentication_required: Boolean = false,
    val public_key_matches: Boolean = false,
)

private class AttestationVerifier {
    private val packageName = requireEnv("TRUSTMESH_ANDROID_PACKAGE_NAME").also {
        require(it.length <= 255 && it.matches(Regex("[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z][A-Za-z0-9_]*)+"))) {
            "TRUSTMESH_ANDROID_PACKAGE_NAME must be a valid multi-segment Android package name"
        }
    }
    private val minVersion = BigInteger(requireEnv("TRUSTMESH_ANDROID_MIN_VERSION_CODE")).also {
        require(it.signum() > 0) { "TRUSTMESH_ANDROID_MIN_VERSION_CODE must be positive" }
    }
    private val signingDigests = requireEnv("TRUSTMESH_ANDROID_SIGNING_CERT_SHA256_BASE64")
        .split(',').map(String::trim).filter(String::isNotEmpty)
        .map { ByteString.copyFrom(Base64.getDecoder().decode(it)) }.toSet()
        .also { digests -> require(digests.isNotEmpty() && digests.all { it.size() == 32 }) {
            "At least one valid 32-byte SHA-256 signing certificate digest is required"
        } }
    private val expectedAppId = AttestationApplicationId(
        setOf(AttestationPackageInfo(packageName, minVersion)), signingDigests
    )
    private val revocationCache = GoogleRevocationCache()
    private val verifier = Verifier(
        trustAnchorsSource = GoogleTrustAnchors,
        revokedSerialsSource = revocationCache::get,
        instantSource = { Instant.now() },
        expectedAttestationApplicationId = expectedAppId,
        constraintConfig = ConstraintConfig(
            attestationApplicationId = AttestationApplicationIdConstraint.STRICT
        ),
    )

    fun verify(request: VerifyRequest): VerifyResponse {
        if (request.certificate_chain_base64.size !in 2..8) {
            return VerifyResponse(false, "CERTIFICATE_CHAIN_LENGTH_INVALID")
        }
        val expectedChallenge = decodeBase64(request.expected_challenge_base64)
            ?: return VerifyResponse(false, "EXPECTED_CHALLENGE_INVALID")
        if (expectedChallenge.size !in 16..128) {
            return VerifyResponse(false, "EXPECTED_CHALLENGE_LENGTH_INVALID")
        }
        val expectedPublicKey = decodeBase64(request.public_key_x509_base64)
            ?: return VerifyResponse(false, "PUBLIC_KEY_ENCODING_INVALID")
        val chain = try {
            val factory = CertificateFactory.getInstance("X.509")
            request.certificate_chain_base64.map { encoded ->
                val bytes = decodeBase64(encoded)
                    ?: return VerifyResponse(false, "CERTIFICATE_ENCODING_INVALID")
                factory.generateCertificate(bytes.inputStream()) as X509Certificate
            }
        } catch (_: Exception) {
            return VerifyResponse(false, "CERTIFICATE_CHAIN_PARSE_FAILED")
        }
        val result = try {
            verifier.verify(chain, ChallengeMatcher(expectedChallenge))
        } catch (_: Exception) {
            return VerifyResponse(false, "VERIFIER_DEPENDENCY_OR_REVOCATION_CHECK_FAILED")
        }
        if (result !is VerificationResult.Success) {
            val reason = when (result) {
                VerificationResult.ChallengeMismatch -> "ATTESTATION_CHALLENGE_MISMATCH"
                is VerificationResult.PathValidationFailure -> "ATTESTATION_CERTIFICATE_PATH_INVALID"
                is VerificationResult.ChainParsingFailure -> "ATTESTATION_CHAIN_PARSE_FAILED"
                is VerificationResult.ExtensionParsingFailure -> "ATTESTATION_EXTENSION_PARSE_FAILED"
                is VerificationResult.ConstraintViolation ->
                    if (result.constraintLabel == AttestationApplicationIdConstraint.LABEL)
                        "ATTESTATION_APPLICATION_ID_MISMATCH"
                    else "ATTESTATION_CONSTRAINT_VIOLATION"
                VerificationResult.SoftwareAttestationUnsupported -> "SOFTWARE_ATTESTATION_UNSUPPORTED"
                is VerificationResult.Success -> "ANDROID_KEY_ATTESTATION_VERIFIED"
            }
            return VerifyResponse(false, reason)
        }
        val description = try {
            KeyDescription.parseFrom(chain.first())
        } catch (_: Exception) {
            return VerifyResponse(false, "ATTESTATION_EXTENSION_PARSE_FAILED")
        } ?: return VerifyResponse(false, "ATTESTATION_EXTENSION_MISSING")

        val appIdValid = true
        val generated = description.hardwareEnforced.origin?.name == "GENERATED"
        val hardwareAuth = description.hardwareEnforced
        val authRequired = hardwareAuth.userAuthType == BigInteger.valueOf(2) &&
            hardwareAuth.noAuthRequired != true &&
            (hardwareAuth.authTimeout == null || hardwareAuth.authTimeout == BigInteger.ZERO)
        val p256SigningKey = hardwareAuth.algorithms == BigInteger.valueOf(3) &&
            hardwareAuth.keySize == BigInteger.valueOf(256) &&
            hardwareAuth.ecCurve == BigInteger.ONE &&
            hardwareAuth.digests?.contains(BigInteger.valueOf(4)) == true &&
            hardwareAuth.purposes?.contains(BigInteger.valueOf(2)) == true
        val publicKeyMatches = MessageDigest.isEqual(result.publicKey.encoded, expectedPublicKey)
        val hardwareLevel = result.securityLevel == SecurityLevel.TRUSTED_ENVIRONMENT ||
            result.securityLevel == SecurityLevel.STRONG_BOX
        val bootTrusted = result.verifiedBootState == VerifiedBootState.VERIFIED && result.deviceLocked
        val accepted = hardwareLevel && bootTrusted && appIdValid && generated &&
            authRequired && p256SigningKey && publicKeyMatches
        val reason = when {
            !hardwareLevel -> "ATTESTATION_SECURITY_LEVEL_NOT_HARDWARE_BACKED"
            !bootTrusted -> "DEVICE_BOOT_STATE_NOT_VERIFIED_OR_UNLOCKED"
            !appIdValid -> "ATTESTATION_APPLICATION_ID_MISMATCH"
            !generated -> "KEY_ORIGIN_NOT_HARDWARE_GENERATED"
            !authRequired -> "PER_OPERATION_USER_AUTHORIZATION_NOT_ATTESTED"
            !p256SigningKey -> "KEY_NOT_HARDWARE_ENFORCED_P256_SHA256_SIGNING"
            !publicKeyMatches -> "ATTESTED_PUBLIC_KEY_MISMATCH"
            else -> "ANDROID_KEY_ATTESTATION_VERIFIED"
        }
        return VerifyResponse(
            accepted, reason, result.securityLevel.name, result.verifiedBootState.name,
            result.deviceLocked, appIdValid, generated, authRequired, publicKeyMatches
        )
    }
}

private fun decodeBase64(value: String): ByteArray? = try {
    Base64.getDecoder().decode(value)
} catch (_: IllegalArgumentException) { null }

private fun requireEnv(name: String): String =
    System.getenv(name)?.takeIf(String::isNotBlank) ?: error("Required environment variable is missing: $name")

private fun respond(exchange: HttpExchange, status: Int, body: Any) {
    val bytes = gson.toJson(body).toByteArray(Charsets.UTF_8)
    exchange.responseHeaders.set("Content-Type", "application/json; charset=utf-8")
    exchange.sendResponseHeaders(status, bytes.size.toLong())
    exchange.responseBody.use { it.write(bytes) }
}

private fun handleVerify(exchange: HttpExchange, verifier: AttestationVerifier) {
    if (exchange.requestMethod != "POST") {
        respond(exchange, 405, mapOf("error" to "method_not_allowed")); return
    }
    val body = exchange.requestBody.use { it.readNBytes(MAX_BODY_BYTES + 1) }
    if (body.size > MAX_BODY_BYTES) {
        respond(exchange, 413, mapOf("error" to "request_too_large")); return
    }
    val request = try {
        gson.fromJson(body.toString(Charsets.UTF_8), VerifyRequest::class.java)
    } catch (_: JsonParseException) {
        respond(exchange, 400, mapOf("error" to "invalid_json")); return
    }
    try { respond(exchange, 200, verifier.verify(request)) }
    catch (_: Exception) { respond(exchange, 503, VerifyResponse(false, "ATTESTATION_VERIFIER_UNAVAILABLE")) }
}

fun main() {
    val port = (System.getenv("TRUSTMESH_ATTESTATION_PORT") ?: "8765").toInt()
    val verifier = AttestationVerifier()
    val server = HttpServer.create(InetSocketAddress("127.0.0.1", port), 32)
    server.createContext("/health") { exchange ->
        if (exchange.requestMethod == "GET") respond(exchange, 200, mapOf("status" to "ok", "verifier" to "android-keyattestation-0.4"))
        else respond(exchange, 405, mapOf("error" to "method_not_allowed"))
    }
    server.createContext("/verify") { exchange -> handleVerify(exchange, verifier) }
    server.executor = Executors.newFixedThreadPool(4)
    server.start()
    println("TrustMesh attestation verifier listening on 127.0.0.1:$port")
}
