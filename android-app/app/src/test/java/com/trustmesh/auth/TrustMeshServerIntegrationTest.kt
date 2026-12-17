package com.trustmesh.auth

import com.trustmesh.auth.core.export.EvidenceSanitizer
import com.trustmesh.auth.core.model.SanitizedEvidencePayload
import com.trustmesh.auth.core.model.SecurityLevel
import com.trustmesh.auth.core.network.ServerUrlValidation
import com.trustmesh.auth.core.network.ServerUrlValidator
import com.trustmesh.auth.core.network.TrustMeshNetworkClient
import com.trustmesh.auth.core.network.VerifyEvidenceRequestDto
import kotlinx.coroutines.test.runTest
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.util.Base64

class TrustMeshServerIntegrationTest {

  private lateinit var mockServer: MockWebServer
  private lateinit var client: TrustMeshNetworkClient

  @Before
  fun setUp() {
    mockServer = MockWebServer()
    mockServer.start()
    client = TrustMeshNetworkClient()
  }

  @After
  fun tearDown() {
    mockServer.shutdown()
  }

  @Test
  fun `url validator enforces HTTPS on physical servers and permits HTTP only on emulator loopback`() {
    assertTrue(ServerUrlValidator.validate("http://10.0.2.2:8765") is ServerUrlValidation.Valid)
    assertTrue(ServerUrlValidator.validate("https://attest.trustmesh.example.com") is ServerUrlValidation.Valid)
    assertTrue(ServerUrlValidator.validate("http://192.168.1.50:8765") is ServerUrlValidation.Invalid)
    assertTrue(ServerUrlValidator.validate("http://attest.trustmesh.example.com") is ServerUrlValidation.Invalid)
  }

  @Test
  fun `fetchServerChallenge parses fresh challenge from GET challenge`() = runTest {
    val challengeB64 = Base64.getEncoder().encodeToString("server-fresh-nonce-123".toByteArray())
    mockServer.enqueue(
      MockResponse()
        .setResponseCode(200)
        .setBody("""{"challengeBase64":"$challengeB64","challengeId":"ch-9001"}""")
    )

    val baseUrl = mockServer.url("/").toString().trimEnd('/')
    val res = client.fetchServerChallenge(baseUrl)
    assertTrue(res.isSuccess)
    val ch = res.getOrThrow()
    assertEquals(challengeB64, ch.challengeBase64)
    assertEquals("ch-9001", ch.challengeId)
    assertEquals("/challenge", mockServer.takeRequest().path)
  }

  @Test
  fun `submitVerification returns VERIFIED when server accepts hardware attestation`() = runTest {
    mockServer.enqueue(
      MockResponse()
        .setResponseCode(200)
        .setBody(
          """
          {
            "verified": true,
            "status": "VERIFIED",
            "securityLevel": "STRONGBOX",
            "failureReasons": [],
            "requestId": "req-sb-42",
            "policyChecks": [
              {"id": "package_identity", "name": "Package Identity", "passed": true, "detail": "com.trustmesh.auth"}
            ]
          }
          """.trimIndent()
        )
    )

    val baseUrl = mockServer.url("/").toString().trimEnd('/')
    val result = client.submitVerification(baseUrl, sampleRequest())

    val recorded = mockServer.takeRequest()
    assertEquals("/verify", recorded.path)
    assertEquals("POST", recorded.method)
    assertTrue(result.verified)
    assertEquals("VERIFIED", result.statusLabel)
    assertEquals(SecurityLevel.STRONGBOX, result.observedSecurityLevel)
    assertEquals("req-sb-42", result.serverRequestId)
  }

  @Test
  fun `submitVerification reports REJECTED on 403 and never creates fake positive`() = runTest {
    mockServer.enqueue(
      MockResponse()
        .setResponseCode(403)
        .setBody(
          """
          {
            "verified": false,
            "status": "REJECTED",
            "securityLevel": "SOFTWARE",
            "failureReasons": ["SOFTWARE_KEY_FORBIDDEN", "WRONG_SIGNING_DIGEST"]
          }
          """.trimIndent()
        )
    )

    val baseUrl = mockServer.url("/").toString().trimEnd('/')
    val result = client.submitVerification(baseUrl, sampleRequest())

    assertFalse(result.verified)
    assertEquals("REJECTED", result.statusLabel)
    assertEquals(SecurityLevel.SOFTWARE, result.observedSecurityLevel)
    assertEquals(403, result.httpStatusCode)
    assertTrue(result.failureReasons.contains("WRONG_SIGNING_DIGEST"))
  }

  @Test
  fun `evidence sanitizer exports required fields and excludes private keys, credentials, biometrics, and serials`() {
    val payload = SanitizedEvidencePayload(
      packageName = "com.trustmesh.auth",
      appVersionName = "1.0.0",
      appVersionCode = 1L,
      signingCertificateSha256 = "a".repeat(64),
      signingCertificateIsDebug = false,
      deviceModel = "Google Pixel 9",
      androidApiLevel = 35,
      strongBoxSupported = true,
      requestedSecurityLevel = "STRONGBOX",
      observedSecurityLevel = "STRONGBOX",
      challengeBase64 = "Y2hhbGxlbmdl",
      challengeHex = "6368616c6c656e6765",
      challengeSource = "SERVER_ISSUED",
      signatureAlgorithm = "SHA256withECDSA",
      signatureBase64 = "c2ln",
      publicKeySpkiBase64 = "c3BraQ==",
      certificateChainLeafFirstBase64 = listOf("leafCert", "interCert", "rootCert"),
      generatedAtEpochMs = 1700000000000L,
    )

    val json = EvidenceSanitizer.toSanitizedPrettyJson(payload)
    assertFalse(EvidenceSanitizer.containsForbiddenSensitiveKeys(json))

    val mapAdapter = com.squareup.moshi.Moshi.Builder()
      .addLast(com.squareup.moshi.kotlin.reflect.KotlinJsonAdapterFactory())
      .build()
      .adapter<Map<String, Any?>>(
        com.squareup.moshi.Types.newParameterizedType(Map::class.java, String::class.java, Any::class.java)
      )
    val parsed = mapAdapter.fromJson(json)!!
    assertEquals("com.trustmesh.auth", parsed["packageName"])
    @Suppress("UNCHECKED_CAST")
    val chain = parsed["certificateChainLeafFirstBase64"] as List<String>
    assertEquals("leafCert", chain[0])
    assertEquals("STRONGBOX", parsed["observedSecurityLevel"])
    assertFalse(parsed.containsKey("privateKey"))
    assertFalse(parsed.containsKey("serialNumber"))
    assertFalse(parsed.containsKey("biometricTemplate"))
  }

  private fun sampleRequest() = VerifyEvidenceRequestDto(
    schemaVersion = "trustmesh.attestation.v1",
    packageName = "com.trustmesh.auth",
    appVersionName = "1.0.0",
    appVersionCode = 1L,
    signingCertificateSha256 = "a".repeat(64),
    signingCertificateIsDebug = false,
    deviceModel = "Pixel 9",
    androidApiLevel = 35,
    strongBoxSupported = true,
    requestedSecurityLevel = "STRONGBOX",
    observedSecurityLevel = "STRONGBOX",
    challengeBase64 = "Y2hhbGxlbmdl",
    challengeId = "ch-1",
    signatureAlgorithm = "SHA256withECDSA",
    signatureBase64 = "c2ln",
    publicKeySpkiBase64 = "c3BraQ==",
    certificateChainBase64 = listOf("leaf"),
  )
}
