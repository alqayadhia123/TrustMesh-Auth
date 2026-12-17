package com.trustmesh.auth

import com.trustmesh.auth.core.crypto.AndroidAttestationExtensionParser
import com.trustmesh.auth.core.model.SecurityLevel
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class AndroidAttestationDerParserTest {
  @Test
  fun parsesExpectedKeyDescriptionFields() {
    val challenge = "strict-parser-challenge".toByteArray()
    val parsed = AndroidAttestationExtensionParser.parseKeyDescription(
      AttestationTestFixtures.buildAttestationExtensionPayload(
        attestationSecurityLevel = 1,
        challenge = challenge,
      )
    )

    assertEquals(SecurityLevel.TEE, parsed.attestationSecurityLevel)
    assertTrue(parsed.attestationChallengeBytes!!.contentEquals(challenge))
    assertEquals("com.trustmesh.auth", parsed.attestedPackages.single().first)
    assertEquals(1L, parsed.attestedPackages.single().second)
  }

  @Test
  fun rejectsTrailingBytesAndNonMinimalDerLengths() {
    assertFailsWithIllegalArgument {
      AndroidAttestationExtensionParser.parseSingleNode(byteArrayOf(0x30, 0x00, 0x00))
    }
    assertFailsWithIllegalArgument {
      AndroidAttestationExtensionParser.parseSingleNode(byteArrayOf(0x30, 0x81.toByte(), 0x00))
    }
    assertFailsWithIllegalArgument {
      AndroidAttestationExtensionParser.parseSingleNode(byteArrayOf(0x1f, 0x1e, 0x00))
    }
  }

  @Test
  fun rejectsMalformedKeyDescriptionFieldOrder() {
    val valid = AttestationTestFixtures.buildAttestationExtensionPayload(
      attestationSecurityLevel = 1,
      challenge = byteArrayOf(1, 2, 3),
    )
    val headerSize = if ((valid[1].toInt() and 0x80) == 0) 2 else 2 + (valid[1].toInt() and 0x7F)
    val malformed = valid.copyOf().also { it[headerSize] = 0x04 }
    assertFailsWithIllegalArgument {
      AndroidAttestationExtensionParser.parseKeyDescription(malformed)
    }
  }

  private fun assertFailsWithIllegalArgument(block: () -> Unit) {
    try {
      block()
      throw AssertionError("Expected malformed DER to be rejected")
    } catch (expected: IllegalArgumentException) {
      assertTrue(expected.message.orEmpty().isNotBlank())
    }
  }
}
