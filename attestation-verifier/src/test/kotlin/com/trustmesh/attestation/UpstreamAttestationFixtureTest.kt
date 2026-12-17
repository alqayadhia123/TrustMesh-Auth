package com.trustmesh.attestation

import com.android.keyattestation.verifier.GoogleTrustAnchors
import com.android.keyattestation.verifier.VerificationResult
import com.android.keyattestation.verifier.Verifier
import com.android.keyattestation.verifier.challengecheckers.ChallengeMatcher
import com.android.keyattestation.verifier.challengecheckers.InsecureSkipChallengeChecker
import com.google.protobuf.ByteString
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.time.Instant
import kotlin.test.Test
import kotlin.test.assertIs

class UpstreamAttestationFixtureTest {
    private fun loadChain(): List<X509Certificate> {
        val stream = javaClass.getResourceAsStream("/fixtures/blueline-TEE-EC-NONE.pem")
            ?: error("Missing pinned upstream fixture")
        val factory = CertificateFactory.getInstance("X.509")
        return stream.bufferedReader().use { reader ->
            factory.generateCertificates(reader).map { it as X509Certificate }
        }
    }

    private fun verifier() = Verifier(
        { GoogleTrustAnchors },
        { emptySet() },
        { Instant.parse("2018-09-28T00:00:00Z") },
    )

    @Test
    fun upstreamFixtureHasValidGoogleCertificatePath() {
        val result = verifier().verify(loadChain(), InsecureSkipChallengeChecker)
        assertIs<VerificationResult.Success>(result)
    }

    @Test
    fun upstreamFixtureRejectsMismatchedChallenge() {
        val result = verifier().verify(
            loadChain(),
            ChallengeMatcher(ByteString.copyFromUtf8("not-the-fixture-challenge")),
        )
        assertIs<VerificationResult.ChallengeMismatch>(result)
    }
}
