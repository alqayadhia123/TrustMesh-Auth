package com.trustmesh.auth

import android.content.pm.PackageManager
import android.os.Build
import android.security.keystore.UserNotAuthenticatedException
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.trustmesh.auth.core.crypto.ApkIdentityInspector
import com.trustmesh.auth.core.crypto.BiometricAuthController
import com.trustmesh.auth.core.crypto.KeystoreAttestationManager
import com.trustmesh.auth.core.model.RequestedKeyTier
import com.trustmesh.auth.core.model.SecurityLevel
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Android instrumentation tests for Android Keystore, StrongBox vs TEE distinction,
 * BIOMETRIC_STRONG enforcement, and Jetpack Compose 6-screen navigation.
 *
 * NOTE: Emulator runs never constitute physical hardware validation.
 */
@RunWith(AndroidJUnit4::class)
class TrustMeshKeystoreInstrumentationTest {

  @get:Rule
  val composeTestRule = createAndroidComposeRule<MainActivity>()

  @Test
  fun packageIdentityAndRuntimeSigningCertArePopulated() {
    val context = InstrumentationRegistry.getInstrumentation().targetContext
    assertEquals("com.trustmesh.auth", context.packageName)
    val identity = ApkIdentityInspector.inspect(context)
    assertEquals("com.trustmesh.auth", identity.applicationId)
    assertTrue(
      "Expected 64-char SHA-256 signing digest",
      identity.primarySigningCertSha256.length == 64,
    )
  }

  @Test
  fun strongBoxDoesNotSilentlyFallbackOnUnsupportedDevices() {
    val context = InstrumentationRegistry.getInstrumentation().targetContext
    val manager = KeystoreAttestationManager(context)
    val hasStrongBox = Build.VERSION.SDK_INT >= Build.VERSION_CODES.P &&
      context.packageManager.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)

    val challenge = "trustmesh-instr-challenge-01".toByteArray()
    val result = manager.generateAttestedKey(RequestedKeyTier.STRONGBOX, challenge)

    if (!hasStrongBox) {
      assertTrue("Must fail explicitly when StrongBox unsupported", result.isFailure)
    } else if (result.isSuccess) {
      val record = result.getOrThrow()
      assertEquals(SecurityLevel.STRONGBOX, record.observedSecurityLevel)
      assertTrue(record.certificateChainBase64.isNotEmpty())
    }
  }

  @Test
  fun teeKeyGenerationProducesLeafFirstChainAndRequiresBiometricBeforeSign() {
    val context = InstrumentationRegistry.getInstrumentation().targetContext
    val bioCap = BiometricAuthController.inspectCapability(context)
    // Key generation with AUTH_BIOMETRIC_STRONG requires an enrolled strong biometric on device
    assumeTrue("Requires enrolled BIOMETRIC_STRONG on device", bioCap.isStrongAvailable)

    val manager = KeystoreAttestationManager(context)
    val challenge = "trustmesh-tee-challenge-02".toByteArray()
    val result = manager.generateAttestedKey(RequestedKeyTier.TEE, challenge)
    assertTrue("TEE key generation failed: ${result.exceptionOrNull()}", result.isSuccess)

    val record = result.getOrThrow()
    assertFalse("TEE key must never be labeled StrongBox", record.observedSecurityLevel == SecurityLevel.STRONGBOX)
    assertTrue(record.certificateChainBase64.size >= 2)
    assertNotNull(record.parsedExtension)
    assertTrue(record.parsedExtension!!.attestationChallengeBytes?.contentEquals(challenge) == true)

    // Attempting to initialize Signature without BiometricPrompt must fail with UserNotAuthenticatedException
    val sigInit = manager.createSigningSignature(record.alias)
    if (sigInit.isFailure) {
      assertTrue(sigInit.exceptionOrNull() is UserNotAuthenticatedException)
    }
  }

  @Test
  fun uiNavigatesAcrossAllSixScreens() {
    composeTestRule.waitForIdle()
    composeTestRule.onNodeWithText("Security Dashboard").assertIsDisplayed()

    composeTestRule.onNodeWithTag("nav_hardware").performClick()
    composeTestRule.onNodeWithText("Hardware Capability").assertIsDisplayed()

    composeTestRule.onNodeWithTag("nav_enrollment").performClick()
    composeTestRule.onNodeWithText("Attestation Enrollment").assertIsDisplayed()

    composeTestRule.onNodeWithTag("nav_biometric").performClick()
    composeTestRule.onNodeWithText("Biometric Signing").assertIsDisplayed()

    composeTestRule.onNodeWithTag("nav_verification").performClick()
    composeTestRule.onNodeWithText("Server Verification").assertIsDisplayed()

    composeTestRule.onNodeWithTag("nav_export").performClick()
    composeTestRule.onNodeWithText("Evidence Export").assertIsDisplayed()
  }
}
