package com.trustmesh.auth

import android.content.Context
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.test.core.app.ApplicationProvider
import com.trustmesh.auth.core.crypto.ApkIdentityInspector
import com.trustmesh.auth.core.crypto.KeystoreAttestationManager
import com.trustmesh.auth.core.model.RequestedKeyTier
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class TrustMeshRobolectricTest {

  @get:Rule
  val composeTestRule = createAndroidComposeRule<MainActivity>()

  @Test
  fun `applicationId is strictly com trustmesh auth`() {
    val context = ApplicationProvider.getApplicationContext<Context>()
    assertEquals("com.trustmesh.auth", context.packageName)
    assertEquals("com.trustmesh.auth", BuildConfig.APPLICATION_ID)
    val identity = ApkIdentityInspector.inspect(context)
    assertEquals("com.trustmesh.auth", identity.applicationId)
  }

  @Test
  fun `StrongBox request fails explicitly without silent fallback when FEATURE_STRONGBOX_KEYSTORE is absent`() {
    val context = ApplicationProvider.getApplicationContext<Context>()
    val manager = KeystoreAttestationManager(context)
    val probe = manager.probeHardwareCapabilities()
    if (!probe.strongBoxFeatureSupported) {
      val result = manager.generateAttestedKey(
        requestedTier = RequestedKeyTier.STRONGBOX,
        challengeBytes = "test-challenge-bytes".toByteArray(),
      )
      assertTrue("StrongBox should fail explicitly when unsupported", result.isFailure)
      assertTrue(
        result.exceptionOrNull()?.message?.contains("No silent fallback", ignoreCase = true) == true
      )
    }
  }

  @Test
  fun `navigation bar switches across all six security screens`() {
    composeTestRule.waitForIdle()
    composeTestRule.onNodeWithText("Security Dashboard").assertIsDisplayed()

    composeTestRule.onNodeWithTag("nav_hardware").performClick()
    composeTestRule.waitForIdle()
    composeTestRule.onNodeWithText("Hardware Capability").assertIsDisplayed()

    composeTestRule.onNodeWithTag("nav_enrollment").performClick()
    composeTestRule.waitForIdle()
    composeTestRule.onNodeWithText("Attestation Enrollment").assertIsDisplayed()

    composeTestRule.onNodeWithTag("nav_biometric").performClick()
    composeTestRule.waitForIdle()
    composeTestRule.onNodeWithText("Biometric Signing").assertIsDisplayed()

    composeTestRule.onNodeWithTag("nav_verification").performClick()
    composeTestRule.waitForIdle()
    composeTestRule.onNodeWithText("Server Verification").assertIsDisplayed()

    composeTestRule.onNodeWithTag("nav_export").performClick()
    composeTestRule.waitForIdle()
    composeTestRule.onNodeWithText("Evidence Export").assertIsDisplayed()
  }
}
