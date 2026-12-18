package com.trustmesh.auth

import androidx.activity.ComponentActivity
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performTextInput
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.trustmesh.auth.ui.theme.TrustMeshAuthTheme
import com.trustmesh.auth.ui.screens.LoginScreen
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class LoginScreenUiTest {
  @get:Rule
  val composeRule = createAndroidComposeRule<ComponentActivity>()

  @Test
  fun loginFieldsAndContinueAreDisplayed() {
    composeRule.setContent {
      TrustMeshAuthTheme {
        LoginScreen(onLogin = {})
      }
    }

    composeRule.onNodeWithTag("login_identity").assertIsDisplayed()
    composeRule.onNodeWithTag("login_password").assertIsDisplayed()
    composeRule.onNodeWithTag("login_continue").assertIsDisplayed()
  }

  @Test
  fun continueAcceptsValidLocalUiInput() {
    var submitted = false
    composeRule.setContent {
      TrustMeshAuthTheme {
        LoginScreen(onLogin = { submitted = true })
      }
    }

    composeRule.onNodeWithTag("login_identity").performTextInput("test@example.com")
    composeRule.onNodeWithTag("login_password").performTextInput("12345678")
    composeRule.onNodeWithTag("login_continue").performClick()

    composeRule.runOnIdle {
      assert(submitted)
    }
  }
}
