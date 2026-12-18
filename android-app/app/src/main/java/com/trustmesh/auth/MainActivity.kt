package com.trustmesh.auth

import android.os.Bundle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.fragment.app.FragmentActivity
import androidx.appcompat.app.AppCompatDelegate
import androidx.core.os.LocaleListCompat
import com.trustmesh.auth.ui.TrustMeshApp
import com.trustmesh.auth.ui.theme.TrustMeshAuthTheme

/**
 * Extends FragmentActivity to support androidx.biometric.BiometricPrompt with CryptoObject.
 */
class MainActivity : FragmentActivity() {
  override fun onCreate(savedInstanceState: Bundle?) {
    super.onCreate(savedInstanceState)
    enableEdgeToEdge()
    setContent {
      TrustMeshAuthTheme {
        TrustMeshApp(
          onLocaleChange = { english ->
            AppCompatDelegate.setApplicationLocales(
              LocaleListCompat.forLanguageTags(if (english) "en" else "ar"),
            )
          },
        )
      }
    }
  }
}
