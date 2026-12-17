package com.trustmesh.auth.core.crypto

import android.content.Context
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import com.trustmesh.auth.R
import com.trustmesh.auth.core.model.BiometricCapability
import java.security.Signature

sealed interface BiometricSigningOutcome {
  data class Succeeded(val signatureBytes: ByteArray) : BiometricSigningOutcome
  data class Cancelled(val code: Int, val message: String) : BiometricSigningOutcome
  data class Error(val code: Int, val message: String) : BiometricSigningOutcome
  data class BiometricRejected(val attemptMessage: String) : BiometricSigningOutcome
}

object BiometricAuthController {

  fun inspectCapability(context: Context): BiometricCapability {
    val manager = BiometricManager.from(context)
    val status = manager.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG)
    return when (status) {
      BiometricManager.BIOMETRIC_SUCCESS ->
        BiometricCapability(
          statusCode = status,
          isStrongAvailable = true,
          label = "BIOMETRIC_STRONG Ready",
          detail = "Class 3 strong biometric hardware is available and enrolled.",
        )
      BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED ->
        BiometricCapability(
          statusCode = status,
          isStrongAvailable = false,
          label = "No Strong Biometric Enrolled",
          detail = "Enroll a Class 3 fingerprint/face biometric in Android Security settings.",
        )
      BiometricManager.BIOMETRIC_ERROR_NO_HARDWARE ->
        BiometricCapability(
          statusCode = status,
          isStrongAvailable = false,
          label = "No Biometric Hardware",
          detail = "Device reports BIOMETRIC_ERROR_NO_HARDWARE for BIOMETRIC_STRONG.",
        )
      BiometricManager.BIOMETRIC_ERROR_HW_UNAVAILABLE ->
        BiometricCapability(
          statusCode = status,
          isStrongAvailable = false,
          label = "Biometric Hardware Unavailable",
          detail = "Strong biometric sensor is temporarily unavailable.",
        )
      BiometricManager.BIOMETRIC_ERROR_SECURITY_UPDATE_REQUIRED ->
        BiometricCapability(
          statusCode = status,
          isStrongAvailable = false,
          label = "Security Update Required",
          detail = "Biometric sensor requires a security patch before Class 3 use.",
        )
      else ->
        BiometricCapability(
          statusCode = status,
          isStrongAvailable = false,
          label = "Unavailable (Code $status)",
          detail = "BiometricManager returned status code $status.",
        )
    }
  }

  fun authenticateAndSign(
    activity: FragmentActivity,
    initializedSignature: Signature,
    challengeBytes: ByteArray,
    onAttemptFailure: (String) -> Unit,
    onResult: (BiometricSigningOutcome) -> Unit,
  ) {
    val executor = ContextCompat.getMainExecutor(activity)
    val callback = object : BiometricPrompt.AuthenticationCallback() {
      override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
        val unlockedSig = result.cryptoObject?.signature
        if (unlockedSig == null) {
          onResult(
            BiometricSigningOutcome.Error(
              code = -1,
              message = "BiometricPrompt succeeded without returning an unlocked CryptoObject Signature.",
            )
          )
          return
        }
        try {
          unlockedSig.update(challengeBytes)
          val signedBytes = unlockedSig.sign()
          onResult(BiometricSigningOutcome.Succeeded(signedBytes))
        } catch (e: Exception) {
          onResult(
            BiometricSigningOutcome.Error(
              code = -2,
              message = "Signing failed after biometric unlock (${e::class.simpleName}): ${e.message}",
            )
          )
        }
      }

      override fun onAuthenticationFailed() {
        onAttemptFailure("Biometric sample did not match enrolled Class 3 credential. Try again.")
      }

      override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
        val msg = errString.toString()
        when (errorCode) {
          BiometricPrompt.ERROR_USER_CANCELED,
          BiometricPrompt.ERROR_NEGATIVE_BUTTON,
          BiometricPrompt.ERROR_CANCELED ->
            onResult(BiometricSigningOutcome.Cancelled(errorCode, msg))
          else ->
            onResult(BiometricSigningOutcome.Error(errorCode, msg))
        }
      }
    }

    val prompt = BiometricPrompt(activity, executor, callback)
    val promptInfo = BiometricPrompt.PromptInfo.Builder()
      .setTitle(activity.getString(R.string.biometric_prompt_title))
      .setSubtitle(activity.getString(R.string.biometric_prompt_subtitle))
      .setDescription(activity.getString(R.string.biometric_prompt_description))
      .setNegativeButtonText(activity.getString(R.string.biometric_prompt_negative))
      .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
      .setConfirmationRequired(true)
      .build()

    prompt.authenticate(promptInfo, BiometricPrompt.CryptoObject(initializedSignature))
  }
}
