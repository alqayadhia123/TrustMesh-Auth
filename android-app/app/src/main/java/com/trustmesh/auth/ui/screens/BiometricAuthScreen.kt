package com.trustmesh.auth.ui.screens

import android.content.Context
import android.content.ContextWrapper
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.Fingerprint
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.Verified
import androidx.compose.material3.Button
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import com.trustmesh.auth.R
import androidx.compose.ui.unit.dp
import androidx.fragment.app.FragmentActivity
import com.trustmesh.auth.core.crypto.BiometricAuthController
import com.trustmesh.auth.core.crypto.BiometricSigningOutcome
import com.trustmesh.auth.ui.TrustMeshUiState
import com.trustmesh.auth.ui.components.KeyValueRow
import com.trustmesh.auth.ui.components.MonoCodeBox
import com.trustmesh.auth.ui.components.SecuritySectionCard
import com.trustmesh.auth.ui.components.StatusTone
import java.security.Signature

@Composable
fun BiometricAuthScreen(
  state: TrustMeshUiState,
  onPrepareSignature: () -> Result<Signature>,
  onAttemptFailed: (String) -> Unit,
  onBiometricOutcome: (BiometricSigningOutcome) -> Unit,
  onNavigateToVerification: () -> Unit,
  modifier: Modifier = Modifier,
) {
  val context = LocalContext.current
  val bioCap = state.capabilities?.biometricCapability
  val challenge = state.challenge
  val key = state.enrolledKey
  val sig = state.biometricSignature

  Column(
    modifier = modifier
      .fillMaxSize()
      .verticalScroll(rememberScrollState())
      .padding(16.dp),
    verticalArrangement = Arrangement.spacedBy(14.dp),
  ) {
    SecuritySectionCard(
      title = stringResource(R.string.bio_enforcement),
      icon = Icons.Rounded.Fingerprint,
      badgeText = bioCap?.label ?: stringResource(R.string.bio_checking),
      badgeTone = if (bioCap?.isStrongAvailable == true) StatusTone.VERIFIED else StatusTone.WARNING,
    ) {
      KeyValueRow(stringResource(R.string.bio_authenticator_class), stringResource(R.string.bio_authenticator_detail))
      KeyValueRow(stringResource(R.string.bio_validity), stringResource(R.string.bio_validity_detail))
      KeyValueRow(stringResource(R.string.bio_status_detail), bioCap?.detail ?: stringResource(R.string.bio_checking_manager))
      if (key != null) {
        KeyValueRow(stringResource(R.string.bio_key_alias), key.alias, monospace = true)
        KeyValueRow(stringResource(R.string.bio_key_level), key.observedSecurityLevel.displayName)
      } else {
        KeyValueRow(
          stringResource(R.string.bio_key_alias),
          stringResource(R.string.bio_no_key),
          valueColor = MaterialTheme.colorScheme.tertiary,
        )
      }
    }

    SecuritySectionCard(
      title = stringResource(R.string.bio_signing_payload),
      icon = Icons.Rounded.Lock,
      badgeText = if (sig != null) stringResource(R.string.bio_signed) else stringResource(R.string.bio_pending),
      badgeTone = if (sig != null) StatusTone.VERIFIED else StatusTone.INFO,
    ) {
      if (challenge != null) {
        MonoCodeBox(label = stringResource(R.string.bio_challenge_b64), value = challenge.challengeBase64)
        Spacer(Modifier.height(6.dp))
        MonoCodeBox(label = stringResource(R.string.bio_challenge_hex), value = challenge.challengeHex)
      } else {
        Text(
          text = stringResource(R.string.bio_no_challenge),
          style = MaterialTheme.typography.bodyMedium,
          color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
      }

      Spacer(Modifier.height(12.dp))

      Button(
        onClick = {
          val activity = context.findFragmentActivity()
          if (activity == null) {
            onBiometricOutcome(
              BiometricSigningOutcome.Error(-10, stringResource(R.string.bio_fragment_error))
            )
            return@Button
          }
          if (challenge == null || key == null) {
            onBiometricOutcome(
              BiometricSigningOutcome.Error(-11, stringResource(R.string.bio_prerequisite_error))
            )
            return@Button
          }
          val sigResult = onPrepareSignature()
          sigResult.fold(
            onSuccess = { initializedSig ->
              BiometricAuthController.authenticateAndSign(
                activity = activity,
                initializedSignature = initializedSig,
                challengeBytes = challenge.challengeBytes,
                onAttemptFailure = onAttemptFailed,
                onResult = onBiometricOutcome,
              )
            },
            onFailure = { error ->
              onBiometricOutcome(
                BiometricSigningOutcome.Error(
                  -12,
                  "Keystore Signature init failed (${error::class.simpleName}): ${error.message}",
                )
              )
            },
          )
        },
        enabled = challenge != null && key != null && bioCap?.isStrongAvailable == true,
        modifier = Modifier.fillMaxWidth().testTag("biometric_authenticate_sign_button"),
      ) {
        Icon(Icons.Rounded.Fingerprint, contentDescription = null)
        Spacer(Modifier.width(8.dp))
        Text(stringResource(R.string.bio_sign_button))
      }

      state.biometricStatusMessage?.let { msg ->
        Spacer(Modifier.height(10.dp))
        Text(
          text = msg,
          style = MaterialTheme.typography.bodyMedium,
          color = if (state.isBiometricFailure) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.primary,
          modifier = Modifier.testTag("biometric_status_message"),
        )
      }
    }

    if (sig != null) {
      SecuritySectionCard(
        title = stringResource(R.string.bio_signature_output),
        icon = Icons.Rounded.CheckCircle,
        badgeText = if (sig.localPublicKeyVerified) stringResource(R.string.bio_spki_verified) else stringResource(R.string.bio_mismatch),
        badgeTone = if (sig.localPublicKeyVerified) StatusTone.VERIFIED else StatusTone.ERROR,
      ) {
        KeyValueRow(stringResource(R.string.bio_signature_algorithm), sig.algorithm, monospace = true)
        MonoCodeBox(label = stringResource(R.string.bio_signature_b64), value = sig.signatureBase64)
        Spacer(Modifier.height(6.dp))
        MonoCodeBox(label = stringResource(R.string.bio_signature_hex), value = sig.signatureHex)
        Spacer(Modifier.height(10.dp))
        Button(
          onClick = onNavigateToVerification,
          modifier = Modifier.fillMaxWidth().testTag("biometric_proceed_verify_button"),
        ) {
          Icon(Icons.Rounded.Verified, contentDescription = null)
          Spacer(Modifier.width(8.dp))
          Text(stringResource(R.string.bio_proceed_verify))
        }
      }
    }
  }
}

private tailrec fun Context.findFragmentActivity(): FragmentActivity? =
  when (this) {
    is FragmentActivity -> this
    is ContextWrapper -> baseContext.findFragmentActivity()
    else -> null
  }
