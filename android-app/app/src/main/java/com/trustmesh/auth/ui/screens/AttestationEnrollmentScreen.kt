package com.trustmesh.auth.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.CloudDownload
import androidx.compose.material.icons.rounded.Key
import androidx.compose.material.icons.rounded.Link
import androidx.compose.material.icons.rounded.Security
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import com.trustmesh.auth.R
import androidx.compose.ui.unit.dp
import com.trustmesh.auth.core.model.RequestedKeyTier
import com.trustmesh.auth.core.network.ServerUrlValidation
import com.trustmesh.auth.core.network.ServerUrlValidator
import com.trustmesh.auth.ui.TrustMeshUiState
import com.trustmesh.auth.ui.components.KeyValueRow
import com.trustmesh.auth.ui.components.MonoCodeBox
import com.trustmesh.auth.ui.components.SecuritySectionCard
import com.trustmesh.auth.ui.components.StatusTone
import com.trustmesh.auth.ui.components.securityLevelTone

@Composable
fun AttestationEnrollmentScreen(
  state: TrustMeshUiState,
  onServerUrlChange: (String) -> Unit,
  onFetchChallenge: () -> Unit,
  onApplyManualChallenge: (String) -> Unit,
  onSelectKeyTier: (RequestedKeyTier) -> Unit,
  onGenerateKey: () -> Unit,
  onNavigateToBiometric: () -> Unit,
  modifier: Modifier = Modifier,
) {
  var manualChallengeInput by remember { mutableStateOf("") }
  var showManualChallenge by remember { mutableStateOf(false) }

  Column(
    modifier = modifier
      .fillMaxSize()
      .verticalScroll(rememberScrollState())
      .padding(16.dp),
    verticalArrangement = Arrangement.spacedBy(14.dp),
  ) {
    SecuritySectionCard(
      title = stringResource(R.string.enroll_server_challenge),
      icon = Icons.Rounded.CloudDownload,
      badgeText = state.challenge?.source?.name ?: stringResource(R.string.enroll_no_challenge),
      badgeTone = if (state.challenge != null) StatusTone.VERIFIED else StatusTone.WARNING,
    ) {
      OutlinedTextField(
        value = state.serverUrlInput,
        onValueChange = onServerUrlChange,
        label = { Text(stringResource(R.string.enroll_verifier_url)) },
        singleLine = true,
        modifier = Modifier.fillMaxWidth().testTag("enrollment_server_url_input"),
      )
      Spacer(Modifier.height(6.dp))
      Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        FilterChip(
          selected = state.serverUrlInput == ServerUrlValidator.DEFAULT_EMULATOR_BASE_URL,
          onClick = { onServerUrlChange(ServerUrlValidator.DEFAULT_EMULATOR_BASE_URL) },
          label = { Text(stringResource(R.string.enroll_emulator_url)) },
          modifier = Modifier.testTag("chip_emulator_url"),
        )
      }
      when (val validation = state.serverUrlValidation) {
        is ServerUrlValidation.Invalid -> {
          Text(
            text = validation.reason,
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.error,
          )
        }
        is ServerUrlValidation.Valid -> {
          Text(
            text = "Challenge GET: ${validation.challengeUrl}\nVerify POST: ${validation.verifyUrl}",
            style = MaterialTheme.typography.labelMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
          )
        }
      }

      Spacer(Modifier.height(10.dp))

      Button(
        onClick = onFetchChallenge,
        enabled = !state.isFetchingChallenge && state.serverUrlValidation is ServerUrlValidation.Valid,
        modifier = Modifier.fillMaxWidth().testTag("enrollment_fetch_challenge_button"),
      ) {
        if (state.isFetchingChallenge) {
          CircularProgressIndicator(modifier = Modifier.size(18.dp), strokeWidth = 2.dp)
          Spacer(Modifier.width(8.dp))
        }
        Text(stringResource(R.string.enroll_fetch_challenge))
      }

      Spacer(Modifier.height(6.dp))
      OutlinedButton(
        onClick = { showManualChallenge = !showManualChallenge },
        modifier = Modifier.fillMaxWidth().testTag("toggle_manual_challenge_button"),
      ) {
        Text(if (showManualChallenge) stringResource(R.string.enroll_hide_manual) else stringResource(R.string.enroll_enter_manual))
      }

      if (showManualChallenge) {
        Spacer(Modifier.height(8.dp))
        OutlinedTextField(
          value = manualChallengeInput,
          onValueChange = { manualChallengeInput = it },
          label = { Text(stringResource(R.string.enroll_server_challenge_b64)) },
          modifier = Modifier.fillMaxWidth().testTag("manual_challenge_input"),
        )
        Spacer(Modifier.height(6.dp))
        OutlinedButton(
          onClick = { onApplyManualChallenge(manualChallengeInput) },
          modifier = Modifier.fillMaxWidth().testTag("apply_manual_challenge_button"),
        ) {
          Text(stringResource(R.string.enroll_apply_challenge))
        }
      }

      state.challengeError?.let { err ->
        Spacer(Modifier.height(8.dp))
        Text(
          text = err,
          style = MaterialTheme.typography.bodySmall,
          color = MaterialTheme.colorScheme.error,
        )
      }

      state.challenge?.let { ch ->
        Spacer(Modifier.height(10.dp))
        MonoCodeBox(label = stringResource(R.string.enroll_attestation_b64), value = ch.challengeBase64)
        Spacer(Modifier.height(6.dp))
        MonoCodeBox(label = stringResource(R.string.enroll_challenge_hex), value = ch.challengeHex)
      }
    }

    SecuritySectionCard(
      title = stringResource(R.string.enroll_key_enrollment),
      icon = Icons.Rounded.Key,
      badgeText = state.requestedKeyTier.name,
      badgeTone = StatusTone.INFO,
    ) {
      Text(
        text = stringResource(R.string.enroll_select_tier),
        style = MaterialTheme.typography.bodySmall,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
      )
      Spacer(Modifier.height(6.dp))
      Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.spacedBy(8.dp),
      ) {
        FilterChip(
          selected = state.requestedKeyTier == RequestedKeyTier.STRONGBOX,
          onClick = { onSelectKeyTier(RequestedKeyTier.STRONGBOX) },
          label = { Text(stringResource(R.string.enroll_strongbox)) },
          modifier = Modifier.testTag("tier_strongbox_chip"),
        )
        FilterChip(
          selected = state.requestedKeyTier == RequestedKeyTier.TEE,
          onClick = { onSelectKeyTier(RequestedKeyTier.TEE) },
          label = { Text(stringResource(R.string.enroll_tee_only)) },
          modifier = Modifier.testTag("tier_tee_chip"),
        )
      }

      KeyValueRow(
        label = stringResource(R.string.enroll_crypto_spec),
        value = stringResource(R.string.enroll_crypto_spec_detail),
      )

      Spacer(Modifier.height(10.dp))
      Button(
        onClick = onGenerateKey,
        enabled = state.challenge != null && !state.isGeneratingKey,
        modifier = Modifier.fillMaxWidth().testTag("enrollment_generate_key_button"),
      ) {
        if (state.isGeneratingKey) {
          CircularProgressIndicator(modifier = Modifier.size(18.dp), strokeWidth = 2.dp)
          Spacer(Modifier.width(8.dp))
        }
        Text(stringResource(R.string.enroll_generate_key))
      }

      state.keyGenerationError?.let { err ->
        Spacer(Modifier.height(8.dp))
        Text(
          text = err,
          style = MaterialTheme.typography.bodySmall,
          color = MaterialTheme.colorScheme.error,
          modifier = Modifier.testTag("enrollment_key_error_text"),
        )
      }
    }

    state.enrolledKey?.let { key ->
      SecuritySectionCard(
        title = stringResource(R.string.enroll_key_outcome),
        icon = Icons.Rounded.Security,
        badgeText = key.observedSecurityLevel.displayName,
        badgeTone = securityLevelTone(key.observedSecurityLevel),
      ) {
        KeyValueRow(stringResource(R.string.enroll_keystore_alias), key.alias, monospace = true)
        KeyValueRow(stringResource(R.string.enroll_requested_tier), key.requestedTier.displayName)
        KeyValueRow(stringResource(R.string.enroll_observed_level), key.observedSecurityLevel.displayName)
        KeyValueRow(stringResource(R.string.enroll_keyinfo_label), key.keyInfoSecurityLevelLabel, monospace = true)
        MonoCodeBox(label = stringResource(R.string.enroll_spki), value = key.publicKeySpkiBase64)
        Spacer(Modifier.height(8.dp))
        Text(
          text = stringResource(R.string.enroll_certificate_chain),
          style = MaterialTheme.typography.titleSmall,
        )
        key.certificateSummaries.forEach { cert ->
          Spacer(Modifier.height(6.dp))
          MonoCodeBox(
            label = "[${cert.indexLeafFirst}] ${cert.role} • Serial ${cert.serialNumberHex}",
            value = "Subject: ${cert.subjectDn}\nIssuer: ${cert.issuerDn}\nValid: ${cert.notBeforeIso} -> ${cert.notAfterIso}",
          )
        }

        Spacer(Modifier.height(10.dp))
        Button(
          onClick = onNavigateToBiometric,
          modifier = Modifier.fillMaxWidth().testTag("enrollment_proceed_biometric_button"),
        ) {
          Icon(Icons.Rounded.Link, contentDescription = null)
          Spacer(Modifier.width(8.dp))
          Text(stringResource(R.string.enroll_proceed_biometric))
        }
      }
    }
  }
}
