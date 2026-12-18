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
      title = "1. TrustMesh Server & Fresh Challenge",
      icon = Icons.Rounded.CloudDownload,
      badgeText = state.challenge?.source?.name ?: "No Challenge",
      badgeTone = if (state.challenge != null) StatusTone.VERIFIED else StatusTone.WARNING,
    ) {
      OutlinedTextField(
        value = state.serverUrlInput,
        onValueChange = onServerUrlChange,
        label = { Text("Verifier Base URL (HTTPS for physical device)") },
        singleLine = true,
        modifier = Modifier.fillMaxWidth().testTag("enrollment_server_url_input"),
      )
      Spacer(Modifier.height(6.dp))
      Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        FilterChip(
          selected = state.serverUrlInput == ServerUrlValidator.DEFAULT_EMULATOR_BASE_URL,
          onClick = { onServerUrlChange(ServerUrlValidator.DEFAULT_EMULATOR_BASE_URL) },
          label = { Text("Emulator 10.0.2.2:8765") },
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
        Text("Fetch Fresh Server Challenge")
      }

      Spacer(Modifier.height(6.dp))
      OutlinedButton(
        onClick = { showManualChallenge = !showManualChallenge },
        modifier = Modifier.fillMaxWidth().testTag("toggle_manual_challenge_button"),
      ) {
        Text(if (showManualChallenge) "Hide Out-of-Band Challenge Input" else "Enter Out-of-Band Server Challenge")
      }

      if (showManualChallenge) {
        Spacer(Modifier.height(8.dp))
        OutlinedTextField(
          value = manualChallengeInput,
          onValueChange = { manualChallengeInput = it },
          label = { Text("Server-Issued Challenge (Base64)") },
          modifier = Modifier.fillMaxWidth().testTag("manual_challenge_input"),
        )
        Spacer(Modifier.height(6.dp))
        OutlinedButton(
          onClick = { onApplyManualChallenge(manualChallengeInput) },
          modifier = Modifier.fillMaxWidth().testTag("apply_manual_challenge_button"),
        ) {
          Text("Apply Challenge Bytes")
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
        MonoCodeBox(label = "Attestation Challenge (Base64)", value = ch.challengeBase64)
        Spacer(Modifier.height(6.dp))
        MonoCodeBox(label = "Exact Challenge Bytes (Hex)", value = ch.challengeHex)
      }
    }

    SecuritySectionCard(
      title = "2. P-256 Hardware Key Enrollment",
      icon = Icons.Rounded.Key,
      badgeText = state.requestedKeyTier.name,
      badgeTone = StatusTone.INFO,
    ) {
      Text(
        text = "Select Hardware Security Tier (no silent fallback):",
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
          label = { Text("StrongBox") },
          modifier = Modifier.testTag("tier_strongbox_chip"),
        )
        FilterChip(
          selected = state.requestedKeyTier == RequestedKeyTier.TEE,
          onClick = { onSelectKeyTier(RequestedKeyTier.TEE) },
          label = { Text("TEE Only") },
          modifier = Modifier.testTag("tier_tee_chip"),
        )
      }

      KeyValueRow(
        label = "Cryptographic Spec",
        value = "EC secp256r1 (P-256) • SHA-256 • SIGN|VERIFY • BIOMETRIC_STRONG (0s per-op)",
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
        Text("Generate Attested P-256 Key")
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
        title = "3. Key Generation Outcome & Chain",
        icon = Icons.Rounded.Security,
        badgeText = key.observedSecurityLevel.displayName,
        badgeTone = securityLevelTone(key.observedSecurityLevel),
      ) {
        KeyValueRow("Keystore Alias", key.alias, monospace = true)
        KeyValueRow("Requested Tier", key.requestedTier.displayName)
        KeyValueRow("Observed Security Level", key.observedSecurityLevel.displayName)
        KeyValueRow("KeyInfo Security Label", key.keyInfoSecurityLevelLabel, monospace = true)
        MonoCodeBox(label = "SPKI Public Key (Base64)", value = key.publicKeySpkiBase64)
        Spacer(Modifier.height(8.dp))
        Text(
          text = "Exported Certificate Chain (Leaf First — ${key.certificateSummaries.size} certificates)",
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
          Text("Proceed to Biometric Signing")
        }
      }
    }
  }
}
