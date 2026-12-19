package com.trustmesh.auth.ui.screens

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
import androidx.compose.material.icons.rounded.Block
import androidx.compose.material.icons.rounded.Memory
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Security
import androidx.compose.material3.Button
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import com.trustmesh.auth.R
import androidx.compose.ui.unit.dp
import com.trustmesh.auth.core.model.SecurityLevel
import com.trustmesh.auth.ui.TrustMeshUiState
import com.trustmesh.auth.ui.components.KeyValueRow
import com.trustmesh.auth.ui.components.SecuritySectionCard
import com.trustmesh.auth.ui.components.StatusTone
import com.trustmesh.auth.ui.components.securityLevelTone

@Composable
fun HardwareCapabilityScreen(
  state: TrustMeshUiState,
  onRefreshCapabilities: () -> Unit,
  modifier: Modifier = Modifier,
) {
  val caps = state.capabilities
  val enrolled = state.enrolledKey

  Column(
    modifier = modifier
      .fillMaxSize()
      .verticalScroll(rememberScrollState())
      .padding(16.dp),
    verticalArrangement = Arrangement.spacedBy(14.dp),
  ) {
    SecuritySectionCard(
      title = stringResource(R.string.hw_strongbox_title),
      icon = Icons.Rounded.Security,
      badgeText = if (caps?.strongBoxFeatureSupported == true) stringResource(R.string.hw_supported) else stringResource(R.string.hw_unsupported),
      badgeTone = if (caps?.strongBoxFeatureSupported == true) StatusTone.VERIFIED else StatusTone.WARNING,
    ) {
      KeyValueRow(
        label = stringResource(R.string.hw_feature_flag),
        value = "FEATURE_STRONGBOX_KEYSTORE = ${caps?.strongBoxFeatureSupported ?: false}",
        monospace = true,
      )
      KeyValueRow(
        label = stringResource(R.string.hw_min_os),
        value = "Android 9 (API 28) — Device is API ${caps?.androidApiLevel ?: 0}",
      )
      KeyValueRow(
        label = stringResource(R.string.hw_diagnostic_reason),
        value = caps?.strongBoxUnsupportedReason
          ?: "StrongBox hardware feature is advertised. Final proof requires generating an attested key and inspecting OID 1.3.6.1.4.1.11129.2.1.17.",
        valueColor = if (caps?.strongBoxUnsupportedReason != null) MaterialTheme.colorScheme.tertiary else MaterialTheme.colorScheme.primary,
      )
    }

    SecuritySectionCard(
      title = stringResource(R.string.hw_tee_title),
      icon = Icons.Rounded.Memory,
      badgeText = if (caps?.teeAvailable == true) stringResource(R.string.hw_available) else stringResource(R.string.dash_unavailable),
      badgeTone = if (caps?.teeAvailable == true) StatusTone.INFO else StatusTone.ERROR,
    ) {
      KeyValueRow(
        label = stringResource(R.string.hw_tee_status),
        value = caps?.teeStatusDetail ?: stringResource(R.string.hw_pending_scan),
      )
      KeyValueRow(
        label = stringResource(R.string.hw_separation),
        value = stringResource(R.string.hw_separation_detail),
      )
    }

    SecuritySectionCard(
      title = stringResource(R.string.hw_no_fallback),
      icon = Icons.Rounded.Block,
      badgeText = stringResource(R.string.hw_enforced),
      badgeTone = StatusTone.VERIFIED,
    ) {
      Text(
        text = "• Requesting StrongBox on an unsupported device fails explicitly with StrongBoxUnavailableException or missing feature error.\n" +
          "• Downgrading to software-backed keys (SecurityLevel=0 or isInsideSecureHardware=false) is immediately flagged as a policy failure.\n" +
          stringResource(R.string.hw_fallback_emulator),
        style = MaterialTheme.typography.bodyMedium,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
      )
    }

    if (enrolled != null) {
      SecuritySectionCard(
        title = stringResource(R.string.hw_last_key),
        icon = Icons.Rounded.Memory,
        badgeText = enrolled.observedSecurityLevel.displayName,
        badgeTone = securityLevelTone(enrolled.observedSecurityLevel),
      ) {
        KeyValueRow(stringResource(R.string.hw_requested_tier), enrolled.requestedTier.displayName)
        KeyValueRow(stringResource(R.string.hw_observed_level), enrolled.observedSecurityLevel.displayName)
        KeyValueRow(stringResource(R.string.hw_keyinfo_label), enrolled.keyInfoSecurityLevelLabel, monospace = true)
        KeyValueRow(
          stringResource(R.string.hw_inside_secure),
          (enrolled.keyInfoInsideSecureHardware ?: false).toString(),
          valueColor = if (enrolled.keyInfoInsideSecureHardware == true) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.error,
        )
        enrolled.parsedExtension?.let { ext ->
          KeyValueRow(stringResource(R.string.hw_attestation_level), ext.attestationSecurityLevel.displayName)
          KeyValueRow(stringResource(R.string.hw_keymint_level), ext.keymasterSecurityLevel.displayName)
          KeyValueRow(stringResource(R.string.hw_verified_boot), ext.verifiedBootState.displayName)
          KeyValueRow(stringResource(R.string.hw_bootloader_locked), ext.deviceLocked?.toString() ?: stringResource(R.string.hw_unknown))
        }
        if (enrolled.observedSecurityLevel == SecurityLevel.SOFTWARE) {
          Spacer(Modifier.height(6.dp))
          Text(
            text = stringResource(R.string.hw_software_failure),
            style = MaterialTheme.typography.labelLarge,
            color = MaterialTheme.colorScheme.error,
          )
        }
      }
    }

    Button(
      onClick = onRefreshCapabilities,
      modifier = Modifier.fillMaxWidth().testTag("hardware_reprobe_button"),
    ) {
      Icon(Icons.Rounded.Refresh, contentDescription = null)
      Spacer(Modifier.width(8.dp))
      Text(stringResource(R.string.hw_reprobe))
    }
  }
}
