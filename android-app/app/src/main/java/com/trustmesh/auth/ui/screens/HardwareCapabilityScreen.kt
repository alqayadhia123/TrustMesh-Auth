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
      title = "StrongBox Hardware Security Module",
      icon = Icons.Rounded.Security,
      badgeText = if (caps?.strongBoxFeatureSupported == true) "Supported" else "Unsupported",
      badgeTone = if (caps?.strongBoxFeatureSupported == true) StatusTone.VERIFIED else StatusTone.WARNING,
    ) {
      KeyValueRow(
        label = "PackageManager Feature Flag",
        value = "FEATURE_STRONGBOX_KEYSTORE = ${caps?.strongBoxFeatureSupported ?: false}",
        monospace = true,
      )
      KeyValueRow(
        label = "Minimum OS Requirement",
        value = "Android 9 (API 28) — Device is API ${caps?.androidApiLevel ?: 0}",
      )
      KeyValueRow(
        label = "StrongBox Unsupported / Diagnostic Reason",
        value = caps?.strongBoxUnsupportedReason
          ?: "StrongBox hardware feature is advertised. Final proof requires generating an attested key and inspecting OID 1.3.6.1.4.1.11129.2.1.17.",
        valueColor = if (caps?.strongBoxUnsupportedReason != null) MaterialTheme.colorScheme.tertiary else MaterialTheme.colorScheme.primary,
      )
    }

    SecuritySectionCard(
      title = "Trusted Execution Environment (TEE)",
      icon = Icons.Rounded.Memory,
      badgeText = if (caps?.teeAvailable == true) "Available" else "Unavailable",
      badgeTone = if (caps?.teeAvailable == true) StatusTone.INFO else StatusTone.ERROR,
    ) {
      KeyValueRow(
        label = "TEE Status",
        value = caps?.teeStatusDetail ?: "Pending scan",
      )
      KeyValueRow(
        label = "Separation Guarantee",
        value = "TrustMesh strictly distinguishes TEE (SecurityLevel=1) from StrongBox (SecurityLevel=2). A TEE key is never labeled as StrongBox.",
      )
    }

    SecuritySectionCard(
      title = "No Silent Fallback Policy",
      icon = Icons.Rounded.Block,
      badgeText = "Enforced",
      badgeTone = StatusTone.VERIFIED,
    ) {
      Text(
        text = "• Requesting StrongBox on an unsupported device fails explicitly with StrongBoxUnavailableException or missing feature error.\n" +
          "• Downgrading to software-backed keys (SecurityLevel=0 or isInsideSecureHardware=false) is immediately flagged as a policy failure.\n" +
          "• Emulators typically run software or virtualized KeyMint; emulator validation never substitutes for physical hardware validation.",
        style = MaterialTheme.typography.bodyMedium,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
      )
    }

    if (enrolled != null) {
      SecuritySectionCard(
        title = "Last Enrolled Key Inspection",
        icon = Icons.Rounded.Memory,
        badgeText = enrolled.observedSecurityLevel.displayName,
        badgeTone = securityLevelTone(enrolled.observedSecurityLevel),
      ) {
        KeyValueRow("Requested Tier", enrolled.requestedTier.displayName)
        KeyValueRow("Observed Security Level", enrolled.observedSecurityLevel.displayName)
        KeyValueRow("KeyInfo Security Label", enrolled.keyInfoSecurityLevelLabel, monospace = true)
        KeyValueRow(
          "Inside Secure Hardware",
          (enrolled.keyInfoInsideSecureHardware ?: false).toString(),
          valueColor = if (enrolled.keyInfoInsideSecureHardware == true) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.error,
        )
        enrolled.parsedExtension?.let { ext ->
          KeyValueRow("Attestation SecurityLevel (OID)", ext.attestationSecurityLevel.displayName)
          KeyValueRow("KeyMint/Keymaster SecurityLevel (OID)", ext.keymasterSecurityLevel.displayName)
          KeyValueRow("Verified Boot State", ext.verifiedBootState.displayName)
          KeyValueRow("Device Bootloader Locked", ext.deviceLocked?.toString() ?: "Unknown")
        }
        if (enrolled.observedSecurityLevel == SecurityLevel.SOFTWARE) {
          Spacer(Modifier.height(6.dp))
          Text(
            text = "FAILURE RECORDED: Keystore generated a software-backed key.",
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
      Text("Re-Run Hardware Capability Probe")
    }
  }
}
