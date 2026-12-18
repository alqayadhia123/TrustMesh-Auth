package com.trustmesh.auth.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Fingerprint
import androidx.compose.material.icons.rounded.Hardware
import androidx.compose.material.icons.rounded.History
import androidx.compose.material.icons.rounded.Key
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Security
import androidx.compose.material.icons.rounded.VerifiedUser
import androidx.compose.material3.Button
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import com.trustmesh.auth.R
import com.trustmesh.auth.ui.TrustMeshUiState
import com.trustmesh.auth.ui.components.KeyValueRow
import com.trustmesh.auth.ui.components.MonoCodeBox
import com.trustmesh.auth.ui.components.PipelineHeroBanner
import com.trustmesh.auth.ui.components.SecuritySectionCard
import com.trustmesh.auth.ui.components.StatusTone

@Composable
fun DashboardScreen(
  state: TrustMeshUiState,
  onRefreshCapabilities: () -> Unit,
  onNavigateToEnrollment: () -> Unit,
  onNavigateToHardware: () -> Unit,
  modifier: Modifier = Modifier,
) {
  val caps = state.capabilities
  val identity = state.apkIdentity

  Column(
    modifier = modifier
      .fillMaxSize()
      .verticalScroll(rememberScrollState())
      .padding(16.dp),
    verticalArrangement = Arrangement.spacedBy(14.dp),
  ) {
    PipelineHeroBanner(
      pipelineState = state.pipelineState,
      observedSecurityLevel = state.enrolledKey?.observedSecurityLevel,
    )

    Row(
      modifier = Modifier.fillMaxWidth(),
      horizontalArrangement = Arrangement.spacedBy(10.dp),
    ) {
      Button(
        onClick = onNavigateToEnrollment,
        modifier = Modifier.weight(1f).testTag("dashboard_start_enrollment_button"),
      ) {
        Icon(Icons.Rounded.Key, contentDescription = null)
        Spacer(Modifier.width(6.dp))
        Text(stringResource(R.string.dashboard_enroll))
      }
      OutlinedButton(
        onClick = onRefreshCapabilities,
        modifier = Modifier.weight(1f).testTag("dashboard_refresh_button"),
      ) {
        Icon(Icons.Rounded.Refresh, contentDescription = null)
        Spacer(Modifier.width(6.dp))
        Text(stringResource(R.string.dashboard_reprobe))
      }
    }

    SecuritySectionCard(
      title = "Device Capability Summary",
      icon = Icons.Rounded.Hardware,
      badgeText = caps?.let { "API ${it.androidApiLevel}" } ?: "Scanning",
      badgeTone = StatusTone.INFO,
    ) {
      if (caps == null) {
        Text(stringResource(R.string.dashboard_scanning), style = MaterialTheme.typography.bodyMedium)
      } else {
        KeyValueRow("Device Model", "${caps.safeDeviceModelLabel} (Android ${caps.androidRelease}, API ${caps.androidApiLevel})")
        KeyValueRow(
          "Android Keystore",
          if (caps.keystoreAvailable) "Available (AndroidKeyStore provider active)" else "Unavailable",
          valueColor = if (caps.keystoreAvailable) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.error,
        )
        KeyValueRow(
          "StrongBox HSM",
          if (caps.strongBoxAvailable) "Supported (FEATURE_STRONGBOX_KEYSTORE = true)"
          else "Unsupported — ${caps.strongBoxUnsupportedReason ?: "Not present"}",
          valueColor = if (caps.strongBoxAvailable) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.tertiary,
        )
        KeyValueRow(
          "TEE Keystore",
          if (caps.teeAvailable) "Available (separate from StrongBox)" else "Unavailable",
          valueColor = if (caps.teeAvailable) MaterialTheme.colorScheme.secondary else MaterialTheme.colorScheme.error,
        )
        KeyValueRow(
          "Biometric (BIOMETRIC_STRONG)",
          "${caps.biometricCapability.label} — ${caps.biometricCapability.detail}",
          valueColor = if (caps.biometricCapability.isStrongAvailable) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.tertiary,
        )
        Spacer(Modifier.height(6.dp))
        OutlinedButton(
          onClick = onNavigateToHardware,
          modifier = Modifier.fillMaxWidth().testTag("dashboard_view_hardware_button"),
        ) {
          Text(stringResource(R.string.dashboard_hardware_details))
        }
      }
    }

    SecuritySectionCard(
      title = "APK Identity & Signing Evidence",
      icon = Icons.Rounded.VerifiedUser,
      badgeText = when {
        identity == null -> "Loading"
        identity.isProductionSigned -> "Release Signed"
        else -> "Debug Build"
      },
      badgeTone = if (identity?.isProductionSigned == true) StatusTone.VERIFIED else StatusTone.WARNING,
    ) {
      if (identity != null) {
        KeyValueRow("Application ID", identity.applicationId, monospace = true)
        KeyValueRow("App Version", "${identity.versionName} (versionCode ${identity.versionCode})")
        KeyValueRow("Signing Certificate Subject", identity.signingSubjectDn, monospace = true)
        KeyValueRow(
          "Production Signing Status",
          if (identity.isProductionSigned) {
            "Production-signed release certificate detected."
          } else {
            "Debug signing certificate detected. Must not be claimed as production identity evidence."
          },
          valueColor = if (identity.isProductionSigned) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.tertiary,
        )
        Spacer(Modifier.height(6.dp))
        MonoCodeBox(
          label = "Runtime Signing Certificate SHA-256",
          value = identity.primarySigningCertSha256.ifBlank { "Unavailable" },
        )
      }
    }

    SecuritySectionCard(
      title = "Current Session & Audit Trail",
      icon = Icons.Rounded.History,
      badgeText = "${state.auditLog.size} Events",
      badgeTone = StatusTone.INFO,
    ) {
      if (state.auditLog.isEmpty()) {
        Text(stringResource(R.string.dashboard_no_events), style = MaterialTheme.typography.bodySmall)
      } else {
        state.auditLog.take(6).forEach { entry ->
          Text(
            text = "• $entry",
            style = MaterialTheme.typography.labelMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.padding(vertical = 2.dp),
          )
        }
      }
    }

    // Policy reminder footer
    SecuritySectionCard(
      title = "Verification Boundaries",
      icon = Icons.Rounded.Security,
      badgeText = "Zero-Trust",
      badgeTone = StatusTone.INFO,
    ) {
      Row(modifier = Modifier.fillMaxWidth()) {
        Icon(
          imageVector = Icons.Rounded.Fingerprint,
          contentDescription = null,
          tint = MaterialTheme.colorScheme.secondary,
        )
        Spacer(Modifier.width(10.dp))
        Text(
          text = "Hardware validation requires a real physical Android device producing an Android Keystore attestation chain verified by the TrustMesh server.",
          style = MaterialTheme.typography.bodySmall,
          color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
      }
    }
  }
}
