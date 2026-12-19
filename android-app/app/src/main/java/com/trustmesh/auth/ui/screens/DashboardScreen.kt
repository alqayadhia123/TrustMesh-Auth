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
import com.trustmesh.auth.R
import androidx.compose.ui.unit.dp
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
        Text(stringResource(R.string.dash_enroll_key))
      }
      OutlinedButton(
        onClick = onRefreshCapabilities,
        modifier = Modifier.weight(1f).testTag("dashboard_refresh_button"),
      ) {
        Icon(Icons.Rounded.Refresh, contentDescription = null)
        Spacer(Modifier.width(6.dp))
        Text(stringResource(R.string.dash_reprobe))
      }
    }

    SecuritySectionCard(
      title = stringResource(R.string.dash_capability_summary),
      icon = Icons.Rounded.Hardware,
      badgeText = caps?.let { "API ${it.androidApiLevel}" } ?: stringResource(R.string.dash_scanning),
      badgeTone = StatusTone.INFO,
    ) {
      if (caps == null) {
        Text(stringResource(R.string.dash_inspecting), style = MaterialTheme.typography.bodyMedium)
      } else {
        KeyValueRow(stringResource(R.string.dash_device_model), "${caps.safeDeviceModelLabel} (Android ${caps.androidRelease}, API ${caps.androidApiLevel})")
        KeyValueRow(
          stringResource(R.string.dash_android_keystore),
          if (caps.keystoreAvailable) stringResource(R.string.dash_available) else stringResource(R.string.dash_unavailable),
          valueColor = if (caps.keystoreAvailable) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.error,
        )
        KeyValueRow(
          stringResource(R.string.dash_strongbox_hsm),
          if (caps.strongBoxAvailable) stringResource(R.string.dash_strongbox_supported)
          else "Unsupported — ${caps.strongBoxUnsupportedReason ?: "Not present"}",
          valueColor = if (caps.strongBoxAvailable) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.tertiary,
        )
        KeyValueRow(
          stringResource(R.string.dash_tee_keystore),
          if (caps.teeAvailable) stringResource(R.string.dash_tee_available) else stringResource(R.string.dash_unavailable),
          valueColor = if (caps.teeAvailable) MaterialTheme.colorScheme.secondary else MaterialTheme.colorScheme.error,
        )
        KeyValueRow(
          stringResource(R.string.dash_biometric),
          "${caps.biometricCapability.label} — ${caps.biometricCapability.detail}",
          valueColor = if (caps.biometricCapability.isStrongAvailable) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.tertiary,
        )
        Spacer(Modifier.height(6.dp))
        OutlinedButton(
          onClick = onNavigateToHardware,
          modifier = Modifier.fillMaxWidth().testTag("dashboard_view_hardware_button"),
        ) {
          Text(stringResource(R.string.dash_inspect_hardware))
        }
      }
    }

    SecuritySectionCard(
      title = stringResource(R.string.dash_apk_identity),
      icon = Icons.Rounded.VerifiedUser,
      badgeText = when {
        identity == null -> stringResource(R.string.dash_loading)
        identity.isProductionSigned -> stringResource(R.string.dash_release_signed)
        else -> stringResource(R.string.dash_debug_build)
      },
      badgeTone = if (identity?.isProductionSigned == true) StatusTone.VERIFIED else StatusTone.WARNING,
    ) {
      if (identity != null) {
        KeyValueRow(stringResource(R.string.dash_application_id), identity.applicationId, monospace = true)
        KeyValueRow(stringResource(R.string.dash_app_version), "${identity.versionName} (versionCode ${identity.versionCode})")
        KeyValueRow(stringResource(R.string.dash_signing_subject), identity.signingSubjectDn, monospace = true)
        KeyValueRow(
          stringResource(R.string.dash_production_signing),
          if (identity.isProductionSigned) {
            stringResource(R.string.dash_production_signed)
          } else {
            stringResource(R.string.dash_debug_signed)
          },
          valueColor = if (identity.isProductionSigned) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.tertiary,
        )
        Spacer(Modifier.height(6.dp))
        MonoCodeBox(
          label = stringResource(R.string.dash_runtime_sha),
          value = identity.primarySigningCertSha256.ifBlank { stringResource(R.string.dash_unavailable) },
        )
      }
    }

    SecuritySectionCard(
      title = stringResource(R.string.dash_session_audit),
      icon = Icons.Rounded.History,
      badgeText = "${state.auditLog.size} Events",
      badgeTone = StatusTone.INFO,
    ) {
      if (state.auditLog.isEmpty()) {
        Text(stringResource(R.string.dash_no_events), style = MaterialTheme.typography.bodySmall)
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
      title = stringResource(R.string.dash_verification_boundaries),
      icon = Icons.Rounded.Security,
      badgeText = stringResource(R.string.dash_zero_trust),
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
          text = stringResource(R.string.dash_hardware_validation),
          style = MaterialTheme.typography.bodySmall,
          color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
      }
    }
  }
}
