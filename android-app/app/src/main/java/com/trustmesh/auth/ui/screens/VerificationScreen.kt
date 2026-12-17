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
import androidx.compose.material.icons.automirrored.rounded.FactCheck
import androidx.compose.material.icons.rounded.Cancel
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.CloudUpload
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.unit.dp
import com.trustmesh.auth.core.network.ServerUrlValidation
import com.trustmesh.auth.ui.TrustMeshUiState
import com.trustmesh.auth.ui.components.KeyValueRow
import com.trustmesh.auth.ui.components.SecuritySectionCard
import com.trustmesh.auth.ui.components.StatusTone
import com.trustmesh.auth.ui.components.securityLevelTone

@Composable
fun VerificationScreen(
  state: TrustMeshUiState,
  onSubmitVerification: () -> Unit,
  onNavigateToExport: () -> Unit,
  modifier: Modifier = Modifier,
) {
  val readyToSubmit =
    state.apkIdentity != null &&
      state.capabilities != null &&
      state.challenge != null &&
      state.enrolledKey != null &&
      state.biometricSignature != null &&
      state.serverUrlValidation is ServerUrlValidation.Valid

  val serverResult = state.serverVerification
  val preFlight = state.localPreFlightEvaluation

  Column(
    modifier = modifier
      .fillMaxSize()
      .verticalScroll(rememberScrollState())
      .padding(16.dp),
    verticalArrangement = Arrangement.spacedBy(14.dp),
  ) {
    SecuritySectionCard(
      title = "TrustMesh Verifier Submission",
      icon = Icons.Rounded.CloudUpload,
      badgeText = serverResult?.statusLabel ?: "Not Submitted",
      badgeTone = when {
        serverResult == null -> StatusTone.INFO
        serverResult.verified -> StatusTone.VERIFIED
        serverResult.isTransportOrProtocolError -> StatusTone.WARNING
        else -> StatusTone.ERROR
      },
    ) {
      val endpoint = (state.serverUrlValidation as? ServerUrlValidation.Valid)?.verifyUrl
        ?: state.serverUrlInput
      KeyValueRow("Target Verifier Endpoint (POST)", endpoint, monospace = true)
      KeyValueRow("TLS Certificate Validation", "Enforced (System TrustManager & HostnameVerifier)")
      KeyValueRow(
        "Submission Readiness",
        if (readyToSubmit) "Challenge, P-256 chain, and BIOMETRIC_STRONG signature ready."
        else "Complete challenge fetch, key generation, and biometric signing first.",
      )

      Spacer(Modifier.height(10.dp))
      Button(
        onClick = onSubmitVerification,
        enabled = readyToSubmit && !state.isSubmittingVerification,
        modifier = Modifier.fillMaxWidth().testTag("verification_submit_button"),
      ) {
        if (state.isSubmittingVerification) {
          CircularProgressIndicator(modifier = Modifier.size(18.dp), strokeWidth = 2.dp)
          Spacer(Modifier.width(8.dp))
        }
        Text("Submit Attestation Evidence (POST /verify)")
      }
    }

    if (serverResult != null) {
      SecuritySectionCard(
        title = "Authoritative Server Result",
        icon = Icons.Rounded.Shield,
        badgeText = if (serverResult.verified) "VERIFIED" else serverResult.statusLabel,
        badgeTone = when {
          serverResult.verified -> StatusTone.VERIFIED
          serverResult.isTransportOrProtocolError -> StatusTone.WARNING
          else -> StatusTone.ERROR
        },
      ) {
        KeyValueRow(
          "Verdict",
          if (serverResult.verified) "VERIFIED by TrustMesh Verifier" else "REJECTED (${serverResult.statusLabel})",
          valueColor = if (serverResult.verified) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.error,
        )
        KeyValueRow("Server Observed Security Level", serverResult.observedSecurityLevel.displayName)
        KeyValueRow("HTTP Status Code", serverResult.httpStatusCode?.toString() ?: "No HTTP response")
        serverResult.serverRequestId?.let { KeyValueRow("Server Request ID", it, monospace = true) }

        if (serverResult.failureReasons.isNotEmpty()) {
          Spacer(Modifier.height(8.dp))
          Text(
            text = "Policy Failure / Rejection Reasons:",
            style = MaterialTheme.typography.titleSmall,
            color = MaterialTheme.colorScheme.error,
          )
          serverResult.failureReasons.forEach { reason ->
            Text(
              text = "• $reason",
              style = MaterialTheme.typography.bodySmall,
              color = MaterialTheme.colorScheme.error,
              modifier = Modifier.padding(top = 3.dp),
            )
          }
        }

        if (serverResult.policyChecks.isNotEmpty()) {
          Spacer(Modifier.height(10.dp))
          Text("Server Policy Checks:", style = MaterialTheme.typography.titleSmall)
          serverResult.policyChecks.forEach { check ->
            Row(
              modifier = Modifier.fillMaxWidth().padding(vertical = 3.dp),
              verticalAlignment = Alignment.Top,
            ) {
              Icon(
                imageVector = if (check.passed) Icons.Rounded.CheckCircle else Icons.Rounded.Cancel,
                contentDescription = null,
                tint = if (check.passed) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.error,
                modifier = Modifier.size(16.dp),
              )
              Spacer(Modifier.width(8.dp))
              Column {
                Text(check.name, style = MaterialTheme.typography.bodySmall)
                if (check.detail.isNotBlank()) {
                  Text(
                    check.detail,
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                  )
                }
              }
            }
          }
        }
      }
    }

    if (preFlight != null) {
      SecuritySectionCard(
        title = "Local ASN.1 Pre-Flight Inspection",
        icon = Icons.AutoMirrored.Rounded.FactCheck,
        badgeText = preFlight.observedSecurityLevel.displayName,
        badgeTone = securityLevelTone(preFlight.observedSecurityLevel),
      ) {
        Text(
          text = "Diagnostic inspection of the local X.509 extension (OID 1.3.6.1.4.1.11129.2.1.17). Does not replace authoritative server verification.",
          style = MaterialTheme.typography.bodySmall,
          color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Spacer(Modifier.height(8.dp))
        preFlight.checks.forEach { check ->
          Row(
            modifier = Modifier.fillMaxWidth().padding(vertical = 3.dp),
            verticalAlignment = Alignment.Top,
          ) {
            Icon(
              imageVector = if (check.passed) Icons.Rounded.CheckCircle else Icons.Rounded.Cancel,
              contentDescription = null,
              tint = if (check.passed) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.error,
              modifier = Modifier.size(16.dp),
            )
            Spacer(Modifier.width(8.dp))
            Column {
              Text(check.name, style = MaterialTheme.typography.bodySmall)
              Text(
                check.detail,
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
              )
            }
          }
        }
      }
    }

    OutlinedButton(
      onClick = onNavigateToExport,
      modifier = Modifier.fillMaxWidth().testTag("verification_export_button"),
    ) {
      Text("Inspect & Export Sanitized Evidence JSON")
    }
  }
}
