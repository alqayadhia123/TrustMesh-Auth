package com.trustmesh.auth.ui.screens

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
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
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.Description
import androidx.compose.material.icons.rounded.PrivacyTip
import androidx.compose.material.icons.rounded.Share
import androidx.compose.material3.Button
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.unit.dp
import com.trustmesh.auth.R
import com.trustmesh.auth.ui.TrustMeshUiState
import com.trustmesh.auth.ui.components.KeyValueRow
import com.trustmesh.auth.ui.components.MonoCodeBox
import com.trustmesh.auth.ui.components.SecuritySectionCard
import com.trustmesh.auth.ui.components.StatusTone

@Composable
fun EvidenceExportScreen(
  state: TrustMeshUiState,
  modifier: Modifier = Modifier,
) {
  val context = LocalContext.current
  var copiedFeedback by remember { mutableStateOf(false) }
  val json = state.sanitizedEvidenceJson

  Column(
    modifier = modifier
      .fillMaxSize()
      .verticalScroll(rememberScrollState())
      .padding(16.dp),
    verticalArrangement = Arrangement.spacedBy(14.dp),
  ) {
    SecuritySectionCard(
      title = "Privacy & Sanitization Guardrails",
      icon = Icons.Rounded.PrivacyTip,
      badgeText = if (json != null && state.evidenceRedactionPassed) "Sanitized" else "Pending",
      badgeTone = if (json != null && state.evidenceRedactionPassed) StatusTone.VERIFIED else StatusTone.INFO,
    ) {
      KeyValueRow(
        "Included Fields",
        "Leaf-first X.509 certificate chain, exact challenge bytes, SPKI public key, device model & API level, app version, actual signing cert SHA-256, StrongBox capability, observed security level.",
      )
      KeyValueRow(
        "Strictly Excluded",
        "Private keys, user credentials, biometric templates/data, and hardware serial numbers (Build.SERIAL / getSerial) are never read or exported.",
        valueColor = MaterialTheme.colorScheme.primary,
      )
    }

    SecuritySectionCard(
      title = "Sanitized Attestation Evidence JSON",
      icon = Icons.Rounded.Description,
      badgeText = if (json != null) "${json.length} chars" else "Empty",
      badgeTone = if (json != null) StatusTone.INFO else StatusTone.WARNING,
    ) {
      if (json == null) {
        Text(
          text = "Generate an attested P-256 key on the Enroll screen (and optionally sign on Biometric) to produce exportable evidence JSON.",
          style = MaterialTheme.typography.bodyMedium,
          color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
      } else {
        Row(
          modifier = Modifier.fillMaxWidth(),
          horizontalArrangement = Arrangement.spacedBy(10.dp),
        ) {
          Button(
            onClick = {
              val clipboard = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
              clipboard.setPrimaryClip(ClipData.newPlainText("TrustMesh Attestation Evidence", json))
              copiedFeedback = true
            },
            modifier = Modifier.weight(1f).testTag("export_copy_json_button"),
          ) {
            Icon(Icons.Rounded.ContentCopy, contentDescription = null)
            Spacer(Modifier.width(6.dp))
            Text(if (copiedFeedback) "Copied" else "Copy JSON")
          }
          OutlinedButton(
            onClick = {
              val sendIntent = Intent(Intent.ACTION_SEND).apply {
                type = "application/json"
                putExtra(Intent.EXTRA_SUBJECT, "TrustMesh Attestation Evidence (${state.apkIdentity?.applicationId})")
                putExtra(Intent.EXTRA_TEXT, json)
              }
              context.startActivity(
                Intent.createChooser(sendIntent, context.getString(R.string.share_evidence_chooser))
              )
            },
            modifier = Modifier.weight(1f).testTag("export_share_json_button"),
          ) {
            Icon(Icons.Rounded.Share, contentDescription = null)
            Spacer(Modifier.width(6.dp))
            Text("Share")
          }
        }
        Spacer(Modifier.height(10.dp))
        MonoCodeBox(label = "Sanitized Evidence Payload", value = json)
      }
    }
  }
}
