package com.trustmesh.auth.ui.components

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.Error
import androidx.compose.material.icons.rounded.Info
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.Warning
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.res.stringResource
import com.trustmesh.auth.R
import androidx.compose.ui.unit.dp
import com.trustmesh.auth.core.model.PipelineState
import com.trustmesh.auth.core.model.SecurityLevel

enum class StatusTone {
  VERIFIED,
  INFO,
  WARNING,
  ERROR,
}

@Composable
fun SecurityStatusBadge(
  text: String,
  tone: StatusTone,
  modifier: Modifier = Modifier,
) {
  val (container, content, icon) = when (tone) {
    StatusTone.VERIFIED -> Triple(
      MaterialTheme.colorScheme.primaryContainer,
      MaterialTheme.colorScheme.onPrimaryContainer,
      Icons.Rounded.CheckCircle,
    )
    StatusTone.INFO -> Triple(
      MaterialTheme.colorScheme.secondaryContainer,
      MaterialTheme.colorScheme.onSecondaryContainer,
      Icons.Rounded.Info,
    )
    StatusTone.WARNING -> Triple(
      MaterialTheme.colorScheme.tertiaryContainer,
      MaterialTheme.colorScheme.onTertiaryContainer,
      Icons.Rounded.Warning,
    )
    StatusTone.ERROR -> Triple(
      MaterialTheme.colorScheme.errorContainer,
      MaterialTheme.colorScheme.onErrorContainer,
      Icons.Rounded.Error,
    )
  }

  Surface(
    modifier = modifier,
    color = container,
    contentColor = content,
    shape = RoundedCornerShape(999.dp),
  ) {
    Row(
      modifier = Modifier.padding(horizontal = 10.dp, vertical = 5.dp),
      verticalAlignment = Alignment.CenterVertically,
      horizontalArrangement = Arrangement.spacedBy(5.dp),
    ) {
      Icon(
        imageVector = icon,
        contentDescription = null,
        modifier = Modifier.size(14.dp),
      )
      Text(
        text = text,
        style = MaterialTheme.typography.labelSmall,
        fontWeight = FontWeight.SemiBold,
        maxLines = 1,
        overflow = TextOverflow.Ellipsis,
      )
    }
  }
}

@Composable
fun SecuritySectionCard(
  title: String,
  modifier: Modifier = Modifier,
  icon: ImageVector? = null,
  badgeText: String? = null,
  badgeTone: StatusTone = StatusTone.INFO,
  content: @Composable ColumnScope.() -> Unit,
) {
  Card(
    modifier = modifier.fillMaxWidth(),
    shape = MaterialTheme.shapes.medium,
    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
    border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline.copy(alpha = 0.65f)),
    elevation = CardDefaults.cardElevation(defaultElevation = 1.dp),
  ) {
    Column(modifier = Modifier.padding(16.dp)) {
      Row(
        modifier = Modifier.fillMaxWidth(),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween,
      ) {
        Row(
          verticalAlignment = Alignment.CenterVertically,
          modifier = Modifier.weight(1f),
        ) {
          if (icon != null) {
            Icon(
              imageVector = icon,
              contentDescription = null,
              tint = MaterialTheme.colorScheme.primary,
              modifier = Modifier.size(20.dp),
            )
            Spacer(modifier = Modifier.width(8.dp))
          }
          Text(
            text = title,
            style = MaterialTheme.typography.titleMedium,
            color = MaterialTheme.colorScheme.onSurface,
          )
        }
        if (badgeText != null) {
          Spacer(modifier = Modifier.width(8.dp))
          SecurityStatusBadge(text = badgeText, tone = badgeTone)
        }
      }
      Spacer(modifier = Modifier.height(12.dp))
      content()
    }
  }
}

@Composable
fun KeyValueRow(
  label: String,
  value: String,
  modifier: Modifier = Modifier,
  monospace: Boolean = false,
  valueColor: Color = MaterialTheme.colorScheme.onSurface,
) {
  Column(modifier = modifier.fillMaxWidth().padding(vertical = 4.dp)) {
    Text(
      text = label,
      style = MaterialTheme.typography.bodySmall,
      color = MaterialTheme.colorScheme.onSurfaceVariant,
    )
    Spacer(modifier = Modifier.height(2.dp))
    Text(
      text = value,
      style = if (monospace) MaterialTheme.typography.labelMedium else MaterialTheme.typography.bodyMedium,
      color = valueColor,
    )
  }
}

@Composable
fun MonoCodeBox(
  label: String,
  value: String,
  modifier: Modifier = Modifier,
) {
  Column(modifier = modifier.fillMaxWidth()) {
    Text(
      text = label,
      style = MaterialTheme.typography.bodySmall,
      color = MaterialTheme.colorScheme.onSurfaceVariant,
    )
    Spacer(modifier = Modifier.height(4.dp))
    Box(
      modifier = Modifier
        .fillMaxWidth()
        .clip(RoundedCornerShape(10.dp))
        .background(MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.7f))
        .border(
          width = 1.dp,
          color = MaterialTheme.colorScheme.outline.copy(alpha = 0.5f),
          shape = RoundedCornerShape(10.dp),
        )
        .padding(10.dp),
    ) {
      Text(
        text = value,
        style = MaterialTheme.typography.labelMedium,
        color = MaterialTheme.colorScheme.onSurface,
      )
    }
  }
}

@Composable
fun PipelineHeroBanner(
  pipelineState: PipelineState,
  observedSecurityLevel: SecurityLevel?,
  modifier: Modifier = Modifier,
) {
  val primary = MaterialTheme.colorScheme.primary
  val secondary = MaterialTheme.colorScheme.secondary
  val surface = MaterialTheme.colorScheme.surface

  val (tone, activeStepIndex) = when (pipelineState) {
    PipelineState.NOT_STARTED -> StatusTone.INFO to 0
    PipelineState.CAPABILITY_CHECKED -> StatusTone.INFO to 1
    PipelineState.CHALLENGE_FETCHED -> StatusTone.INFO to 2
    PipelineState.KEY_GENERATED -> StatusTone.INFO to 3
    PipelineState.KEY_POLICY_FAILED -> StatusTone.ERROR to 3
    PipelineState.BIOMETRIC_SIGNED -> StatusTone.INFO to 4
    PipelineState.BIOMETRIC_CANCELLED -> StatusTone.WARNING to 3
    PipelineState.SERVER_VERIFIED -> StatusTone.VERIFIED to 5
    PipelineState.SERVER_REJECTED -> StatusTone.ERROR to 5
    PipelineState.VERIFIER_ERROR -> StatusTone.WARNING to 4
  }

  Surface(
    modifier = modifier
      .fillMaxWidth()
      .clip(MaterialTheme.shapes.large)
      .border(1.dp, MaterialTheme.colorScheme.outline.copy(alpha = 0.7f), MaterialTheme.shapes.large)
      .drawBehind {
        drawRect(
          brush = Brush.linearGradient(
            colors = listOf(
              surface,
              primary.copy(alpha = 0.14f),
              secondary.copy(alpha = 0.10f),
            ),
            start = Offset.Zero,
            end = Offset(size.width, size.height),
          )
        )
        drawCircle(
          color = primary.copy(alpha = 0.12f),
          radius = size.height * 0.65f,
          center = Offset(size.width * 0.88f, size.height * 0.22f),
        )
      },
    color = Color.Transparent,
  ) {
    Column(modifier = Modifier.padding(18.dp)) {
      Row(
        modifier = Modifier.fillMaxWidth(),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween,
      ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
          Box(
            modifier = Modifier
              .size(40.dp)
              .clip(CircleShape)
              .background(primary.copy(alpha = 0.16f)),
            contentAlignment = Alignment.Center,
          ) {
            Icon(
              imageVector = Icons.Rounded.Shield,
              contentDescription = null,
              tint = primary,
              modifier = Modifier.size(22.dp),
            )
          }
          Spacer(modifier = Modifier.width(12.dp))
          Column {
            Text(
              text = stringResource(R.string.component_pipeline_title),
              style = MaterialTheme.typography.titleLarge,
              color = MaterialTheme.colorScheme.onSurface,
            )
            Text(
              text = stringResource(
                when (pipelineState) {
                  PipelineState.NOT_STARTED -> R.string.pipeline_ready
                  PipelineState.CAPABILITY_CHECKED -> R.string.pipeline_capabilities
                  PipelineState.CHALLENGE_FETCHED -> R.string.pipeline_challenge
                  PipelineState.KEY_GENERATED -> R.string.pipeline_key_generated
                  PipelineState.KEY_POLICY_FAILED -> R.string.pipeline_key_failed
                  PipelineState.BIOMETRIC_SIGNED -> R.string.pipeline_biometric_signed
                  PipelineState.BIOMETRIC_CANCELLED -> R.string.pipeline_biometric_cancelled
                  PipelineState.SERVER_VERIFIED -> R.string.pipeline_server_verified
                  PipelineState.SERVER_REJECTED -> R.string.pipeline_server_rejected
                  PipelineState.VERIFIER_ERROR -> R.string.pipeline_verifier_error
                }
              ),
              style = MaterialTheme.typography.bodySmall,
              color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
          }
        }
        SecurityStatusBadge(
          text = observedSecurityLevel?.displayName ?: stringResource(R.string.component_no_key),
          tone = when (observedSecurityLevel) {
            SecurityLevel.STRONGBOX -> StatusTone.VERIFIED
            SecurityLevel.TEE -> StatusTone.INFO
            SecurityLevel.SOFTWARE -> StatusTone.ERROR
            else -> tone
          },
        )
      }

      Spacer(modifier = Modifier.height(14.dp))

      val steps = listOf(stringResource(R.string.component_step_probe), stringResource(R.string.component_step_challenge), stringResource(R.string.component_step_keystore), stringResource(R.string.component_step_biometric), stringResource(R.string.component_step_verified))
      Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.spacedBy(6.dp),
      ) {
        steps.forEachIndexed { idx, label ->
          val reached = activeStepIndex >= (idx + 1)
          val isErrorStep =
            (pipelineState == PipelineState.KEY_POLICY_FAILED && idx == 2) ||
              (pipelineState == PipelineState.SERVER_REJECTED && idx == 4)
          val barColor = when {
            isErrorStep -> MaterialTheme.colorScheme.error
            reached -> primary
            else -> MaterialTheme.colorScheme.outline.copy(alpha = 0.45f)
          }
          Column(
            modifier = Modifier.weight(1f),
            horizontalAlignment = Alignment.CenterHorizontally,
          ) {
            Box(
              modifier = Modifier
                .fillMaxWidth()
                .height(4.dp)
                .clip(RoundedCornerShape(2.dp))
                .background(barColor),
            )
            Spacer(modifier = Modifier.height(4.dp))
            Text(
              text = label,
              style = MaterialTheme.typography.labelSmall,
              color = if (reached) MaterialTheme.colorScheme.onSurface else MaterialTheme.colorScheme.onSurfaceVariant,
              maxLines = 1,
              overflow = TextOverflow.Ellipsis,
            )
          }
        }
      }
    }
  }
}

fun securityLevelTone(level: SecurityLevel): StatusTone =
  when (level) {
    SecurityLevel.STRONGBOX -> StatusTone.VERIFIED
    SecurityLevel.TEE -> StatusTone.INFO
    SecurityLevel.SOFTWARE -> StatusTone.ERROR
    SecurityLevel.UNKNOWN -> StatusTone.WARNING
  }
