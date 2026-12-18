package com.trustmesh.auth.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.Person
import androidx.compose.material3.Button
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import com.trustmesh.auth.R

@Composable
fun LoginScreen(
  onLogin: (String) -> Unit,
  modifier: Modifier = Modifier,
) {
  var emailOrId by rememberSaveable { mutableStateOf("") }
  var password by rememberSaveable { mutableStateOf("") }
  var attempted by rememberSaveable { mutableStateOf(false) }

  val identityValid = emailOrId.trim().length >= 3
  val passwordValid = password.length >= 8
  val canSubmit = identityValid && passwordValid

  Column(
    modifier = modifier
      .fillMaxSize()
      .verticalScroll(rememberScrollState())
      .padding(horizontal = 24.dp, vertical = 32.dp),
    horizontalAlignment = Alignment.CenterHorizontally,
    verticalArrangement = Arrangement.Center,
  ) {
    Icon(
      imageVector = Icons.Rounded.Lock,
      contentDescription = null,
      tint = MaterialTheme.colorScheme.primary,
      modifier = Modifier.padding(bottom = 12.dp),
    )
    Text(
      text = stringResource(R.string.login_title),
      style = MaterialTheme.typography.headlineMedium,
      textAlign = TextAlign.Center,
    )
    Text(
      text = stringResource(R.string.login_subtitle),
      style = MaterialTheme.typography.bodyMedium,
      color = MaterialTheme.colorScheme.onSurfaceVariant,
      textAlign = TextAlign.Center,
      modifier = Modifier.padding(top = 8.dp),
    )

    Spacer(Modifier.height(28.dp))
    OutlinedTextField(
      value = emailOrId,
      onValueChange = { emailOrId = it },
      label = { Text(stringResource(R.string.login_identity)) },
      leadingIcon = { Icon(Icons.Rounded.Person, contentDescription = null) },
      isError = attempted && !identityValid,
      supportingText = {
        if (attempted && !identityValid) {
          Text(stringResource(R.string.login_identity_error))
        }
      },
      singleLine = true,
      keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Email),
      modifier = Modifier.fillMaxWidth().testTag("login_identity"),
    )
    Spacer(Modifier.height(12.dp))
    OutlinedTextField(
      value = password,
      onValueChange = { password = it },
      label = { Text(stringResource(R.string.login_password)) },
      leadingIcon = { Icon(Icons.Rounded.Lock, contentDescription = null) },
      isError = attempted && !passwordValid,
      supportingText = {
        if (attempted && !passwordValid) {
          Text(stringResource(R.string.login_password_error))
        }
      },
      singleLine = true,
      visualTransformation = PasswordVisualTransformation(),
      keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
      modifier = Modifier.fillMaxWidth().testTag("login_password"),
    )
    Spacer(Modifier.height(20.dp))
    Button(
      onClick = {
        attempted = true
        if (canSubmit) onLogin(emailOrId.trim())
      },
      modifier = Modifier.fillMaxWidth().height(52.dp).testTag("login_continue"),
    ) {
      Text(stringResource(R.string.login_continue))
    }
    Text(
      text = stringResource(R.string.login_local_notice),
      style = MaterialTheme.typography.bodySmall,
      color = MaterialTheme.colorScheme.onSurfaceVariant,
      textAlign = TextAlign.Center,
      modifier = Modifier.padding(top = 16.dp),
    )
  }
}
