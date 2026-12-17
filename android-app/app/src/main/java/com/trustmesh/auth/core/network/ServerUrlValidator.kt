package com.trustmesh.auth.core.network

import java.net.URI

sealed class ServerUrlValidation {
  data class Valid(
    val normalizedBaseUrl: String,
    val challengeUrl: String,
    val verifyUrl: String,
    val isEmulatorLoopback: Boolean,
  ) : ServerUrlValidation()

  data class Invalid(val reason: String) : ServerUrlValidation()
}

object ServerUrlValidator {

  const val DEFAULT_EMULATOR_BASE_URL = "http://10.0.2.2:8765"

  private val ALLOWED_CLEARTEXT_HOSTS = setOf("10.0.2.2", "127.0.0.1", "localhost")

  fun validate(rawInput: String): ServerUrlValidation {
    val trimmed = rawInput.trim().trimEnd('/')
    if (trimmed.isEmpty()) {
      return ServerUrlValidation.Invalid("Server URL must not be empty.")
    }

    // If user pasted full /verify URL, normalize to base URL
    val baseCandidate =
      if (trimmed.endsWith("/verify", ignoreCase = true)) {
        trimmed.dropLast("/verify".length).trimEnd('/')
      } else {
        trimmed
      }

    val uri = try {
      URI(baseCandidate)
    } catch (e: Exception) {
      return ServerUrlValidation.Invalid("Malformed URL: ${e.message}")
    }

    val scheme = uri.scheme?.lowercase()
    val host = uri.host?.lowercase()

    if (scheme == null || host.isNullOrBlank()) {
      return ServerUrlValidation.Invalid("URL must include a valid scheme and hostname (e.g. https://verifier.example.com).")
    }

    val isLoopback = host in ALLOWED_CLEARTEXT_HOSTS
    if (scheme != "https" && !(scheme == "http" && isLoopback)) {
      return ServerUrlValidation.Invalid(
        "Cleartext HTTP is prohibited for physical devices/remote hosts. Use https:// (HTTP is allowed only for emulator 10.0.2.2 or localhost)."
      )
    }

    val normalized = if (baseCandidate.endsWith("/")) baseCandidate else "$baseCandidate/"
    return ServerUrlValidation.Valid(
      normalizedBaseUrl = normalized,
      challengeUrl = "${normalized}challenge",
      verifyUrl = "${normalized}verify",
      isEmulatorLoopback = isLoopback,
    )
  }
}
