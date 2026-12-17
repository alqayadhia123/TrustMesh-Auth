package com.trustmesh.auth.core.export

import com.trustmesh.auth.core.model.SanitizedEvidencePayload
import com.squareup.moshi.Moshi
import com.squareup.moshi.Types
import com.squareup.moshi.kotlin.reflect.KotlinJsonAdapterFactory

object EvidenceSanitizer {

  private val FORBIDDEN_FIELD_MARKERS = listOf(
    "privateKey",
    "private_key",
    "serialNumber",
    "deviceSerial",
    "buildSerial",
    "biometricTemplate",
    "credential",
    "password",
    "pin",
  )

  private val moshi: Moshi = Moshi.Builder().addLast(KotlinJsonAdapterFactory()).build()
  private val payloadAdapter = moshi.adapter(SanitizedEvidencePayload::class.java)
    .serializeNulls()
    .indent("  ")
  private val mapAdapter = moshi.adapter<Map<String, Any?>>(
    Types.newParameterizedType(Map::class.java, String::class.java, Any::class.java)
  )

  fun toSanitizedPrettyJson(payload: SanitizedEvidencePayload): String =
    payloadAdapter.toJson(payload)

  fun containsForbiddenSensitiveKeys(jsonString: String): Boolean {
    val map = mapAdapter.fromJson(jsonString) ?: return false
    return FORBIDDEN_FIELD_MARKERS.any { map.containsKey(it) }
  }
}
