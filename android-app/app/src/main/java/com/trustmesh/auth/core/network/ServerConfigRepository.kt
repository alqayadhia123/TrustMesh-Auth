package com.trustmesh.auth.core.network

import android.content.Context
import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.datastore.preferences.preferencesDataStore
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.map

private val Context.trustMeshDataStore: DataStore<Preferences> by preferencesDataStore(
  name = "trustmesh_config"
)

class ServerConfigRepository(private val context: Context) {

  private val serverUrlKey = stringPreferencesKey("verifier_base_url")

  val serverBaseUrlFlow: Flow<String> =
    context.trustMeshDataStore.data.map { prefs ->
      prefs[serverUrlKey] ?: ServerUrlValidator.DEFAULT_EMULATOR_BASE_URL
    }

  suspend fun saveServerBaseUrl(url: String) {
    context.trustMeshDataStore.edit { prefs ->
      prefs[serverUrlKey] = url.trim()
    }
  }
}
