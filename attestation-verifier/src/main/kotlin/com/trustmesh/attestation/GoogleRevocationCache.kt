package com.trustmesh.attestation

import com.google.gson.JsonParser
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URI
import java.time.Instant

/**
 * Fetches Google's official attestation status list.
 *
 * Both REVOKED and SUSPENDED are treated as not acceptable. Google publishes
 * Cache-Control max-age; the cache follows that value. Network/parse failures
 * never replace a previous value, and expired values are never served stale.
 */
internal class GoogleRevocationCache(
    private val nowEpochSeconds: () -> Long = { Instant.now().epochSecond },
    private val revocationUrl: java.net.URL =
        URI.create("https://android.googleapis.com/attestation/status").toURL(),
    private val connectionProvider: (java.net.URL) -> HttpURLConnection = { url ->
        (url.openConnection() as HttpURLConnection).apply {
            connectTimeout = 5_000
            readTimeout = 5_000
        }
    },
    private val fallbackTtlSeconds: Long = 300,
) {
    private data class Snapshot(val serials: Set<String>, val ttlSeconds: Long)

    @Volatile private var cachedSerials: Set<String>? = null
    @Volatile private var fetchedAtEpochSeconds: Long = 0
    @Volatile private var cachedTtlSeconds: Long = 0

    init {
        require(fallbackTtlSeconds >= 0) { "fallbackTtlSeconds cannot be negative" }
    }

    @Synchronized
    fun get(): Set<String> {
        val now = nowEpochSeconds()
        val current = cachedSerials
        val age = now - fetchedAtEpochSeconds
        if (current != null && age >= 0 && age < cachedTtlSeconds) return current

        // Only publish cache state after the complete HTTP response has parsed.
        val refreshed = fetch()
        cachedSerials = refreshed.serials
        fetchedAtEpochSeconds = now
        cachedTtlSeconds = refreshed.ttlSeconds
        return refreshed.serials
    }

    private fun fetch(): Snapshot {
        val connection = connectionProvider(revocationUrl)
        try {
            connection.requestMethod = "GET"
            connection.connect()
            if (connection.responseCode != HttpURLConnection.HTTP_OK) {
                throw IOException("Google attestation status endpoint returned HTTP ${connection.responseCode}")
            }
            val body = connection.inputStream.use { input ->
                val bytes = input.readNBytes(8 * 1024 * 1024 + 1)
                if (bytes.size > 8 * 1024 * 1024) throw IOException("Google status response exceeds 8 MiB")
                bytes.toString(Charsets.UTF_8)
            }
            val root = JsonParser.parseString(body)
            if (!root.isJsonObject || !root.asJsonObject.has("entries") ||
                !root.asJsonObject.get("entries").isJsonObject) {
                throw IOException("Google status response is missing entries object")
            }
            val serials = linkedSetOf<String>()
            for ((serial, value) in root.asJsonObject.getAsJsonObject("entries").entrySet()) {
                if (!value.isJsonObject || !value.asJsonObject.has("status") ||
                    !value.asJsonObject.get("status").isJsonPrimitive ||
                    !value.asJsonObject.get("status").asJsonPrimitive.isString) {
                    throw IOException("Google status entry has invalid structure")
                }
                when (value.asJsonObject.get("status").asString) {
                    "REVOKED", "SUSPENDED" -> serials += serial
                    else -> throw IOException("Google status entry contains unknown status")
                }
            }
            return Snapshot(serials, parseMaxAge(connection.getHeaderField("Cache-Control")))
        } finally {
            connection.disconnect()
        }
    }

    private fun parseMaxAge(header: String?): Long {
        if (header == null) return fallbackTtlSeconds
        if (header.contains("no-cache", ignoreCase = true) ||
            header.contains("no-store", ignoreCase = true)) return 0
        val match = Regex("(?:^|,)\\s*max-age\\s*=\\s*\"?(\\d+)\"?", RegexOption.IGNORE_CASE)
            .find(header)
        return match?.groupValues?.get(1)?.toLongOrNull() ?: fallbackTtlSeconds
    }
}
