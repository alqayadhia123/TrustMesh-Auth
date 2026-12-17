package com.trustmesh.attestation

import com.android.keyattestation.verifier.getRevocationStatusFromWeb
import java.net.HttpURLConnection
import java.net.URI
import java.time.Instant

/**
 * Google Android Key Attestation revocation cache.
 *
 * A fresh cache may be used during a temporary outage. Once absent or expired,
 * refresh errors propagate to the verifier: expired data is never served stale.
 */
internal class GoogleRevocationCache(
    private val ttlSeconds: Long = 6 * 60 * 60,
    private val nowEpochSeconds: () -> Long = { Instant.now().epochSecond },
    private val revocationUrl: java.net.URL =
        URI.create("https://android.googleapis.com/attestation/status").toURL(),
    private val fetchRevokedSerials: (java.net.URL) -> Set<String> = { url ->
        getRevocationStatusFromWeb(url) { target ->
            (target.openConnection() as HttpURLConnection).apply {
                connectTimeout = 5_000
                readTimeout = 5_000
            }
        }
    },
) {
    @Volatile private var cachedSerials: Set<String>? = null
    @Volatile private var fetchedAtEpochSeconds: Long = 0

    init {
        require(ttlSeconds > 0) { "ttlSeconds must be positive" }
    }

    @Synchronized
    fun get(): Set<String> {
        val now = nowEpochSeconds()
        val current = cachedSerials
        val age = now - fetchedAtEpochSeconds
        if (current != null && age >= 0 && age < ttlSeconds) return current

        // Intentionally do not return expired data if fetching/parsing fails.
        val refreshed = fetchRevokedSerials(revocationUrl).toSet()
        cachedSerials = refreshed
        fetchedAtEpochSeconds = now
        return refreshed
    }
}
