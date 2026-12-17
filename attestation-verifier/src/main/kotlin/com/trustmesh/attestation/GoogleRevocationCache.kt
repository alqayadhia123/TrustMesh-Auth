package com.trustmesh.attestation

import java.time.Instant

/**
 * Small, deterministic cache for Google Android Key Attestation revocation serials.
 *
 * A refresh failure is deliberately propagated. Expired data is never served as a
 * stale fallback, so callers can fail closed when Google is unreachable.
 */
internal class GoogleRevocationCache(
    private val ttlSeconds: Long = 6 * 60 * 60,
    private val nowEpochSeconds: () -> Long = { Instant.now().epochSecond },
    private val fetchRevokedSerials: () -> Set<String>,
) {
    @Volatile
    private var cachedSerials: Set<String>? = null

    @Volatile
    private var fetchedAtEpochSeconds: Long = 0

    init {
        require(ttlSeconds > 0) { "ttlSeconds must be positive" }
    }

    @Synchronized
    fun get(): Set<String> {
        val now = nowEpochSeconds()
        val current = cachedSerials
        val age = now - fetchedAtEpochSeconds

        if (current != null && age >= 0 && age < ttlSeconds) {
            return current
        }

        // Do not fall back to expired cache if this call throws.
        val refreshed = fetchRevokedSerials().toSet()
        cachedSerials = refreshed
        fetchedAtEpochSeconds = now
        return refreshed
    }
}
