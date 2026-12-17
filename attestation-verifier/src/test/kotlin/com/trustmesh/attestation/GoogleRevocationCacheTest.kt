package com.trustmesh.attestation

import java.io.IOException
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

class GoogleRevocationCacheTest {
    @Test
    fun usesFreshCacheWhenNetworkGoesOffline() {
        var now = 1_000L
        var calls = 0
        var online = true
        val cache = GoogleRevocationCache(
            ttlSeconds = 60,
            nowEpochSeconds = { now },
            fetchRevokedSerials = {
                calls += 1
                if (!online) throw IOException("simulated network outage")
                setOf("revoked-serial-1")
            },
        )

        assertEquals(setOf("revoked-serial-1"), cache.get())
        online = false
        now += 30
        assertEquals(setOf("revoked-serial-1"), cache.get())
        assertEquals(1, calls)
    }

    @Test
    fun refusesExpiredCacheWhenNetworkIsOffline() {
        var now = 1_000L
        var online = true
        val cache = GoogleRevocationCache(
            ttlSeconds = 60,
            nowEpochSeconds = { now },
            fetchRevokedSerials = {
                if (!online) throw IOException("simulated network outage")
                setOf("revoked-serial-1")
            },
        )

        assertEquals(setOf("revoked-serial-1"), cache.get())
        online = false
        now += 60

        assertFailsWith<IOException> { cache.get() }
    }

    @Test
    fun refusesFirstFetchWhenNetworkIsOffline() {
        val cache = GoogleRevocationCache(
            ttlSeconds = 60,
            nowEpochSeconds = { 1_000L },
            fetchRevokedSerials = { throw IOException("simulated network outage") },
        )

        assertFailsWith<IOException> { cache.get() }
    }

    @Test
    fun doesNotCacheFailedRefresh() {
        var now = 1_000L
        var online = true
        var calls = 0
        val cache = GoogleRevocationCache(
            ttlSeconds = 60,
            nowEpochSeconds = { now },
            fetchRevokedSerials = {
                calls += 1
                if (!online) throw IOException("simulated malformed or unavailable response")
                setOf("serial-A")
            },
        )

        assertEquals(setOf("serial-A"), cache.get())
        online = false
        now += 61
        assertFailsWith<IOException> { cache.get() }
        assertFailsWith<IOException> { cache.get() }
        assertEquals(3, calls)
    }
}
