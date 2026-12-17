package com.trustmesh.attestation

import com.sun.net.httpserver.HttpServer
import java.io.IOException
import java.net.InetSocketAddress
import java.net.URI
import java.time.Instant
import java.util.concurrent.atomic.AtomicInteger
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

class GoogleRevocationCacheTest {
    private fun withStatusServer(
        responseCode: () -> Int,
        body: () -> String,
        block: (java.net.URL) -> Unit,
    ) {
        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        server.createContext("/attestation/status") { exchange ->
            val payload = body().toByteArray()
            val status = responseCode()
            exchange.sendResponseHeaders(status, if (status == 200) payload.size.toLong() else -1)
            if (status == 200) exchange.responseBody.use { it.write(payload) }
            else exchange.close()
        }
        server.start()
        try {
            val url = URI.create("http://127.0.0.1:${server.address.port}/attestation/status").toURL()
            block(url)
        } finally {
            server.stop(0)
        }
    }

    @Test
    fun parsesGoogleRevocationJsonOverHttpAndReturnsOnlyRevokedSerials() =
        withStatusServer(
            responseCode = { 200 },
            body = {
                """{"entries":{"serial-revoked":{"status":"REVOKED"},"serial-good":{"status":"GOOD"},"serial-suspended":{"status":"SUSPENDED"}}}"""
            },
        ) { url ->
            var now = 1_000L
            val cache = GoogleRevocationCache(
                ttlSeconds = 60,
                nowEpochSeconds = { now },
                revocationUrl = url,
            )
            assertEquals(setOf("serial-revoked"), cache.get())
            now += 10
            assertEquals(setOf("serial-revoked"), cache.get())
        }

    @Test
    fun freshCacheIsUsedDuringHttpOutageButExpiredCacheFailsClosed() {
        var now = 1_000L
        var status = 200
        val calls = AtomicInteger()
        withStatusServer(
            responseCode = { calls.incrementAndGet(); status },
            body = { """{"entries":{"revoked-1":{"status":"REVOKED"}}}""" },
        ) { url ->
            val cache = GoogleRevocationCache(
                ttlSeconds = 60,
                nowEpochSeconds = { now },
                revocationUrl = url,
            )
            assertEquals(setOf("revoked-1"), cache.get())
            status = 503
            now += 59
            assertEquals(setOf("revoked-1"), cache.get())
            assertEquals(1, calls.get())

            now += 1
            assertFailsWith<IOException> { cache.get() }
            assertFailsWith<IOException> { cache.get() }
            assertEquals(3, calls.get())
        }
    }

    @Test
    fun firstFetchFailsClosedWhenHttpEndpointIsUnavailable() =
        withStatusServer(
            responseCode = { 503 },
            body = { "" },
        ) { url ->
            val cache = GoogleRevocationCache(
                ttlSeconds = 60,
                nowEpochSeconds = { 1_000L },
                revocationUrl = url,
            )
            assertFailsWith<IOException> { cache.get() }
        }

    @Test
    fun malformedGoogleJsonFailsClosedAndIsNotCached() =
        withStatusServer(
            responseCode = { 200 },
            body = { """{"not_entries":{}}""" },
        ) { url ->
            val cache = GoogleRevocationCache(
                ttlSeconds = 60,
                nowEpochSeconds = { 1_000L },
                revocationUrl = url,
            )
            assertFailsWith<Exception> { cache.get() }
            assertFailsWith<Exception> { cache.get() }
        }
}
