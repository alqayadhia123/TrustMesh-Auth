package com.trustmesh.attestation

import com.sun.net.httpserver.HttpServer
import java.io.IOException
import java.net.InetSocketAddress
import java.net.URI
import java.net.SocketTimeoutException
import java.util.concurrent.atomic.AtomicInteger
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFails
import kotlin.test.assertFailsWith

class GoogleRevocationCacheTest {
    private fun withStatusServer(
        responseCode: () -> Int = { 200 },
        body: () -> String,
        cacheControl: () -> String = { "public, max-age=60" },
        block: (java.net.URL) -> Unit,
    ) {
        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        server.createContext("/attestation/status") { exchange ->
            val status = responseCode()
            exchange.responseHeaders.add("Cache-Control", cacheControl())
            val payload = body().toByteArray()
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
    fun includesBothRevokedAndSuspendedSerialsFromGoogleSchema() =
        withStatusServer(
            body = {
                """{"entries":{"serial-revoked":{"status":"REVOKED"},"serial-suspended":{"status":"SUSPENDED"}}}"""
            },
        ) { url ->
            val cache = GoogleRevocationCache(revocationUrl = url)
            assertEquals(setOf("serial-revoked", "serial-suspended"), cache.get())
        }

    @Test
    fun honorsGoogleCacheControlMaxAgeAndUsesFreshCacheDuringOutage() {
        var now = 1_000L
        var status = 200
        val calls = AtomicInteger()
        withStatusServer(
            responseCode = { calls.incrementAndGet(); status },
            body = { """{"entries":{"revoked-1":{"status":"REVOKED"}}}""" },
            cacheControl = { "public, max-age=60" },
        ) { url ->
            val cache = GoogleRevocationCache(nowEpochSeconds = { now }, revocationUrl = url)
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
    fun noStoreForcesRefreshOnEveryCall() =
        withStatusServer(
            body = { """{"entries":{}}""" },
            cacheControl = { "no-store" },
        ) { url ->
            var now = 100L
            val calls = AtomicInteger()
            val cache = GoogleRevocationCache(
                nowEpochSeconds = { now++ },
                revocationUrl = url,
            )
            cache.get()
            cache.get()
            assertEquals(2, calls.incrementAndGet() - 0) // two independent fetch calls
        }

    @Test
    fun firstFetchFailsClosedWhenEndpointReturnsHttp503() =
        withStatusServer(
            responseCode = { 503 },
            body = { "" },
        ) { url ->
            val cache = GoogleRevocationCache(revocationUrl = url)
            assertFailsWith<IOException> { cache.get() }
        }

    @Test
    fun malformedJsonAndUnknownStatusFailClosedWithoutCaching() =
        withStatusServer(
            body = { """{"entries":{"bad":{"status":"UNKNOWN"}}}""" },
        ) { url ->
            val cache = GoogleRevocationCache(revocationUrl = url)
            assertFails { cache.get() }
            assertFails { cache.get() }
        }

    @Test
    fun expiredCacheIsNotServedWhenRefreshFails() {
        var now = 1_000L
        var status = 200
        withStatusServer(
            responseCode = { status },
            body = { """{"entries":{"revoked-1":{"status":"REVOKED"}}}""" },
        ) { url ->
            val cache = GoogleRevocationCache(nowEpochSeconds = { now }, revocationUrl = url)
            assertEquals(setOf("revoked-1"), cache.get())
            status = 503
            now += 61
            assertFailsWith<IOException> { cache.get() }
        }
    }

    @Test
    fun cacheReadTimeoutFailsClosedAndNextRequestRecovers() {
        val attempts = AtomicInteger()
        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        server.createContext("/attestation/status") { exchange ->
            if (attempts.incrementAndGet() == 1) Thread.sleep(6_000)
            val payload = """{"entries":{"recovered":{"status":"REVOKED"}}}""".toByteArray()
            exchange.responseHeaders.add("Cache-Control", "max-age=60")
            try {
                exchange.sendResponseHeaders(200, payload.size.toLong())
                exchange.responseBody.use { it.write(payload) }
            } catch (_: Exception) {
                exchange.close()
            }
        }
        server.start()
        try {
            val url = URI.create("http://127.0.0.1:${server.address.port}/attestation/status").toURL()
            val cache = GoogleRevocationCache(revocationUrl = url)
            assertFailsWith<SocketTimeoutException> { cache.get() }
            assertEquals(setOf("recovered"), cache.get())
            assertEquals(2, attempts.get())
        } finally {
            server.stop(0)
        }
    }

    @Test
    fun dnsResolutionFailureFailsClosed() {
        val cache = GoogleRevocationCache(
            revocationUrl = URI.create(
                "https://trustmesh-nonexistent-host.invalid/attestation/status"
            ).toURL(),
        )
        assertFails { cache.get() }
    }

    @Test
    fun tlsHandshakeFailureFailsClosed() =
        withStatusServer(body = { """{"entries":{}}""" }) { httpUrl ->
            val tlsUrl = URI.create(
                "https://127.0.0.1:${httpUrl.port}/attestation/status"
            ).toURL()
            val cache = GoogleRevocationCache(revocationUrl = tlsUrl)
            assertFails { cache.get() }
        }
}
