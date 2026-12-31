package com.anomaly.deadbolt.core

import org.junit.Assert.assertEquals
import org.junit.Assume.assumeTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.util.concurrent.Callable
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

/**
 * Two devices in one JVM pair over the real blood-p2p relay with a four-word code, then
 * sync items both ways: A listens as the open app does, B dials. Opt-in: DEADBOLT_LIVE_RELAY=prod|dev (or a host) runs it.
 */
class LivePairSyncTest {
    @get:Rule val tmp = TemporaryFolder()

    @Test(timeout = 300_000)
    fun pairWithCodeThenSyncBothWays() {
        val relay = System.getenv("DEADBOLT_LIVE_RELAY").orEmpty()
        assumeTrue("set DEADBOLT_LIVE_RELAY to run against the relay", relay.isNotEmpty())
        val pool = Executors.newFixedThreadPool(2)
        try {
            val a = MobileSession.setup(tmp.newFolder("a").absolutePath, "phone one passphrase", "Pixel A", fastKdf = true)
            val b = MobileSession.setup(tmp.newFolder("b").absolutePath, "phone two passphrase", "Pixel B", fastKdf = true)
            val vault = a.createVault("family").vault
            val first = a.createItem(vault.id, "login", "Netflix", listOf(MobileFieldInput("username", "fam"), MobileFieldInput("password", "p1")), false, emptyList())

            val p = a.beginPairing()
            val host = pool.submit(Callable { a.hostPairing(vault.id, p, relay, 120_000) })
            var code: String? = null
            val deadline = System.currentTimeMillis() + 60_000
            while (code == null && System.currentTimeMillis() < deadline) {
                code = a.pairingCode(p)
                if (code == null) Thread.sleep(200)
            }
            println("pair code: $code")
            val joined = b.joinVault(checkNotNull(code) { "host never published a code" }, "family", relay)
            assertEquals("Paired", host.get(60, TimeUnit.SECONDS))
            a.endPairing(p)
            assertEquals(vault.id, joined.id)
            assertEquals(2, a.listVaults().single().members)

            // A listens, as the app does while open; B dials it for one round.
            fun syncBoth() {
                val l = a.beginPairing()
                val listener = pool.submit(Callable { a.listen(vault.id, l, relay, 90_000) })
                Thread.sleep(3_000)
                val rb = b.sync(vault.id, relay, 30_000)
                a.cancelPairing(l)
                println("sync: b=" + rb + " a=" + listener.get(30, TimeUnit.SECONDS))
                a.endPairing(l)
                assertEquals("Synced", rb)
            }
            syncBoth()
            assertEquals("p1", b.getItem(vault.id, first).fields.first { it.name == "password" }.value)

            val second = b.createItem(vault.id, "login", "Hulu", listOf(MobileFieldInput("password", "p2")), false, emptyList())
            syncBoth()
            assertEquals(setOf(first, second), a.listItems(vault.id).map { it.id }.toSet())
            a.lock()
            b.lock()
        } finally {
            pool.shutdownNow()
        }
    }
}
