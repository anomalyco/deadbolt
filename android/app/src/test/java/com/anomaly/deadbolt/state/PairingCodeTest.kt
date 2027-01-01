package com.anomaly.deadbolt.state

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class PairingCodeTest {
    private val token = "k3Jd9xQ2vLmP7aRt5WcY0g"

    @Test
    fun pastedCodesAndLinksNormalize() {
        assertEquals(token, PairingCode.normalize("  $token\n"))
        assertEquals(token, PairingCode.normalize("https://example.com/pair#$token"))
        assertEquals(token, PairingCode.normalize("https://example.com/pair/$token?x=1"))
        assertTrue(PairingCode.isValid(token))
        assertFalse(PairingCode.isValid(token.dropLast(1)))
        assertFalse(PairingCode.isValid("k3Jd9xQ2vLmP7aRt5WcY0h"))
        assertFalse(PairingCode.isValid("violin garden tiger lamp"))
    }
}
