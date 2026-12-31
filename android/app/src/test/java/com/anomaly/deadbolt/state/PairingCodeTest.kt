package com.anomaly.deadbolt.state

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class PairingCodeTest {
    @Test
    fun typedCodesNormalize() {
        assertEquals("amber-river-stone-lamp", PairingCode.normalize("  Amber river\nSTONE-lamp "))
        assertTrue(PairingCode.isValid("amber river stone lamp"))
        assertFalse(PairingCode.isValid("amber river stone"))
        assertFalse(PairingCode.isValid("amber river stone l4mp"))
        assertEquals("amber river stone lamp", PairingCode.display("amber-river-stone-lamp"))
    }
}
