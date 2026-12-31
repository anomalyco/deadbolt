package com.anomaly.deadbolt.autofill

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class AutofillSitesTest {
    @Test
    fun aSiteOrItsSubdomainMatches() {
        assertTrue(AutofillSites.matches(listOf("https://github.com/login"), "github.com", null))
        assertTrue(AutofillSites.matches(listOf("https://www.github.com"), "gist.github.com", null))
        assertTrue(AutofillSites.matches(listOf("github.com"), "www.github.com", null))
    }

    @Test
    fun anotherSiteDoesNotMatch() {
        assertFalse(AutofillSites.matches(listOf("https://github.com"), "notgithub.com", null))
        assertFalse(AutofillSites.matches(listOf("https://gist.github.com"), "github.com", null))
        assertFalse(AutofillSites.matches(emptyList(), "github.com", null))
    }

    @Test
    fun aNativeAppMatchesByPackage() {
        assertTrue(AutofillSites.matches(listOf("androidapp://com.example.app"), null, "com.example.app"))
        assertFalse(AutofillSites.matches(listOf("https://example.com"), null, "com.example.app"))
    }
}
