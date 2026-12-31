package com.anomaly.deadbolt.state

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class OnboardingStepsTest {
    @Test
    fun firstVaultIsLowercasePersonal() {
        assertEquals("personal", OnboardingSteps.FIRST_VAULT)
    }

    @Test
    fun strengthLabelsMatchTheDesktop() {
        assertEquals("Too short", OnboardingSteps.strengthLabel(valid = false, score = 0))
        assertEquals("Weak", OnboardingSteps.strengthLabel(valid = false, score = 1))
        assertEquals("Fair", OnboardingSteps.strengthLabel(valid = true, score = 2))
        assertEquals("Strong", OnboardingSteps.strengthLabel(valid = true, score = 4))
        assertEquals(0, OnboardingSteps.strengthBars(valid = false, score = 0))
        assertEquals(1, OnboardingSteps.strengthBars(valid = false, score = 1))
        assertEquals(2, OnboardingSteps.strengthBars(valid = true, score = 2))
        assertEquals(3, OnboardingSteps.strengthBars(valid = true, score = 4))
    }
}
