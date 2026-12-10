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
    fun joinCodeReadyTakesFourWordsOrAnInvite() {
        assertTrue(OnboardingSteps.joinCodeReady("violin garden tiger lamp"))
        assertTrue(OnboardingSteps.joinCodeReady("Violin-Garden-Tiger-Lamp"))
        assertTrue(OnboardingSteps.joinCodeReady("dbjoin1:AbC_-09"))
        assertFalse(OnboardingSteps.joinCodeReady(""))
        assertFalse(OnboardingSteps.joinCodeReady("violin garden tiger"))
        assertFalse(OnboardingSteps.joinCodeReady("violin garden tiger lamp extra"))
        assertFalse(OnboardingSteps.joinCodeReady("violin garden t1ger lamp"))
        assertFalse(OnboardingSteps.joinCodeReady("dbjoin1:not base64!"))
    }

    @Test
    fun onlyAWholeCodeIntoAnEmptyFieldIsAPaste() {
        assertTrue(OnboardingSteps.pastedCode("", "violin garden tiger lamp"))
        assertTrue(OnboardingSteps.pastedCode("  ", "violin-garden-tiger-lamp"))
        assertFalse(OnboardingSteps.pastedCode("violin garden tiger la", "violin garden tiger lam"))
        assertFalse(OnboardingSteps.pastedCode("", "violin"))
    }

    @Test
    fun aDeviceSetUpAlreadySkipsThePassphrase() {
        assertEquals(OnboardingStep.JoinPassphrase, OnboardingSteps.nextStepAfterCode(deviceInitialized = false))
        assertEquals(OnboardingStep.JoinCode, OnboardingSteps.nextStepAfterCode(deviceInitialized = true))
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
