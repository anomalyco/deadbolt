package com.anomaly.deadbolt.state

/**
 * First run's steps, as the desktop app's: a welcome with two choices, the
 * create's passphrase, and a join that asks for the code first.
 */
enum class OnboardingStep { Welcome, Create, JoinCode, JoinPassphrase }

/** First run's rules, free of Android so they're unit tested. */
object OnboardingSteps {
    /** The vault a create makes: lowercase, as on the desktop and in the CLI. */
    const val FIRST_VAULT = "personal"

    /** Four words, or a desktop's `dbjoin1:` invite. */
    fun joinCodeReady(code: String): Boolean = JoinCode.parse(code) != null

    /**
     * A whole code arriving at once in an empty field: a paste (or the
     * keyboard's clipboard chip), never typing, which can't get there in
     * one change.
     */
    fun pastedCode(before: String, after: String): Boolean = before.isBlank() && joinCodeReady(after)

    /**
     * After the code: a device set up already (an earlier attempt got that
     * far) joins straight from the code, else the pairing runs and the
     * vault waits in memory while it chooses its passphrase.
     */
    fun nextStepAfterCode(deviceInitialized: Boolean): OnboardingStep =
        if (deviceInitialized) OnboardingStep.JoinCode else OnboardingStep.JoinPassphrase

    /** `mobile_check_passphrase_strength`'s verdict as the desktop's word. */
    fun strengthLabel(valid: Boolean, score: Int): String = when {
        !valid && score <= 0 -> "Too short"
        !valid -> "Weak"
        score >= 3 -> "Strong"
        else -> "Fair"
    }

    /** How many of the meter's three bars [strengthLabel]'s word fills. */
    fun strengthBars(valid: Boolean, score: Int): Int = when (strengthLabel(valid, score)) {
        "Too short" -> 0
        "Weak" -> 1
        "Fair" -> 2
        else -> 3
    }
}
