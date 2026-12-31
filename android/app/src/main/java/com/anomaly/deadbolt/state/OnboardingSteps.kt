package com.anomaly.deadbolt.state

/** First run's steps: a welcome, then the passphrase that creates or joins the first vault. */
enum class OnboardingStep { Welcome, Create, Join }

/** First run's rules, free of Android so they're unit tested. */
object OnboardingSteps {
    /** The vault a create makes: lowercase, as on the desktop and in the CLI. */
    const val FIRST_VAULT = "personal"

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
