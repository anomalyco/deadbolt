package com.anomaly.deadbolt.state

/** First run's steps: a welcome, then the passphrase that creates or joins the first vault. */
enum class OnboardingStep { Welcome, Create, Join, Legacy }

/** First run's rules, free of Android so they're unit tested. */
object OnboardingSteps {
    /** The vault a create makes: lowercase, as on the desktop and in the CLI. */
    const val FIRST_VAULT = "personal"

    /** First run with the old Deadbolt app's store here. */
    const val LEGACY_PROMPT = "Found your Deadbolt vault. Enter your old passphrase to bring it over."
    const val LEGACY_WRONG = "That isn’t your old passphrase."

    /** What bringing the old vaults over did, in one line. */
    fun legacySummary(vaults: List<String>, skipped: Int): String = when {
        vaults.size == 1 -> "Brought over " + vaults[0]
        vaults.size > 1 -> "Brought over ${vaults.size} vaults"
        skipped > 0 -> "Already brought over"
        else -> "No vaults to bring over"
    }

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
