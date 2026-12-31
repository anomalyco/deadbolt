package com.anomaly.deadbolt.state

import com.anomaly.deadbolt.core.MobileField
import com.anomaly.deadbolt.core.MobileItemSchema
import com.anomaly.deadbolt.core.MobileTagCount

/**
 * A detail screen's field rules, free of Android so they're unit tested:
 * which fields show, in what order, and how each one reads.
 */
object ItemFieldRules {
    /** Twelve bullets, so a secret's length tells nothing. */
    const val MASKED_BULLETS = "••••••••••••"

    /** Fields that hold links, recipe data or passkey state, never rows. */
    val HIDDEN_DETAIL_FIELDS: Set<String> = setOf(
        "sign-in-account",
        "autofill-recipe",
        "billing",
        "private-key",
        "unconfirmed",
        "rp-unknown",
    )

    private val TITLES = mapOf(
        "rp-id" to "Relying party",
        "url" to "Website",
        "otp" to "One-time code",
        "totp_seed" to "One-time code",
        "cvv" to "CVV",
        "pin" to "PIN",
        "ssh" to "SSH",
        "api" to "API",
        "id" to "ID",
    )

    private val ACRONYMS = setOf("cvv", "pin", "ssh", "api", "id", "url", "ssid", "iban", "swift")

    /** The rows a detail screen shows: named, non-empty, and not a note's body. */
    fun visibleDetailFields(
        kind: String,
        fields: List<MobileField>,
        schema: MobileItemSchema?,
    ): List<MobileField> {
        val visible = fields.filter { field ->
            field.value.isNotEmpty() &&
                field.kind != "otp" && field.kind != "file" &&
                field.name !in HIDDEN_DETAIL_FIELDS &&
                !(field.name == "notes" && field.kind == "note" && kind != "secure_note")
        }
        val first = when (kind) {
            "login" -> listOf("username")
            "credit_card" -> listOf("cardholder")
            else -> emptyList()
        }
        val schemaNames = schema?.fields?.map { it.name } ?: emptyList()
        val extraRank = first.size + schemaNames.size
        fun rank(name: String): Int = when {
            name in first -> first.indexOf(name)
            name in schemaNames -> first.size + schemaNames.indexOf(name)
            else -> extraRank
        }
        return visible.sortedWith(
            compareBy<MobileField> { rank(it.name) }
                .thenBy { if (rank(it.name) == extraRank) it.name.lowercase() else "" },
        )
    }

    /** A plain note's body, shown in its own section instead of a row. */
    fun plainNotes(itemKind: String, fields: List<MobileField>): String? {
        if (itemKind == "secure_note") return null
        return fields.firstOrNull { it.name == "notes" && it.kind == "note" && it.value.isNotBlank() }?.value
    }

    /** "rp-id" -> "Relying party"; "address-line1" -> "Address line 1". */
    fun fieldTitle(name: String): String {
        TITLES[name]?.let { return it }
        val words = name.split('-', '_').filter { it.isNotEmpty() }
        if (words.isEmpty()) return name
        val titled = words.mapIndexed { index, word ->
            when {
                word.lowercase() in ACRONYMS -> word.uppercase()
                index == 0 -> word.replaceFirstChar { it.uppercase() }
                else -> word
            }
        }.toMutableList()
        val last = titled.last()
        val digits = last.takeLastWhile { it.isDigit() }
        if (digits.isNotEmpty() && digits.length < last.length) {
            titled[titled.lastIndex] = last.dropLast(digits.length).trimEnd() + " " + digits
        }
        return titled.joinToString(" ")
    }

    /** "2029-08" -> "08/2029"; a card number grouped as it's printed. */
    fun formatDisplayValue(field: MobileField): String {
        if (field.kind == "month") {
            val parts = field.value.split('-')
            if (parts.size == 2 && parts.all { it.isNotEmpty() }) return parts[1] + "/" + parts[0]
        }
        if (field.name == "number" && field.value.length > 8 && field.value.all { it.isDigit() }) {
            return groupNumber(field.value)
        }
        return field.value.trim()
    }

    private fun groupNumber(number: String): String {
        val breaks = if (number.length == 15) setOf(4, 10) else (4 until number.length step 4).toSet()
        return buildString {
            number.forEachIndexed { index, char ->
                if (index in breaks) append(' ')
                append(char)
            }
        }
    }

    /** A secret is masked until revealed. */
    fun isSecretField(field: MobileField): Boolean = field.kind == "secret" || field.name == "private-key"

    /** A field whose value opens a website. */
    fun isLinkField(itemKind: String, field: MobileField): Boolean =
        field.kind == "url" || field.name == "url" || (itemKind == "passkey" && field.name == "rp-id")

    /** The `https` URL a link field opens, or null. */
    fun launchUrl(itemKind: String, field: MobileField): String? {
        val candidate = field.value.trim()
        if (candidate.isEmpty()) return null
        if (itemKind == "passkey" && field.name == "rp-id") {
            return if (isHttpUrl(candidate)) candidate else "https://" + candidate
        }
        return candidate.takeIf { isHttpUrl(it) }
    }

    private fun isHttpUrl(value: String): Boolean {
        val lower = value.lowercase()
        val scheme = when {
            lower.startsWith("https://") -> "https://"
            lower.startsWith("http://") -> "http://"
            else -> return false
        }
        val host = value.substring(scheme.length)
            .substringBefore('/')
            .substringBefore('?')
            .substringBefore('#')
        return host.isNotEmpty() && host.none { it.isWhitespace() }
    }

    /** A row's avatar letter: "https://www.github.com" -> "G". */
    fun monogramInitial(label: String): String {
        var text = label.trim()
        text = when {
            text.startsWith("https://", ignoreCase = true) -> text.substring(8)
            text.startsWith("http://", ignoreCase = true) -> text.substring(7)
            else -> text
        }
        if (text.startsWith("www.", ignoreCase = true)) text = text.substring(4)
        return text.firstOrNull { it.isLetterOrDigit() }?.uppercase() ?: "?"
    }

    /** Rust's query words, keeping #"tag with spaces" together. */
    fun splitSearchTerms(query: String): List<String> {
        val words = mutableListOf<String>()
        val current = StringBuilder()
        var quoted = false
        for (char in query) {
            if (char == '"' && current.startsWith("#")) quoted = !quoted
            if (char.isWhitespace() && !quoted) {
                if (current.isNotEmpty()) words.add(current.toString())
                current.setLength(0)
            } else {
                current.append(char)
            }
        }
        if (current.isNotEmpty()) words.add(current.toString())
        return words
    }

    /** The vault's tags that complete a trailing #tag. */
    fun tagCompletions(query: String, tags: List<MobileTagCount>): List<MobileTagCount> {
        val last = query.takeLastWhile { !it.isWhitespace() }
        if (!last.startsWith("#")) return emptyList()
        val typed = last.drop(1).trim('"').lowercase()
        return tags.filter { it.tag.lowercase().startsWith(typed) && "#" + it.tag != last }
    }

    /** Replaces the trailing #tag being typed with a full token. */
    fun applyTagCompletion(query: String, tag: String): String {
        val last = query.takeLastWhile { !it.isWhitespace() }
        return query.dropLast(last.length) + formatTagToken(tag) + " "
    }

    /** `work` -> `#work`; `Tax 2026` -> `#"Tax 2026"`. */
    fun formatTagToken(tag: String): String {
        val clean = tag.trim()
        return if (clean.any { it.isWhitespace() }) "#\"" + clean + "\"" else "#" + clean
    }

    /** Adds or removes `is:favorite`, leaving the rest of the query alone. */
    fun toggleFavoriteQuery(query: String): String {
        val terms = splitSearchTerms(query)
        val filtered = terms.filterNot { it.equals("is:favorite", ignoreCase = true) }
        val next = if (filtered.size == terms.size) filtered + "is:favorite" else filtered
        return next.joinToString(" ")
    }

    fun hasFavoriteQuery(query: String): Boolean =
        splitSearchTerms(query).any { it.equals("is:favorite", ignoreCase = true) }
}