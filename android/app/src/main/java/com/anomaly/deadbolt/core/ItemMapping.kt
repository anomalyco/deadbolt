package com.anomaly.deadbolt.core

import org.json.JSONArray
import org.json.JSONObject

/**
 * Maps the device API's JSON onto the app's models. Kinds and field names in the
 * app are the core's template ids (`login`, `credit_card`, `totp_seed`, ...).
 */
internal object ItemMapping {
    const val NOTES = "notes"
    const val OTP_FIELD = "totp_seed"
    private val TOTP_FIELDS = setOf("totp_seed", "otp")

    @Volatile private var schemaCache: Map<String, MobileItemSchema>? = null

    private fun schema(kind: String): MobileItemSchema? {
        val cached = schemaCache ?: MobileSession.itemSchemas().associateBy { it.kind }.also { schemaCache = it }
        return cached[kind]
    }

    /** The core reports kinds as `card`, `note`, `ssh-key`; the app uses template ids. */
    fun appKind(kind: String): String = when (kind) {
        "", "login" -> "login"
        "note" -> "secure_note"
        "card" -> "credit_card"
        else -> kind.replace('-', '_')
    }

    /** The core names every one-time-code field `otp`; the app stores it as `totp_seed`. */
    private fun appField(name: String): String = if (name == "otp") OTP_FIELD else name

    /** A title for an item the user left untitled: its primary field, then any value. */
    fun title(kind: String, name: String?, values: Map<String, String>): String =
        name?.trim()?.ifBlank { null }
            ?: values[schema(kind)?.primaryField ?: ""]?.trim()?.ifBlank { null }
            ?: values.values.firstOrNull { it.isNotBlank() }?.trim()?.lineSequence()?.first()?.take(64)
            ?: schema(kind)?.singular
            ?: "Untitled"

    /** Fields for `item_create` / `item_update`, each with the kind that marks it secret. */
    fun fieldInputs(kind: String, fields: List<MobileFieldInput>): JSONArray {
        val spec = schema(kind)
        val out = JSONArray()
        for (f in fields) {
            val k = f.kind ?: spec?.fields?.firstOrNull { it.name == f.name }?.kind ?: defaultKind(f.name)
            out.put(JSONObject().put("name", f.name).put("value", f.value).put("kind", k))
        }
        return out
    }

    private fun defaultKind(name: String): String = when (name) {
        "password" -> "secret"
        "url" -> "url"
        NOTES -> "note"
        in TOTP_FIELDS -> "otp"
        else -> "text"
    }

    fun summary(o: JSONObject): MobileItemSummary {
        val kind = appKind(o.optString("kind", "login"))
        return MobileItemSummary(
            id = o.getString("id"),
            vaultId = o.getString("vault_id"),
            kind = kind,
            label = o.getString("label"),
            detail = o.optNullableString("detail"),
            urls = o.optJSONArray("urls").strings(),
            favorite = o.optBoolean("favorite", false),
            tags = o.optJSONArray("tags").strings(),
            hasTotp = o.optBoolean("has_totp", false),
            hasPassword = kind == "login",
            updatedAt = 0,
        )
    }

    fun detail(o: JSONObject): MobileItemDetail {
        val raw = o.optJSONArray("fields") ?: JSONArray()
        val fields = (0 until raw.length()).map { i ->
            val f = raw.getJSONObject(i)
            MobileField(appField(f.getString("name")), f.getString("kind"), f.getString("value"))
        }
        return MobileItemDetail(
            id = o.getString("id"),
            vaultId = o.getString("vault_id"),
            kind = appKind(o.optString("kind", "login")),
            name = o.optNullableString("name"),
            label = o.getString("label"),
            detail = o.optNullableString("detail"),
            fields = fields,
            favorite = o.optBoolean("favorite", false),
            tags = o.optJSONArray("tags").strings(),
            hasTotp = o.optBoolean("has_totp", false),
            updatedAt = 0,
        )
    }

    fun vault(o: JSONObject, itemCount: Int) = MobileVaultInfo(
        id = o.getString("id"),
        name = o.getString("name"),
        isDefault = o.optBoolean("is_default", false),
        itemCount = itemCount,
        members = o.optInt("members", 1),
    )

    private fun JSONObject.optNullableString(key: String): String? =
        if (isNull(key)) null else optString(key, "").ifBlank { null }

    fun schemas(templates: JSONArray): List<MobileItemSchema> = (0 until templates.length()).map { i ->
        val t = templates.getJSONObject(i)
        val fields = t.getJSONArray("fields")
        val specs = (0 until fields.length()).map { j ->
            val f = fields.getJSONObject(j)
            val engineKind = f.getString("kind")
            MobileFieldSchema(
                name = f.getString("name"),
                label = f.getString("label"),
                kind = when (engineKind) {
                    "totp" -> "otp"
                    "multiline" -> "text"
                    else -> engineKind
                },
                required = f.optBoolean("required", false),
                multiline = engineKind == "multiline",
            )
        } + MobileFieldSchema(NOTES, "Notes", "note", required = false, multiline = true)
        val singular = t.getString("name")
        MobileItemSchema(
            kind = t.getString("id"),
            singular = singular,
            plural = plural(singular),
            primaryField = specs.firstOrNull { it.kind == "secret" }?.name ?: specs.firstOrNull()?.name,
            fields = specs,
        )
    }

    fun importPlan(res: JSONObject): MobileImportPlan {
        val items = res.getJSONArray("items")
        val out = (0 until items.length()).map { i ->
            val o = items.getJSONObject(i)
            val fields = mutableListOf<MobileFieldInput>()
            fun add(name: String, value: String) { if (value.isNotEmpty()) fields += MobileFieldInput(name, value) }
            add("username", o.optString("username", ""))
            add("password", o.optString("password", ""))
            add("url", o.optString("url", ""))
            add("totp_seed", o.optString("totp", ""))
            add(NOTES, o.optString("notes", ""))
            val extra = o.optJSONArray("extra_fields") ?: JSONArray()
            for (j in 0 until extra.length()) {
                val pair = extra.getJSONArray(j)
                val name = pair.getString(0).trim()
                if (name.isNotEmpty() && fields.none { it.name == name }) add(name, pair.getString(1))
            }
            MobileImportItem(
                kind = o.optString("template", "login").ifBlank { "login" },
                name = o.optString("title", "").ifBlank { null },
                fields = fields,
                favorite = false,
                tags = o.optJSONArray("tags").strings(),
            )
        }
        val counts = out.groupingBy { it.kind }.eachCount().map { (k, n) -> MobileImportKindCount(k, n.toUInt()) }
        val skippedCount = res.optInt("skipped", 0)
        return MobileImportPlan(
            source = res.optString("format", "import"),
            items = out,
            kindCounts = counts,
            skipped = if (skippedCount > 0) listOf(MobileImportSkip("Unsupported rows", skippedCount.toUInt())) else emptyList(),
        )
    }

    private fun plural(word: String): String = when {
        word.endsWith("s") -> word
        word.endsWith("y") && !word.endsWith("ey") -> word.dropLast(1) + "ies"
        else -> word + "s"
    }

    private fun JSONArray?.strings(): List<String> =
        if (this == null) emptyList() else (0 until length()).map { getString(it) }
}
