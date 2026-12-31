package com.anomaly.deadbolt.core

import org.json.JSONArray
import org.json.JSONObject

/**
 * Maps the app's kind + named fields onto the engine item: a title, the fixed
 * `username` / `password` / `url` / `notes` slots, and every other field
 * by name. Kinds and field names are the core's template ids.
 */
internal object ItemMapping {
    const val NOTES = "notes"
    private val SLOTS = mapOf("username" to "username", "password" to "password_val", "url" to "url", NOTES to "notes")
    private val TOTP_FIELDS = setOf("totp_seed", "otp")

    @Volatile private var schemaCache: Map<String, MobileItemSchema>? = null

    private fun schema(kind: String): MobileItemSchema? {
        val cached = schemaCache ?: MobileSession.itemSchemas().associateBy { it.kind }.also { schemaCache = it }
        return cached[kind]
    }

    fun engineFields(kind: String, name: String?, values: Map<String, String>): MutableMap<String, Any?> {
        val req = mutableMapOf<String, Any?>()
        val title = name?.trim()?.ifBlank { null }
            ?: values[schema(kind)?.primaryField ?: ""]?.trim()?.ifBlank { null }
            ?: values.values.firstOrNull { it.isNotBlank() }?.trim()?.lineSequence()?.first()?.take(64)
            ?: schema(kind)?.singular
            ?: "Untitled"
        req["template"] = kind
        req["title"] = title
        for ((field, slot) in SLOTS) req[slot] = values[field] ?: ""
        val extras = JSONArray()
        for ((k, v) in values) {
            if (k in SLOTS || v.isEmpty()) continue
            extras.put(JSONObject().put("name", k).put("value", v))
        }
        req["fields"] = extras
        return req
    }

    fun summaries(vaultId: String, items: JSONArray): List<MobileItemSummary> = (0 until items.length()).map { i ->
        val o = items.getJSONObject(i)
        val names = o.optJSONArray("field_names").strings()
        val url = o.optString("url", "")
        val username = o.optString("username", "")
        MobileItemSummary(
            id = o.getString("id"),
            vaultId = vaultId,
            kind = o.optString("template", "login").ifBlank { "login" },
            label = o.getString("title"),
            detail = username.ifBlank { null } ?: url.ifBlank { null },
            urls = listOf(url).filter { it.isNotBlank() },
            favorite = o.optBoolean("favorite", false),
            tags = o.optJSONArray("tags").strings(),
            hasTotp = names.any { it in TOTP_FIELDS },
            hasPassword = o.optBoolean("has_password", true),
            updatedAt = o.optLong("updated_at", 0),
        )
    }

    fun detail(vaultId: String, o: JSONObject): MobileItemDetail {
        val kind = o.optString("template", "login").ifBlank { "login" }
        val spec = schema(kind)
        fun kindOf(name: String): String {
            spec?.fields?.firstOrNull { it.name == name }?.let { return it.kind }
            return when (name) {
                "password" -> "secret"
                "url" -> "url"
                NOTES -> "note"
                in TOTP_FIELDS -> "otp"
                else -> "text"
            }
        }
        val fields = mutableListOf<MobileField>()
        for (slot in listOf("username", "password", "url")) {
            val v = o.optString(slot, "")
            if (v.isNotEmpty()) fields += MobileField(slot, kindOf(slot), v)
        }
        val extras = o.optJSONArray("fields") ?: JSONArray()
        for (i in 0 until extras.length()) {
            val f = extras.getJSONObject(i)
            val name = f.getString("name")
            fields += MobileField(name, kindOf(name), f.getString("value"))
        }
        val notes = o.optString("notes", "")
        if (notes.isNotEmpty()) fields += MobileField(NOTES, "note", notes)
        val title = o.getString("title")
        val username = o.optString("username", "")
        return MobileItemDetail(
            id = o.getString("id"),
            vaultId = vaultId,
            kind = kind,
            name = title,
            label = title,
            detail = username.ifBlank { null } ?: o.optString("url", "").ifBlank { null },
            fields = fields,
            favorite = o.optBoolean("favorite", false),
            tags = o.optJSONArray("tags").strings(),
            hasTotp = fields.any { it.kind == "otp" && it.value.isNotBlank() },
            updatedAt = o.optLong("updated_at", 0),
        )
    }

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
