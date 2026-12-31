package com.anomaly.deadbolt.state

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import com.anomaly.deadbolt.core.MobileException
import com.anomaly.deadbolt.core.MobileFieldInput
import com.anomaly.deadbolt.core.MobileItemDetail
import com.anomaly.deadbolt.core.MobileItemSummary
import com.anomaly.deadbolt.core.MobileSession
import com.anomaly.deadbolt.core.MobileTagCount



/**
 * Everything the item list and the detail screen ask of the session. Owned by
 * [VaultController]; FFI calls run on [Dispatchers.IO], never on main.
 */
internal class VaultItemsOps(private val c: VaultController) {
    private var totpJob: Job? = null
    private val otp = VaultOtpOps(c)

    fun refreshItems() {
        c.scope.launch { refreshNow() }
    }
    suspend fun refreshNow() {
        val s = c.session ?: return
        val snapshot = c.current
        val vaultId = snapshot.selectedVaultId
        val words = ItemFieldRules.splitSearchTerms(snapshot.query)
        val filtered = words.isNotEmpty() || snapshot.selectedKind != null || snapshot.selectedTag != null
        val loaded = withContextIO {
            runCatching {
                val live = s.listItems(vaultId, words, snapshot.selectedKind, listOfNotNull(snapshot.selectedTag))
                val all = if (filtered) s.listItems(vaultId) else live
                LoadedItems(live = live, all = all, tags = s.listTags(vaultId), availableKinds = kindsOf(all))
            }
        }.getOrElse { error ->
            if (error is MobileException.Locked && c.session === s) c.lockInternal()
            return
        }
        if (c.session !== s) return
        c.update { state ->
            if (state.selectedVaultId != vaultId) state else state.copy(
                items = loaded.live,
                allLogins = loaded.all.filter { it.kind == "login" },
                tags = loaded.tags,
                availableKinds = loaded.availableKinds,
            )
        }
    }

    private class LoadedItems(
        val live: List<MobileItemSummary>,
        val all: List<MobileItemSummary>,
        val tags: List<MobileTagCount>,
        val availableKinds: List<String>,
    )

    private fun kindsOf(items: List<MobileItemSummary>): List<String> {
        val present = items.mapTo(LinkedHashSet()) { it.kind }
        val schemaOrder = c.itemSchemas().map { it.kind }.filter { it in present }
        return schemaOrder + present.filterNot { it in schemaOrder }.sorted()
    }

    fun setKindFilter(kind: String?) {
        val clean = kind?.trim()?.takeIf { it.isNotEmpty() }
        if (c.current.selectedKind == clean) return
        c.update { it.copy(selectedKind = clean) }
        refreshItems()
    }

    fun setTagFilter(tag: String?) {
        val clean = tag?.trim()?.takeIf { it.isNotEmpty() }
        if (c.current.selectedTag == clean) return
        c.update { it.copy(selectedTag = clean) }
        refreshItems()
    }
    fun clearFilters() {
        c.update { it.copy(selectedKind = null, selectedTag = null) }
        refreshItems()
    }

    fun toggleFavorite(item: MobileItemSummary) = c.launchAction {
        val s = c.session ?: return@launchAction
        val vault = item.vaultId.ifBlank { c.current.selectedVaultId }
        withContextIO { s.updateItem(vault, item.id, null, emptyList(), emptyList(), !item.favorite) }
        c.update { it.copy(message = if (item.favorite) "Removed from favorites" else "Added to favorites") }
        refreshNow()
    }

    fun openItem(itemId: String) {
        c.scope.launch {
            val s = c.session ?: return@launch
            val vault = c.current.selectedVaultId
            val detail = withContextIO { runCatching { s.getItem(vault, itemId) }.getOrNull() }
            if (c.session !== s) return@launch
            c.detailFlow.value = detail
            detail?.let { startTotpTicker(it) }
        }
    }

    /**
     * Reloads the open sheet from the core, so an edit made elsewhere (another
     * device's push, a favorite toggle) shows, and closes it once the item is
     * gone instead of leaving a stale copy on screen.
     */
    internal suspend fun refreshOpenDetail() {
        val open = c.detailFlow.value ?: return
        val s = c.session ?: return
        val loaded = withContextIO {
            runCatching { s.getItem(open.vaultId, open.id) }
        }
        if (c.session !== s) return
        if (c.detailFlow.value?.id != open.id) return
        val refreshed = loaded.getOrNull()
        if (refreshed == null) {
            // Gone elsewhere: close rather than show a copy that no longer exists.
            if (loaded.exceptionOrNull() is MobileException.NotFound) closeDetail()
            return
        }
        c.detailFlow.value = refreshed
        startTotpTicker(refreshed)
    }

    internal fun closeDetail() {
        totpJob?.cancel()
        totpJob = null
        c.totpFlow.value = null
        c.detailFlow.value = null
    }

    private fun startTotpTicker(detail: MobileItemDetail) {
        totpJob?.cancel()
        c.totpFlow.value = null
        if (!detail.hasTotp) return
        totpJob = c.scope.launch {
            while (isActive) {
                val s = c.session ?: break
                val code = runCatching {
                    withContextIO { s.itemTotp(detail.vaultId, detail.id) }
                }.getOrNull()
                if (code == null) {
                    c.totpFlow.value = null
                    delay(2000)
                } else {
                    c.totpFlow.value = code
                    delay(1000)
                }
            }
        }
    }

    fun createItem(
        kind: String,
        name: String?,
        fields: List<MobileFieldInput>,
        favorite: Boolean = false,
        tags: List<String> = emptyList(),
        onSaved: () -> Unit = {},
    ) = c.launchAction {
        val s = c.session ?: return@launchAction
        val vault = c.current.selectedVaultId
        withContextIO { s.createItem(vault, kind, name?.trim()?.ifBlank { null }, fields, favorite, tags) }
        // Only a write the core accepted closes the editor.
        onSaved()
        c.update { it.copy(message = "Saved") }
        refreshNow()
    }

    fun updateItem(
        itemId: String,
        name: String?,
        setFields: List<MobileFieldInput>,
        unsetFields: List<String>,
        favorite: Boolean? = null,
        addTags: List<String> = emptyList(),
        removeTags: List<String> = emptyList(),
        onSaved: () -> Unit = {},
    ) = c.launchAction {
        val s = c.session ?: return@launchAction
        val vault = c.current.selectedVaultId
        withContextIO {
            s.updateItem(
                vault, itemId, name?.trim()?.ifBlank { null },
                setFields, unsetFields, favorite, addTags, removeTags,
            )
        }
        onSaved()
        c.update { it.copy(message = "Saved") }
        refreshNow()
        if (c.detailFlow.value?.id == itemId) refreshOpenDetail()
    }

    fun deleteItem(itemId: String) = c.launchAction {
        val s = c.session ?: return@launchAction
        withContextIO { s.deleteItem(c.current.selectedVaultId, itemId) }
        if (c.detailFlow.value?.id == itemId) closeDetail()
        c.update { it.copy(message = "Deleted") }
        refreshNow()
    }

    fun saveItem(
        existing: MobileItemDetail?,
        kind: String,
        name: String,
        fields: Map<String, String>,
    ) = c.launchAction {
        val s = c.session ?: return@launchAction
        val vault = c.current.selectedVaultId
        val inputs = fields.entries.filter { it.value.isNotBlank() }.map { MobileFieldInput(it.key, it.value) }
        if (existing == null) {
            withContextIO { s.createItem(vault, kind, name.trim().ifBlank { null }, inputs, false, emptyList()) }
        } else {
            val kept = inputs.map { it.name }.toSet()
            val unset = existing.fields.map { it.name }.filterNot { it in kept }
            withContextIO { s.updateItem(vault, existing.id, name.trim().ifBlank { null }, inputs, unset) }
        }
        c.update { it.copy(message = "Saved") }
        refreshNow()
        refreshOpenDetail()
    }

    fun copyPrimaryField(item: MobileItemSummary) {
        c.scope.launch {
            val s = c.session ?: return@launch
            val detail = fetchDetail(s, item) ?: return@launch
            val name = c.itemSchemas().firstOrNull { it.kind == detail.kind }?.primaryField
            val field = if (name == null) {
                detail.fields.firstOrNull { it.value.isNotBlank() }
            } else {
                detail.fields.firstOrNull { it.name == name && it.value.isNotBlank() }
            }
            if (field == null) {
                val title = name?.let { ItemFieldRules.fieldTitle(it) } ?: "fields"
                c.update { it.copy(error = "No " + title) }
                return@launch
            }
            c.copySecret(field.value)
        }
    }

    fun copyField(item: MobileItemSummary, fieldName: String) {
        c.scope.launch {
            val s = c.session ?: return@launch
            val detail = fetchDetail(s, item) ?: return@launch
            val field = detail.fields.firstOrNull { it.name == fieldName && it.value.isNotBlank() }
            if (field == null) {
                c.update { it.copy(error = "No " + ItemFieldRules.fieldTitle(fieldName)) }
                return@launch
            }
            c.copySecret(field.value)
        }
    }

    fun copyTotpCode(item: MobileItemSummary) {
        c.scope.launch {
            val s = c.session ?: return@launch
            val vault = item.vaultId.ifBlank { c.current.selectedVaultId }
            val totp = withContextIO { runCatching { s.itemTotp(vault, item.id) }.getOrNull() }
            if (totp == null || totp.code.isBlank()) {
                c.update { it.copy(error = "No verification code") }
                return@launch
            }
            c.copySecret(totp.code)
        }
    }

    private suspend fun fetchDetail(s: MobileSession, item: MobileItemSummary): MobileItemDetail? =
        withContextIO {
            runCatching { s.getItem(item.vaultId.ifBlank { c.current.selectedVaultId }, item.id) }.getOrNull()
        }

    suspend fun generatePassword(length: Int = 24, symbols: Boolean = true): String? = withContextIO {
        runCatching { MobileSession.generatePassword(length, symbols) }.getOrNull()
    }

    suspend fun generatePassphrase(words: Int = 4): String? = withContextIO {
        runCatching { MobileSession.generatePassphrase(words) }.getOrNull()
    }

    fun parseOtpUri(raw: String): Result<ParsedOtpUi> = otp.parseOtpUri(raw)
    fun handleIncomingOtpUri(raw: String) = otp.handleIncomingOtpUri(raw)
    fun dismissPendingOtpLink() = otp.dismissPendingOtpLink()
    fun saveOtpToExistingLogin(itemId: String, uri: String) = otp.saveOtpToExistingLogin(itemId, uri)
    fun createLoginWithOtp(name: String, username: String, uri: String) = otp.createLoginWithOtp(name, username, uri)
    private suspend fun <T> withContextIO(block: suspend () -> T): T = withContext(Dispatchers.IO) { block() }
}
