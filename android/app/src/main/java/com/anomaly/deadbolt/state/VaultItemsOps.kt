package com.anomaly.deadbolt.state

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import uniffi.deadbolt_mobile.MobileException
import uniffi.deadbolt_mobile.MobileFieldInput
import uniffi.deadbolt_mobile.MobileItemDetail
import uniffi.deadbolt_mobile.MobileItemSummary
import uniffi.deadbolt_mobile.MobileSession
import uniffi.deadbolt_mobile.MobileTagCount
import uniffi.deadbolt_mobile.mobileGeneratePassphrase
import uniffi.deadbolt_mobile.mobileGeneratePassword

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
                val live = s.listItems(
                    vaultId, words, snapshot.selectedKind,
                    listOfNotNull(snapshot.selectedTag), false, false,
                )
                val all = if (filtered) s.listItems(vaultId, emptyList(), null, emptyList(), false, false) else live
                LoadedItems(
                    live = live,
                    all = all,
                    tags = s.listTags(vaultId),
                    deletedCount = s.listItems(vaultId, emptyList(), null, emptyList(), false, true).size,
                    availableKinds = kindsOf(all),
                )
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
                deletedCount = loaded.deletedCount,
            )
        }
    }

    private class LoadedItems(
        val live: List<MobileItemSummary>,
        val all: List<MobileItemSummary>,
        val tags: List<MobileTagCount>,
        val deletedCount: Int,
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
        withContextIO {
            s.updateItem(vault, item.id, null, emptyList(), emptyList(), !item.favorite, emptyList(), emptyList())
        }
        c.update { it.copy(message = if (item.favorite) "Removed from favorites" else "Added to favorites") }
        refreshNow()
        c.backgroundPush()
    }

    fun loadDeletedItems() = c.launchAction { refreshDeleted() }
    internal suspend fun refreshDeleted() {
        val s = c.session ?: return
        val vaultId = c.current.selectedVaultId
        val deleted = withContextIO {
            runCatching { s.listItems(vaultId, emptyList(), null, emptyList(), false, true) }
        }.getOrElse { error ->
            if (error is MobileException.Locked && c.session === s) c.lockInternal()
            return
        }
        if (c.session !== s) return
        val sorted = deleted.sortedByDescending { it.deletedAt ?: 0uL }
        c.update {
            if (it.selectedVaultId != vaultId) it else it.copy(deletedItems = sorted, deletedCount = sorted.size)
        }
    }
    fun openItem(itemId: String, deleted: Boolean = false) {
        c.scope.launch {
            val s = c.session ?: return@launch
            val vault = c.current.selectedVaultId
            val detail = withContextIO { runCatching { s.getItem(vault, itemId, deleted) }.getOrNull() }
            if (c.session !== s) return@launch
            c.detailFlow.value = detail
            detail?.let { startTotpTicker(it) }
        }
    }

    fun openDeletedItem(itemId: String) = openItem(itemId, deleted = true)

    /**
     * Reloads the open sheet from Rust, so an edit made elsewhere (another
     * device's push, a favorite toggle) shows, and closes it once the item is
     * gone instead of leaving a stale copy on screen.
     */
    internal suspend fun refreshOpenDetail() {
        val open = c.detailFlow.value ?: return
        val s = c.session ?: return
        val loaded = withContextIO {
            runCatching { s.getItem(open.vaultId, open.id, false) }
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
                    withContextIO { s.itemTotp(detail.vaultId, detail.id, 0uL) }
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

    fun restoreItem(itemId: String) = c.launchAction {
        val s = c.session ?: return@launchAction
        withContextIO { s.restoreItem(c.current.selectedVaultId, itemId) }
        c.update { it.copy(message = "Restored") }
        refreshNow()
        refreshDeleted()
        c.backgroundPush()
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
        // Only a write Rust accepted closes the editor.
        onSaved()
        c.update { it.copy(message = "Saved") }
        refreshNow()
        c.backgroundPush()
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
        c.backgroundPush()
    }

    fun deleteItem(itemId: String) = c.launchAction {
        val s = c.session ?: return@launchAction
        withContextIO { s.deleteItem(c.current.selectedVaultId, itemId) }
        if (c.detailFlow.value?.id == itemId) closeDetail()
        c.update { it.copy(message = "Moved to Recently Deleted") }
        refreshNow()
        refreshDeleted()
        c.backgroundPush()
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
            withContextIO {
                s.updateItem(vault, existing.id, name.trim().ifBlank { null }, inputs, unset, null, emptyList(), emptyList())
            }
        }
        c.update { it.copy(message = "Saved") }
        refreshNow()
        refreshOpenDetail()
        c.backgroundPush()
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
            val totp = withContextIO { runCatching { s.itemTotp(vault, item.id, 0uL) }.getOrNull() }
            if (totp == null || totp.code.isBlank()) {
                c.update { it.copy(error = "No verification code") }
                return@launch
            }
            c.copySecret(totp.code)
        }
    }

    private suspend fun fetchDetail(s: MobileSession, item: MobileItemSummary): MobileItemDetail? =
        withContextIO {
            runCatching { s.getItem(item.vaultId.ifBlank { c.current.selectedVaultId }, item.id, false) }.getOrNull()
        }

    suspend fun generatePassword(length: UInt): String? = withContextIO {
        runCatching { mobileGeneratePassword(length, true, null) }.getOrNull()
    }

    suspend fun generatePassword(length: Int = 24, symbols: Boolean = true, url: String? = null): String? =
        withContextIO {
            runCatching { mobileGeneratePassword(length.coerceIn(4, 128).toUInt(), symbols, url) }.getOrNull()
        }

    // Rust's otp.rs accepts 2 to 12 words; clamp here so a caller can't ask
    // for a phrase the generator will refuse.
    suspend fun generatePassphrase(words: Int = 4): String? = withContextIO {
        runCatching { mobileGeneratePassphrase(words.coerceIn(2, 12).toUInt()) }.getOrNull()
    }

    fun parseOtpUri(raw: String): Result<ParsedOtpUi> = otp.parseOtpUri(raw)
    fun handleIncomingOtpUri(raw: String) = otp.handleIncomingOtpUri(raw)
    fun dismissPendingOtpLink() = otp.dismissPendingOtpLink()
    fun saveOtpToExistingLogin(itemId: String, uri: String) = otp.saveOtpToExistingLogin(itemId, uri)
    fun createLoginWithOtp(name: String, username: String, uri: String) = otp.createLoginWithOtp(name, username, uri)
    private suspend fun <T> withContextIO(block: suspend () -> T): T = withContext(Dispatchers.IO) { block() }
}
