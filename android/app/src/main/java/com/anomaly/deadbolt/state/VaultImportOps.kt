package com.anomaly.deadbolt.state

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import uniffi.deadbolt_mobile.MobileException
import uniffi.deadbolt_mobile.MobileImportItem
import uniffi.deadbolt_mobile.MobileImportPlan
import uniffi.deadbolt_mobile.MobileSession
import uniffi.deadbolt_mobile.mobileParseImport

/**
 * The import sheet: turn a file into a secret-free preview, then write it in
 * batches. The plan holds passwords and keys, so it lives only in this field
 * and is wiped on completion, [clearImport], and lock.
 */
internal class VaultImportOps(private val c: VaultController) {
    private var plan: MobileImportPlan? = null

    fun wipePlan() {
        plan = null
    }

    // The archive and the JSON inside it both hold passwords in the clear:
    // neither outlives this call, whatever happens.
    fun loadImportBytes(bytes: ByteArray) = c.launchAction {
        plan = null
        c.update { it.copy(importState = ImportUiState()) }
        var extracted: ByteArray? = null
        try {
            val s = c.session ?: return@launchAction
            extracted = withContext(Dispatchers.IO) { ImportArchive.extractBytes(bytes) }
            val loaded = withContext(Dispatchers.IO) { mobileParseImport(extracted) }
            val vaultId = c.current.selectedVaultId ?: ""
            val preview = withContext(Dispatchers.IO) {
                buildPreview(s, loaded, vaultId, skipDuplicates = true, targetVaultId = vaultId)
            }
            plan = loaded
            c.update {
                it.copy(importState = ImportUiState(phase = ImportPhase.Preview, preview = preview))
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Throwable) {
            plan = null
            c.update {
                it.copy(importState = ImportUiState(phase = ImportPhase.Failed, error = c.describeError(e)))
            }
        } finally {
            bytes.fill(0)
            extracted?.fill(0)
        }
    }

    fun setImportSkipDuplicates(skip: Boolean) {
        c.update { state ->
            val import = state.importState
            state.copy(importState = import.copy(preview = import.preview?.copy(skipDuplicates = skip)))
        }
    }

    fun setImportTargetVault(vaultId: String) = c.launchAction {
        val s = c.session ?: return@launchAction
        val current = plan ?: return@launchAction
        val duplicates = withContext(Dispatchers.IO) { countDuplicates(s, vaultId, current.items) }
        c.update { state ->
            val import = state.importState
            state.copy(
                importState = import.copy(
                    preview = import.preview?.copy(targetVaultId = vaultId, duplicateCount = duplicates),
                ),
            )
        }
    }

    fun runImport() = c.launchAction {
        val s = c.session ?: return@launchAction
        val current = plan ?: return@launchAction
        val preview = c.current.importState.preview ?: return@launchAction
        val vaultId = preview.targetVaultId.ifBlank { c.current.selectedVaultId ?: "" }
        val vaultName = c.current.vaults.firstOrNull { it.id == vaultId }?.name.orEmpty()
        val total = current.items.size
        c.update {
            it.copy(importState = it.importState.copy(phase = ImportPhase.Running, progress = ImportProgressUi(0, total)))
        }
        val result = try {
            withContext(Dispatchers.IO) {
                val index = ImportDuplicateIndex.fromVault(s.listAutofillIdentities(), liveItems(s, vaultId))
                var imported = 0
                var skipped = 0
                var failed = 0
                var firstError: String? = null
                var done = 0
                while (done < total) {
                    val end = minOf(done + BATCH_SIZE, total)
                    for (i in done until end) {
                        val item = current.items[i]
                        if (preview.skipDuplicates && index.contains(item)) {
                            skipped += 1
                            continue
                        }
                        try {
                            importItem(s, vaultId, item, relax = false)
                            imported += 1
                        } catch (e: MobileException.Locked) {
                            throw e
                        } catch (e: MobileException.InvalidInput) {
                            if (item.passkey == null) {
                                try {
                                    importItem(s, vaultId, item, relax = true)
                                    imported += 1
                                } catch (second: Throwable) {
                                    failed += 1
                                    firstError = firstError ?: c.describeError(second)
                                }
                            } else {
                                failed += 1
                                firstError = firstError ?: c.describeError(e)
                            }
                        } catch (e: Throwable) {
                            failed += 1
                            firstError = firstError ?: c.describeError(e)
                        }
                    }
                    done = end
                    val progress = ImportProgressUi(done, total)
                    withContext(Dispatchers.Main) {
                        if (c.session === s) {
                            c.update { it.copy(importState = it.importState.copy(progress = progress)) }
                        }
                    }
                }
                ImportResultUi(
                    source = current.source,
                    vaultName = vaultName,
                    imported = imported,
                    skippedDuplicates = skipped,
                    failed = failed,
                    firstError = firstError,
                )
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Throwable) {
            // A lock during the run already cleared the sheet; its state is gone.
            if (c.session !== s) return@launchAction
            plan = null
            c.update {
                it.copy(importState = ImportUiState(phase = ImportPhase.Failed, error = c.describeError(e)))
            }
            return@launchAction
        }
        if (c.session !== s) return@launchAction
        plan = null
        c.update {
            it.copy(importState = ImportUiState(phase = ImportPhase.Done, result = result))
        }
        c.refreshVaultsNow(s)
        c.itemsOps.refreshNow()
        c.repackAutofillVaults()
    }

    fun clearImport() {
        plan = null
        c.update { it.copy(importState = ImportUiState()) }
    }

    private suspend fun importItem(s: MobileSession, vaultId: String, item: MobileImportItem, relax: Boolean) {
        val passkey = item.passkey
        if (passkey != null) {
            s.importPasskey(
                vaultId, passkey.rpId, passkey.userName, passkey.userHandle,
                passkey.credentialId, passkey.privateKeyPkcs8, passkey.displayName, passkey.title,
            )
        } else {
            val fields = if (relax) relaxImportFields(item.fields) else item.fields
            s.createItem(vaultId, item.kind, item.name, fields, item.favorite, item.tags)
        }
    }

    private fun buildPreview(
        s: MobileSession,
        loaded: MobileImportPlan,
        vaultId: String,
        skipDuplicates: Boolean,
        targetVaultId: String,
    ): ImportPreviewUi {
        val schemas = c.itemSchemas().associateBy { it.kind }
        return ImportPreviewUi(
            source = loaded.source,
            totalItems = loaded.items.size,
            duplicateCount = countDuplicates(s, vaultId, loaded.items),
            kindCounts = loaded.kindCounts.map { count ->
                ImportCountRow(label = schemas[count.kind]?.plural ?: count.kind, key = count.kind, count = count.count.toInt())
            },
            skipped = loaded.skipped.map { it.reason to it.count.toInt() },
            skipDuplicates = skipDuplicates,
            targetVaultId = targetVaultId,
        )
    }

    private fun countDuplicates(s: MobileSession, vaultId: String, items: List<MobileImportItem>): Int {
        val index = ImportDuplicateIndex.fromVault(s.listAutofillIdentities(), liveItems(s, vaultId))
        return items.count { index.contains(it) }
    }

    private fun liveItems(s: MobileSession, vaultId: String) =
        s.listItems(vaultId, emptyList(), null, emptyList(), false, false)

    private companion object {
        const val BATCH_SIZE = 20
    }
}
