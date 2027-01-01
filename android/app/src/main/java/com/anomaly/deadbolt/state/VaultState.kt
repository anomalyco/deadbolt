package com.anomaly.deadbolt.state

import com.anomaly.deadbolt.core.MobileItemSummary
import com.anomaly.deadbolt.core.MobileTagCount
import com.anomaly.deadbolt.core.MobileVaultInfo
import com.anomaly.deadbolt.crypto.BiometricKeyStore

enum class Phase { Starting, Onboarding, Locked, Unlocked }

data class VaultUiState(
    val phase: Phase = Phase.Starting,
    val busy: Boolean = false,
    val error: String? = null,
    val message: String? = null,
    val initialized: Boolean = false,
    /** The old Deadbolt app's store is here (the app kept its id, so its files dir). */
    val legacyStore: Boolean = false,
    val vaults: List<MobileVaultInfo> = emptyList(),
    val selectedVaultId: String? = null,
    val items: List<MobileItemSummary> = emptyList(),
    /** Every login in the selected vault, whatever the filters hide. */
    val allLogins: List<MobileItemSummary> = emptyList(),
    val query: String = "",
    val biometricEnrolled: Boolean = false,
    val biometricAvailability: BiometricKeyStore.Availability = BiometricKeyStore.Availability.NoHardware,
    val deviceName: String = "",
    val tags: List<MobileTagCount> = emptyList(),
    /** Kinds present in the unfiltered items, in schema order. */
    val availableKinds: List<String> = emptyList(),
    val selectedKind: String? = null,
    val selectedTag: String? = null,
    val importState: ImportUiState = ImportUiState(),
    val pendingOtpLink: ParsedOtpUi? = null,
    val otpSuggestions: List<MobileItemSummary> = emptyList(),
    /** A blood-p2p sync round is running for the selected vault. */
    val syncing: Boolean = false,
    /** The last sync's outcome, as the core words it. */
    val syncStatus: String? = null,
    /** Hosting a pairing for the selected vault; [PairingUi.code] once the relay has it. */
    val pairing: PairingUi? = null,
    /** Bumped when the app is backgrounded so revealed secrets hide again. */
    val secretsHideTick: Long = 0L,
) {
    val selectedVault: MobileVaultInfo?
        get() = vaults.firstOrNull { it.id == selectedVaultId }
            ?: vaults.firstOrNull { it.isDefault }
            ?: vaults.firstOrNull()

    /** AutoFill opens the vaults with biometrics, so it works once they're enrolled. */
    val autofillReady: Boolean get() = biometricEnrolled && vaults.isNotEmpty()
}

/** "Add a device": the pairing code the other device pastes, while this one waits for it. */
data class PairingUi(val vaultName: String, val code: String? = null)
