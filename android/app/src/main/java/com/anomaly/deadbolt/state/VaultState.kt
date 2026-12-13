package com.anomaly.deadbolt.state

import com.anomaly.deadbolt.crypto.BiometricKeyStore
import uniffi.deadbolt_mobile.MobileDeviceInfo
import uniffi.deadbolt_mobile.MobileItemSummary
import uniffi.deadbolt_mobile.MobileNetworkStatus
import uniffi.deadbolt_mobile.MobilePendingApproval
import uniffi.deadbolt_mobile.MobilePendingJoinInfo
import uniffi.deadbolt_mobile.MobileTagCount
import uniffi.deadbolt_mobile.MobileVaultInfo

enum class Phase { Starting, Onboarding, Locked, Unlocked }

/** Add device: the code to show until `expiresUnix`, then who joined, or why none did. */
data class PairingUi(
    val vaultId: String,
    val code: String? = null,
    val expiresUnix: ULong = 0uL,
    val joined: MobileDeviceInfo? = null,
    val problem: String? = null,
)

/** Leave vault… or Delete vault… for `vault`; `unreachable` once no member took the removal. */
data class LeaveUi(
    val vault: MobileVaultInfo,
    val busy: Boolean = false,
    val unreachable: Boolean = false,
    val problem: String? = null,
) {
    val deleting: Boolean get() = vault.isMember && vault.members <= 1u
}

data class VaultUiState(
    val phase: Phase = Phase.Starting,
    val busy: Boolean = false,
    val error: String? = null,
    val message: String? = null,
    val initialized: Boolean = false,
    val vaults: List<MobileVaultInfo> = emptyList(),
    val selectedVaultId: String? = null,
    val items: List<MobileItemSummary> = emptyList(),
    /** Every live login in the selected vault, whatever the filters hide. */
    val allLogins: List<MobileItemSummary> = emptyList(),
    val devices: List<MobileDeviceInfo> = emptyList(),
    val query: String = "",
    val network: MobileNetworkStatus? = null,
    val networkBusy: Boolean = false,
    val stayReachable: Boolean = false,
    val approvals: List<MobilePendingApproval> = emptyList(),
    val biometricEnrolled: Boolean = false,
    val biometricAvailability: BiometricKeyStore.Availability = BiometricKeyStore.Availability.NoHardware,
    val deviceName: String = "",
    val syncing: Boolean = false,
    // This device's store and passphrase are set up (an earlier Join or Create got that far).
    val deviceInitialized: Boolean = false,
    // First run's join: the vault that arrived and waits for this device's passphrase.
    val pendingJoin: MobilePendingJoinInfo? = null,
    val tags: List<MobileTagCount> = emptyList(),
    /** Kinds present in the unfiltered live items, in schema order. */
    val availableKinds: List<String> = emptyList(),
    val selectedKind: String? = null,
    val selectedTag: String? = null,
    val deletedCount: Int = 0,
    val deletedItems: List<MobileItemSummary> = emptyList(),
    val syncStatus: SyncStatusUi = SyncStatusUi(),
    val approvalsError: String? = null,
    val importState: ImportUiState = ImportUiState(),
    val pendingOtpLink: ParsedOtpUi? = null,
    val otpSuggestions: List<MobileItemSummary> = emptyList(),
    val pendingJoinUri: String? = null,
    val autofillAvailable: Boolean = false,
    val autofillVaultCount: Int = 0,
    /** Bumped when the app is backgrounded so revealed secrets hide again. */
    val secretsHideTick: Long = 0L,
) {
    val selectedVault: MobileVaultInfo?
        get() = vaults.firstOrNull { it.id == selectedVaultId }
            ?: vaults.firstOrNull { it.isDefault }
            ?: vaults.firstOrNull()

    val networkOnline: Boolean get() = network?.running == true
}
