package com.anomaly.deadbolt.state

import androidx.fragment.app.FragmentActivity
import com.anomaly.deadbolt.crypto.BiometricKeyStore
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import uniffi.deadbolt_mobile.MobileApprovalChoice
import uniffi.deadbolt_mobile.MobileException
import uniffi.deadbolt_mobile.MobilePendingApproval

/** Cross-device approvals: the chosen target for a fuzzy request, and deciding it. */
internal class VaultApprovalOps(private val c: VaultController) {
    private var targets: Map<String, MobileApprovalChoice> = emptyMap()

    fun reset() {
        targets = emptyMap()
    }

    fun select(reqId: String, choice: MobileApprovalChoice) {
        targets = targets + (reqId to choice)
    }

    fun selected(reqId: String): MobileApprovalChoice? = targets[reqId]

    fun decide(
        activity: FragmentActivity,
        approval: MobilePendingApproval,
        allow: Boolean,
        allowSession: Boolean,
    ) {
        c.scope.launch {
            val s = c.session ?: return@launch
            c.update { it.copy(busy = true, error = null) }
            try {
                if (allow) {
                    withContext(Dispatchers.Main) {
                        c.biometrics.authenticateForApproval(
                            activity,
                            if (allowSession) "Allow for 15 minutes" else "Allow once",
                            "Verify it is you to approve this cross-device request",
                        )
                    }
                }
                val chosen = if (approval.isFuzzy) listOfNotNull(selected(approval.reqId)) else emptyList()
                withContext(Dispatchers.IO) {
                    s.decideApproval(approval.reqId, allow, allowSession && allow, chosen, allow, 0uL)
                }
                targets = targets - approval.reqId
                c.update {
                    it.copy(
                        approvals = it.approvals.filterNot { a -> a.reqId == approval.reqId },
                        message = if (allow) "Approved" else "Denied",
                    )
                }
                c.syncOps.updateServiceNotification()
            } catch (e: BiometricKeyStore.Cancelled) {
                // User dismissed the biometric prompt: leave the request pending.
            } catch (e: MobileException.Conflict) {
                val approvals = withContext(Dispatchers.IO) {
                    runCatching { s.pendingApprovals(0uL) }.getOrDefault(emptyList())
                }
                if (c.session !== s) return@launch
                val problem = "This request changed since it was shown."
                c.update { it.copy(approvals = approvals, approvalsError = problem, error = problem) }
            } catch (e: Throwable) {
                c.reportError(e, s)
            } finally {
                c.update { it.copy(busy = false) }
            }
        }
    }
}
