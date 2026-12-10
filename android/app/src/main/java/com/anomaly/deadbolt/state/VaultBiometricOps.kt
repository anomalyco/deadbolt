package com.anomaly.deadbolt.state

import androidx.fragment.app.FragmentActivity
import com.anomaly.deadbolt.crypto.BiometricKeyStore
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/** Enrolling and removing this device's biometric unlock key. */
internal class VaultBiometricOps(private val c: VaultController) {

    fun enroll(activity: FragmentActivity) = c.launchAction {
        val s = c.session ?: return@launchAction
        if (withContext(Dispatchers.IO) { c.biometrics.availability() } != BiometricKeyStore.Availability.Ready) {
            throw BiometricKeyStore.Unavailable(
                "No enrolled fingerprint or face on this device. Add biometrics in Android settings, or keep using your passphrase."
            )
        }
        val enrollment = withContext(Dispatchers.IO) { s.enrollBiometric(BiometricKeyStore.TOKEN) }
        try {
            val cipher = withContext(Dispatchers.IO) { c.biometrics.newEncryptCipher() }
            val authed = withContext(Dispatchers.Main) {
                c.biometrics.authenticateCrypto(
                    activity, cipher, "Enable biometric unlock",
                    "Encrypt this device's vault key with Android Keystore",
                )
            }
            val ciphertext = authed.doFinal(enrollment.wrappingKey)
            val availability = withContext(Dispatchers.IO) {
                c.biometrics.saveWrappedKey(authed, ciphertext)
                s.commitBiometric(enrollment.slotId)
                c.biometrics.availability()
            }
            c.update {
                it.copy(biometricEnrolled = true, biometricAvailability = availability, message = "Biometric unlock enabled")
            }
        } catch (e: Throwable) {
            runCatching { withContext(Dispatchers.IO) { s.rollbackBiometric(enrollment.slotId) } }
            throw e
        } finally {
            enrollment.wrappingKey.fill(0)
        }
    }

    fun disable() = c.launchAction {
        val s = c.session ?: return@launchAction
        withContext(Dispatchers.IO) {
            s.clearBiometric()
            c.biometrics.clear()
            // AutoFill is gated by biometrics: without them nothing may stay sealed.
            c.autofillKeyStore.clearAll()
        }
        c.update {
            it.copy(
                biometricEnrolled = false,
                autofillAvailable = false,
                autofillVaultCount = 0,
                message = "Biometric unlock disabled",
            )
        }
    }
}
