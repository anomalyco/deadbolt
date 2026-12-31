package com.anomaly.deadbolt.state

import androidx.fragment.app.FragmentActivity
import com.anomaly.deadbolt.crypto.BiometricKeyStore
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/**
 * Biometric unlock: the device passphrase, sealed under a biometric-bound
 * Android Keystore key. Unwrapping it needs a fresh BiometricPrompt; both the
 * app and AutoFill then open the vaults with it as with a typed passphrase.
 */
internal class VaultBiometricOps(private val c: VaultController) {

    fun enroll(activity: FragmentActivity) = c.launchAction {
        val s = c.session ?: return@launchAction
        if (withContext(Dispatchers.IO) { c.biometrics.availability() } != BiometricKeyStore.Availability.Ready) {
            throw BiometricKeyStore.Unavailable(
                "No enrolled fingerprint or face on this device. Add biometrics in Android settings, or keep using your passphrase."
            )
        }
        val secret = s.passphraseBytes()
        try {
            val cipher = withContext(Dispatchers.IO) { c.biometrics.newEncryptCipher() }
            val authed = withContext(Dispatchers.Main) {
                c.biometrics.authenticateCrypto(
                    activity, cipher, "Enable biometric unlock",
                    "Seal this device's passphrase with Android Keystore",
                )
            }
            val ciphertext = authed.doFinal(secret)
            val availability = withContext(Dispatchers.IO) {
                c.biometrics.saveWrappedKey(authed, ciphertext)
                c.biometrics.availability()
            }
            c.update {
                it.copy(biometricEnrolled = true, biometricAvailability = availability, message = "Biometric unlock enabled")
            }
        } finally {
            secret.fill(0)
        }
    }

    fun disable() = c.launchAction {
        withContext(Dispatchers.IO) { c.biometrics.clear() }
        c.update { it.copy(biometricEnrolled = false, message = "Biometric unlock disabled") }
    }

    /** One BiometricPrompt, then the passphrase; a key the OS invalidated is cleared. */
    suspend fun unwrapPassphrase(activity: FragmentActivity, title: String, subtitle: String): String =
        c.biometrics.unwrapPassphrase(activity, title, subtitle) {
            c.update { it.copy(biometricEnrolled = false) }
        }
}
