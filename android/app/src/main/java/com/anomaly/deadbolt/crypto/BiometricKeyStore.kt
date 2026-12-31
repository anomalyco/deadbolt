package com.anomaly.deadbolt.crypto

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.security.keystore.UserNotAuthenticatedException
import android.util.Base64
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import kotlinx.coroutines.suspendCancellableCoroutine
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException

/**
 * Android Keystore AES-256-GCM wrapping of the device passphrase.
 *
 * The key lives in AndroidKeyStore with setUserAuthenticationRequired(true)
 * (per-use authentication: AUTH_BIOMETRIC_STRONG on API 30+, validity -1 on
 * API 26-29), so every encrypt/decrypt needs a fresh BiometricPrompt
 * CryptoObject. The IV + ciphertext of the passphrase is kept in private
 * SharedPreferences. If the biometric set changes the keystore invalidates the
 * key, and the app falls back to the passphrase.
 */
class BiometricKeyStore(private val context: Context) {

    enum class Availability { Ready, NoHardware, NoneEnrolled }

    class Cancelled : Exception("Biometric prompt cancelled")

    class Unavailable(message: String) : Exception(message)

    data class WrappedKey(val iv: ByteArray, val ciphertext: ByteArray)

    private val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    fun availability(): Availability {
        val manager = BiometricManager.from(context)
        return when (manager.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG)) {
            BiometricManager.BIOMETRIC_SUCCESS -> Availability.Ready
            BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED -> Availability.NoneEnrolled
            else -> Availability.NoHardware
        }
    }

    fun isEnrolled(): Boolean = readWrappedKey() != null && hasKey()

    fun hasKey(): Boolean = runCatching {
        keyStore().containsAlias(KEY_ALIAS)
    }.getOrDefault(false)

    fun readWrappedKey(): WrappedKey? {
        val iv = prefs.getString(KEY_IV, null) ?: return null
        val ct = prefs.getString(KEY_CT, null) ?: return null
        return runCatching {
            WrappedKey(Base64.decode(iv, Base64.NO_WRAP), Base64.decode(ct, Base64.NO_WRAP))
        }.getOrNull()
    }

    fun newEncryptCipher(): Cipher {
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, getOrCreateKey())
        return cipher
    }

    fun newDecryptCipher(iv: ByteArray): Cipher {
        val key = existingKey() ?: throw Unavailable("Biometric key missing; unlock with your passphrase")
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, iv))
        return cipher
    }

    fun saveWrappedKey(cipher: Cipher, ciphertext: ByteArray) {
        prefs.edit()
            .putString(KEY_IV, Base64.encodeToString(cipher.iv, Base64.NO_WRAP))
            .putString(KEY_CT, Base64.encodeToString(ciphertext, Base64.NO_WRAP))
            .apply()
    }

    fun clear() {
        prefs.edit().clear().apply()
        runCatching {
            keyStore().apply { if (containsAlias(KEY_ALIAS)) deleteEntry(KEY_ALIAS) }
        }
    }

    /** True when the failure means the biometric key can never be used again. */
    fun isKeyInvalid(ex: Throwable): Boolean =
        ex is KeyPermanentlyInvalidatedException || ex is UserNotAuthenticatedException

    suspend fun authenticateCrypto(
        activity: FragmentActivity,
        cipher: Cipher,
        title: String,
        subtitle: String,
    ): Cipher = suspendCancellableCoroutine { cont ->
        val prompt = BiometricPrompt(
            activity,
            ContextCompat.getMainExecutor(activity),
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    val authenticated = result.cryptoObject?.cipher
                    if (authenticated != null) {
                        if (cont.isActive) cont.resume(authenticated)
                    } else if (cont.isActive) {
                        cont.resumeWithException(Unavailable("Biometric authentication returned no cipher"))
                    }
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    if (!cont.isActive) return
                    cont.resumeWithException(mapError(errorCode, errString.toString()))
                }

                override fun onAuthenticationFailed() {
                    // Wrong finger/face: the prompt stays up; don't settle.
                }
            },
        )
        prompt.authenticate(promptInfo(title, subtitle), BiometricPrompt.CryptoObject(cipher))
    }

    /**
     * Prompts once and returns the sealed passphrase. A key the OS invalidated
     * (biometrics changed) is cleared and [onReset] runs.
     */
    suspend fun unwrapPassphrase(
        activity: FragmentActivity,
        title: String,
        subtitle: String,
        onReset: () -> Unit = {},
    ): String {
        val wrapped = readWrappedKey() ?: throw Unavailable("Biometric unlock is not set up. Use your passphrase.")
        val cipher = try {
            newDecryptCipher(wrapped.iv)
        } catch (e: Exception) {
            if (isKeyInvalid(e)) {
                clear()
                onReset()
                throw Unavailable("Biometric unlock was reset. Unlock with your passphrase.")
            }
            throw e
        }
        val authed = authenticateCrypto(activity, cipher, title, subtitle)
        val plain = try {
            authed.doFinal(wrapped.ciphertext)
        } catch (e: Exception) {
            clear()
            onReset()
            throw Unavailable("Biometric unlock was reset. Unlock with your passphrase.")
        }
        return try { String(plain, Charsets.UTF_8) } finally { plain.fill(0) }
    }

    private fun mapError(errorCode: Int, message: String): Exception = when (errorCode) {
        BiometricPrompt.ERROR_NEGATIVE_BUTTON,
        BiometricPrompt.ERROR_USER_CANCELED,
        BiometricPrompt.ERROR_CANCELED,
        -> Cancelled()
        BiometricPrompt.ERROR_LOCKOUT,
        BiometricPrompt.ERROR_LOCKOUT_PERMANENT,
        -> Unavailable("Biometrics are temporarily locked. Unlock with your passphrase.")
        BiometricPrompt.ERROR_NO_BIOMETRICS -> Unavailable("No biometrics enrolled on this device")
        BiometricPrompt.ERROR_HW_NOT_PRESENT,
        BiometricPrompt.ERROR_HW_UNAVAILABLE,
        -> Unavailable("Biometric hardware unavailable")
        else -> Unavailable(message.ifBlank { "Biometric authentication failed" })
    }

    private fun promptInfo(title: String, subtitle: String): BiometricPrompt.PromptInfo =
        BiometricPrompt.PromptInfo.Builder()
            .setTitle(title)
            .setSubtitle(subtitle)
            .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
            .setNegativeButtonText("Cancel")
            .setConfirmationRequired(true)
            .build()

    private fun keyStore(): KeyStore =
        KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }

    private fun existingKey(): SecretKey? = runCatching {
        val store = keyStore()
        if (!store.containsAlias(KEY_ALIAS)) null
        else store.getKey(KEY_ALIAS, null) as? SecretKey
    }.getOrNull()

    private fun getOrCreateKey(): SecretKey {
        existingKey()?.let { return it }
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        val builder = KeyGenParameterSpec.Builder(
            KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setUserAuthenticationRequired(true)
            .setInvalidatedByBiometricEnrollment(true)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            builder.setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
        } else {
            @Suppress("DEPRECATION")
            builder.setUserAuthenticationValidityDurationSeconds(-1)
        }
        generator.init(builder.build())
        return generator.generateKey()
    }

    companion object {
        const val KEY_ALIAS = "deadbolt_biometric_wrap"
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val TRANSFORMATION = "AES/GCM/NoPadding"
        private const val PREFS = "deadbolt.biometric"
        private const val KEY_IV = "wrap_iv"
        private const val KEY_CT = "wrap_ct"
    }
}
