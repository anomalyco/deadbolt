package com.anomaly.deadbolt.autofill

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.util.Base64
import java.security.InvalidKeyException
import java.security.Key
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.PublicKey
import java.security.UnrecoverableKeyException
import java.security.spec.MGF1ParameterSpec
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.OAEPParameterSpec
import javax.crypto.spec.PSource
import javax.crypto.spec.SecretKeySpec

/** A stored vault whose ReaderKeyBundle has not yet expired. */
data class AutofillVaultEntry(
    val vaultId: String,
    val vaultName: String,
    val vaultDir: String,
    val expiresUnix: Long,
)

/**
 * One vault's repacked bundle, ready to be sealed by [AutofillKeyStore.saveAllBundles].
 *
 * [bundle] is plaintext key material: the store zeroes it before returning, so
 * a caller must not keep using it afterwards.
 */
class VaultBundleInput(
    val vaultId: String,
    val vaultName: String,
    val vaultDir: String,
    val expiresUnix: Long,
    val bundle: ByteArray,
)

/**
 * Zero-KDF storage for the 173-byte ViewerKeyBundle used by autofill.
 *
 * Every vault's bundle is sealed under ONE per-device 32-byte AES-256 master
 * key with AES-256-GCM, each with its own random IV and its vault id as AAD,
 * so a bundle can never be moved to another vault's slot. That master key is
 * wrapped once by a non-exportable Android Keystore RSA-2048 key with
 * OAEP-SHA256 and stored as [PREFIX_MASTER] in SharedPreferences.
 *
 * The RSA public key encrypts without a prompt, so a background repack seals
 * every vault in one pass; only unwrapping needs the private key, and
 * therefore a single BiometricPrompt CryptoObject. One prompt then opens every
 * vault, and one damaged vault cannot block the rest.
 *
 * The manifest (vault name, directory, expiry) is secret-free. If the
 * biometric set changes, the Keystore invalidates the RSA key: the store then
 * deletes the dead alias and bundles, generates a fresh keypair, and the next
 * unlock repacks and reseals everything.
 */
class AutofillKeyStore(private val context: Context) {

    private val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    /** The unwrapped master key, kept only while an authenticated session lasts. */
    private var cachedMasterKey: ByteArray? = null

    /**
     * Seals one vault's bundle. A save of a single vault still writes a fresh
     * master key, so it replaces every other vault's material; use
     * [saveAllBundles] to store the whole set in one pass.
     */
    fun saveBundle(
        vaultId: String,
        vaultName: String,
        vaultDir: String,
        expiresUnix: Long,
        bundle: ByteArray,
    ): Boolean {
        if (vaultId.isEmpty()) {
            bundle.fill(0)
            return false
        }
        return saveAllBundles(listOf(VaultBundleInput(vaultId, vaultName, vaultDir, expiresUnix, bundle)))
    }

    /**
     * Seals every vault's bundle under one fresh master key, wrapped once by
     * the Keystore public key. No biometric prompt is involved.
     *
     * Vaults missing from [entries] lose their stored material: the master key
     * rotates on every save, so material sealed under an older one could never
     * be opened again. Every input bundle and the master key are zeroed
     * before returning, whatever happens.
     */
    fun saveAllBundles(entries: List<VaultBundleInput>): Boolean {
        val valid = entries.filter { it.vaultId.isNotEmpty() }
        var masterKeyBytes: ByteArray? = null
        try {
            val edit = prefs.edit()
            val kept = valid.mapTo(HashSet()) { it.vaultId }
            for (stale in storedVaultIds()) {
                if (stale in kept) continue
                for (name in FIELDS) edit.remove(field(stale, name))
                edit.remove(field(stale, FIELD_LEGACY_WRAPPED))
            }
            if (valid.isEmpty()) {
                edit.remove(FIELD_MASTER)
                return edit.commit()
            }
            val publicKey = ensurePublicKey() ?: return false
            val masterKey: SecretKey = KeyGenerator.getInstance(AES).apply { init(MASTER_BITS) }.generateKey()
            masterKeyBytes = masterKey.encoded
            val wrappedKey = rsaCipher(Cipher.ENCRYPT_MODE, publicKey).doFinal(masterKeyBytes)
            edit.putString(FIELD_MASTER, encode(wrappedKey))
            for (entry in valid) {
                val plain = entry.bundle.copyOf()
                try {
                    // A fresh Cipher init draws a new random 12-byte IV.
                    val gcm = Cipher.getInstance(AES_TRANSFORMATION)
                    gcm.init(Cipher.ENCRYPT_MODE, masterKey)
                    gcm.updateAAD(vaultIdBytes(entry.vaultId))
                    val ciphertext = gcm.doFinal(plain)
                    edit
                        .remove(field(entry.vaultId, FIELD_LEGACY_WRAPPED))
                        .putString(field(entry.vaultId, FIELD_NAME), entry.vaultName)
                        .putString(field(entry.vaultId, FIELD_DIR), entry.vaultDir)
                        .putLong(field(entry.vaultId, FIELD_EXPIRES), entry.expiresUnix)
                        .putString(field(entry.vaultId, FIELD_IV), encode(gcm.iv))
                        .putString(field(entry.vaultId, FIELD_CT), encode(ciphertext))
                } finally {
                    plain.fill(0)
                }
            }
            return edit.commit()
        } catch (_: Exception) {
            return false
        } finally {
            masterKeyBytes?.fill(0)
            for (entry in entries) entry.bundle.fill(0)
        }
    }

    /**
     * A DECRYPT_MODE cipher for [android.app.Activity]'s BiometricPrompt
     * CryptoObject. Null when the Keystore key is missing, invalidated, or
     * unusable on this device; an invalidated key also drops the bundles it
     * sealed and regenerates a fresh keypair.
     */
    fun prepareDecryptCipher(): Cipher? {
        if (!checkKeyValid()) return null
        return runCatching {
            val key = existingPrivateKey() ?: return@runCatching null
            rsaCipher(Cipher.DECRYPT_MODE, key)
        }.getOrElse { error ->
            if (isInvalidated(error)) discardInvalidatedKey()
            null
        }
    }

    /**
     * True when the Keystore key can still decrypt: its private key is present
     * and a DECRYPT_MODE init succeeds. A key invalidated by a biometric
     * enrollment change is deleted, its sealed bundles with it, and a fresh
     * keypair generated in its place.
     */
    private fun checkKeyValid(): Boolean {
        val store = runCatching { keyStore() }.getOrNull() ?: return false
        if (!runCatching { store.containsAlias(KEY_ALIAS) }.getOrDefault(false)) return false
        val key = runCatching { store.getKey(KEY_ALIAS, null) as? PrivateKey }.getOrElse { error ->
            if (isInvalidated(error)) discardInvalidatedKey()
            return false
        } ?: return false
        return try {
            rsaCipher(Cipher.DECRYPT_MODE, key)
            true
        } catch (error: Exception) {
            if (isInvalidated(error)) discardInvalidatedKey()
            false
        }
    }

    /**
     * Unwraps the master key once with the authenticated cipher, then decrypts
     * every stored vault's bundle under it. One prompt opens all vaults, and a
     * vault that fails on its own (damaged ciphertext, wrong size) is left out
     * without blocking the rest.
     *
     * The master key is zeroed before returning; the returned bundles are
     * plaintext and the caller must zero them.
     */
    fun unwrapAllBundles(authenticatedCipher: Cipher): Map<String, ByteArray> {
        val vaultIds = listManifests().map { it.vaultId }
        val out = LinkedHashMap<String, ByteArray>(vaultIds.size)
        if (vaultIds.isEmpty()) return out
        var masterKey: ByteArray? = null
        try {
            masterKey = unwrapMasterKey(authenticatedCipher) ?: return out
            for (vaultId in vaultIds) {
                val plain = decryptBundle(vaultId, masterKey) ?: continue
                out[vaultId] = plain
            }
            return out
        } finally {
            masterKey?.fill(0)
        }
    }

    /**
     * One vault's bundle, for callers that open vaults one at a time. The
     * master key is unwrapped by the first call and remembered for this
     * instance, so a caller looping over [listManifests] still needs only one
     * prompt. Returns null for a missing, moved or wrong-sized bundle.
     */
    fun unwrapBundle(vaultId: String, authenticatedCipher: Cipher): ByteArray? {
        val masterKey = cachedMasterKey ?: unwrapMasterKey(authenticatedCipher) ?: return null
        return decryptBundle(vaultId, masterKey)
    }

    /** Drops the remembered master key; call it when the picker closes. */
    fun forgetMasterKey() {
        cachedMasterKey?.fill(0)
        cachedMasterKey = null
    }

    fun listManifests(): List<AutofillVaultEntry> {
        val all = prefs.all
        return all.keys
            .filter { it.startsWith(PREFIX) && it.endsWith(".$FIELD_NAME") }
            .mapNotNull { key ->
                val vaultId = key.removePrefix(PREFIX).removeSuffix(".$FIELD_NAME")
                val name = all[key] as? String ?: return@mapNotNull null
                val dir = all[field(vaultId, FIELD_DIR)] as? String ?: return@mapNotNull null
                val expires = all[field(vaultId, FIELD_EXPIRES)] as? Long ?: return@mapNotNull null
                if (!hasMaterial(vaultId)) return@mapNotNull null
                AutofillVaultEntry(vaultId, name, dir, expires)
            }
            .sortedWith(compareBy({ it.vaultName.lowercase() }, { it.vaultId }))
    }

    /** True when a stored, unexpired bundle can be offered right now. */
    fun hasUsableVaults(nowUnix: Long): Boolean =
        hasKey() && hasMasterKey() && listManifests().any { it.expiresUnix > nowUnix }

    fun removeVault(vaultId: String) {
        val edit = prefs.edit()
        for (name in FIELDS) edit.remove(field(vaultId, name))
        edit.apply()
    }

    /** Drops every bundle, the manifest, and the Keystore key. */
    fun clearAll() {
        prefs.edit().clear().apply()
        forgetMasterKey()
        runCatching {
            keyStore().apply { if (containsAlias(KEY_ALIAS)) deleteEntry(KEY_ALIAS) }
        }
    }

    private fun hasKey(): Boolean = runCatching {
        keyStore().containsAlias(KEY_ALIAS)
    }.getOrDefault(false)

    private fun hasMasterKey(): Boolean = prefs.contains(FIELD_MASTER)

    private fun hasMaterial(vaultId: String): Boolean =
        hasMasterKey() && prefs.contains(field(vaultId, FIELD_IV)) && prefs.contains(field(vaultId, FIELD_CT))

    private fun storedVaultIds(): Set<String> =
        prefs.all.keys
            .filter { it.startsWith(PREFIX) && it.endsWith(".$FIELD_NAME") }
            .mapTo(HashSet()) { it.removePrefix(PREFIX).removeSuffix(".$FIELD_NAME") }

    /** RSA-unwraps the master key once and remembers it for this instance. */
    private fun unwrapMasterKey(authenticatedCipher: Cipher): ByteArray? {
        val wrapped = read(FIELD_MASTER) ?: return null
        var unwrapped: ByteArray? = null
        return try {
            unwrapped = authenticatedCipher.doFinal(decode(wrapped))
            if (unwrapped.size != MASTER_BYTES) {
                unwrapped.fill(0)
                null
            } else {
                forgetMasterKey()
                cachedMasterKey = unwrapped.copyOf()
                unwrapped
            }
        } catch (error: Exception) {
            if (isInvalidated(error)) discardInvalidatedKey()
            unwrapped?.fill(0)
            null
        }
    }

    /** One vault's bundle under the master key, with its vault id as GCM AAD. */
    private fun decryptBundle(vaultId: String, masterKey: ByteArray): ByteArray? {
        val iv = read(vaultId, FIELD_IV) ?: return null
        val ciphertext = read(vaultId, FIELD_CT) ?: return null
        val plain = try {
            val cipher = Cipher.getInstance(AES_TRANSFORMATION)
            cipher.init(
                Cipher.DECRYPT_MODE,
                SecretKeySpec(masterKey, AES),
                GCMParameterSpec(GCM_TAG_BITS, decode(iv)),
            )
            cipher.updateAAD(vaultIdBytes(vaultId))
            cipher.doFinal(decode(ciphertext))
        } catch (_: Exception) {
            return null
        }
        if (plain.size != BUNDLE_SIZE) {
            plain.fill(0)
            return null
        }
        return plain
    }

    private fun read(name: String): String? = prefs.getString(name, null)

    private fun read(vaultId: String, name: String): String? = read(field(vaultId, name))

    private fun field(vaultId: String, name: String): String = "$PREFIX$vaultId.$name"

    private fun vaultIdBytes(vaultId: String): ByteArray = vaultId.toByteArray(Charsets.UTF_8)

    private fun encode(bytes: ByteArray): String = Base64.encodeToString(bytes, Base64.NO_WRAP)

    private fun decode(value: String): ByteArray = Base64.decode(value, Base64.NO_WRAP)

    private fun rsaCipher(mode: Int, key: Key): Cipher =
        Cipher.getInstance(RSA_TRANSFORMATION).apply { init(mode, key, OAEP) }

    private fun keyStore(): KeyStore =
        KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }

    private fun existingPrivateKey(): PrivateKey? = runCatching {
        val store = keyStore()
        if (!store.containsAlias(KEY_ALIAS)) null else store.getKey(KEY_ALIAS, null) as? PrivateKey
    }.getOrNull()

    /** True for the failures a biometric enrollment change causes. */
    private fun isInvalidated(error: Throwable): Boolean =
        error is KeyPermanentlyInvalidatedException ||
            error is UnrecoverableKeyException ||
            error is InvalidKeyException

    /**
     * The key can no longer decrypt: its bundles are unopenable, so both go,
     * and a fresh keypair takes the alias so the next repack has a public key.
     */
    private fun discardInvalidatedKey() {
        clearAll()
        runCatching { generateKeyPair() }
    }

    /** Encryption needs only the public key, so no biometric prompt here. */
    private fun ensurePublicKey(): PublicKey? {
        checkKeyValid()
        return publicKeyOrCreate()
    }

    private fun publicKeyOrCreate(): PublicKey? = runCatching {
        val store = keyStore()
        if (store.containsAlias(KEY_ALIAS)) {
            store.getCertificate(KEY_ALIAS)?.getPublicKey()
        } else {
            generateKeyPair().getPublic()
        }
    }.getOrNull()

    private fun generateKeyPair(): KeyPair {
        val builder = KeyGenParameterSpec.Builder(
            KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setKeySize(RSA_BITS)
            .setDigests(KeyProperties.DIGEST_SHA256)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_RSA_OAEP)
            .setUserAuthenticationRequired(true)
            .setInvalidatedByBiometricEnrollment(true)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            builder.setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
        } else {
            @Suppress("DEPRECATION")
            builder.setUserAuthenticationValidityDurationSeconds(-1)
        }
        val generator = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_RSA, ANDROID_KEYSTORE)
        generator.initialize(builder.build())
        return generator.generateKeyPair()
    }

    companion object {
        const val KEY_ALIAS = "deadbolt_autofill_rsa_v1"
        const val PREFS = "deadbolt.autofill"

        /** Exact size of the Rust ViewerKeyBundle this store seals. */
        const val BUNDLE_SIZE = 173

        /** The per-device AutoFill master key's size, in bytes. */
        const val MASTER_BYTES = 32

        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val AES = "AES"
        private const val AES_TRANSFORMATION = "AES/GCM/NoPadding"
        private const val MASTER_BITS = 256
        private const val GCM_TAG_BITS = 128
        private const val RSA_BITS = 2048
        private const val RSA_TRANSFORMATION = "RSA/ECB/OAEPWithSHA-256AndMGF1Padding"
        private const val PREFIX = "vault."
        private const val FIELD_MASTER = "master_wrapped_key"

        /** Per-vault RSA-wrapped keys from before the shared master key. */
        private const val FIELD_LEGACY_WRAPPED = "rsa"

        private const val FIELD_NAME = "name"
        private const val FIELD_DIR = "dir"
        private const val FIELD_EXPIRES = "expires"
        private const val FIELD_IV = "iv"
        private const val FIELD_CT = "ct"
        private val FIELDS = listOf(
            FIELD_NAME, FIELD_DIR, FIELD_EXPIRES, FIELD_IV, FIELD_CT,
        )

        /**
         * Android's OAEP-SHA256 quirk: DIGEST_SHA256 + RSA_OAEP selects
         * SHA-256 for the label digest but MGF1-SHA1 on many devices. Naming
         * both explicitly keeps encrypt and decrypt identical on API 26-35.
         */
        private val OAEP = OAEPParameterSpec(
            "SHA-256",
            "MGF1",
            MGF1ParameterSpec.SHA1,
            PSource.PSpecified.DEFAULT,
        )
    }
}
