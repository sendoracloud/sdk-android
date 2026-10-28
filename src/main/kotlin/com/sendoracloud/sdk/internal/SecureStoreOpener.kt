package com.sendoracloud.sdk.internal

import android.content.Context
import android.content.ContextWrapper
import android.content.SharedPreferences
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey
import org.json.JSONArray
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream

/**
 * (s58.415, zero guest-loss — Android L1 / H8) Opening the encrypted tier WITHOUT ever deleting a guest's only token.
 *
 * ⚠ Before s58.415 (4.29.0 `openSecureStoreWithRecovery`) the encrypted file was DELETED on its first unreadable open,
 * and it was sealed by the androidx DEFAULT master-key alias (`_androidx_security_master_key_`), which every other
 * EncryptedSharedPreferences in the host app shares: a host that deletes / recreates "its" default key (the common fix
 * for its own `AEADBadTagException`) made Sendora's keyset undecryptable, and the next launch wiped the current guest,
 * all five held guests and all three quarantined ones in one step. Tink 1.8.0 rethrows a bad tag at once (no retry), so
 * a transient or OEM-buggy Keystore answer did the same.
 *
 * Now:
 *  - The store lives in [SECURE_PREFS_V2_NAME], sealed by the DEDICATED alias [SENDORA_MASTER_KEY_ALIAS]. The 4.x file
 *    [SECURE_PREFS_NAME] (default alias) is migrated ONCE — every entry copied, confirmed, then the plain flag
 *    [SECURE_STORE_VERSION_KEY] set — and is never written or deleted afterwards (a downgrade still opens it).
 *  - A file that cannot be opened (unreadable content, [isUnreadableSecureStore]) is COPIED aside to
 *    `<name>.unreadable-<ts>` (fsynced, length-verified) before the original is evicted; the copy failing = fail closed
 *    (nothing deleted). Later launches retry opening every aside copy ([recovered]); one that opens hands its guests to
 *    the auth machine. An aside file is deleted ONLY by an explicit app call ([deleteAside]).
 *  - (H8) A non-empty file whose raw view has no keyset (Android's loader read an unparseable XML as EMPTY) is copied
 *    aside BEFORE EncryptedSharedPreferences generates a new keyset over it.
 *  - Any other failure (a busy / missing Keystore) returns `null` — storage unavailable (H9), retried by
 *    [AuthStore.reopenSecure]; nothing is written, nothing deleted.
 */
internal class SecureStoreOpener(
    private val files: SecureFiles,
    private val plain: SharedPreferences,
    private val now: () -> Long = { System.currentTimeMillis() },
    private val log: (String, Throwable?) -> Unit = { m, t -> SendoraCloudLogger.error(m, t) },
) {
    /** Open the store, migrating / setting aside as described above. `null` = unavailable right now (fail closed). */
    @Synchronized
    fun open(): SharedPreferences? {
        val migrated = plain.getString(SECURE_STORE_VERSION_KEY, null) == SECURE_STORE_VERSION_2
        if (migrated || files.hasBytes(SECURE_PREFS_V2_NAME)) {
            // Already on the dedicated alias (or a migration that copied everything but died before the flag landed).
            val store = openOrSetAside(SECURE_PREFS_V2_NAME, SENDORA_MASTER_KEY_ALIAS) ?: return null
            if (!migrated) {
                plain.edit().putString(SECURE_STORE_VERSION_KEY, SECURE_STORE_VERSION_2).commit()
                // The 4.x file may hold a guest the v2 store does not (it was written after an interrupted copy): offer it
                // to the auth machine as a recovered store — duplicates are skipped by token there.
                if (files.hasBytes(SECURE_PREFS_NAME)) plain.edit().putString(LEGACY_IMPORT_PENDING_KEY, "1").commit()
            }
            return store
        }
        if (!files.hasBytes(SECURE_PREFS_NAME)) {
            // A fresh install: nothing to migrate.
            val store = openOrSetAside(SECURE_PREFS_V2_NAME, SENDORA_MASTER_KEY_ALIAS) ?: return null
            plain.edit().putString(SECURE_STORE_VERSION_KEY, SECURE_STORE_VERSION_2).commit()
            return store
        }
        // ── the one-time migration from the default alias ──
        if (!files.hasKeysets(SECURE_PREFS_NAME)) {
            // (H8) Bytes, but no keyset the loader could see: opening it would GENERATE a keyset over the file. Keep a copy.
            if (!setAside(SECURE_PREFS_NAME)) return null
            return startFresh()
        }
        val legacy = try {
            files.open(SECURE_PREFS_NAME, DEFAULT_MASTER_KEY_ALIAS)
        } catch (t: Throwable) {
            if (!isUnreadableSecureStore(t)) {
                log("EncryptedSharedPreferences (4.x store) could not be opened right now — storage unavailable, retried later. Refusing plaintext fallback.", t)
                return null
            }
            // Unreadable under the default alias (the host replaced that key, or a restored backup). Never deleted: a copy
            // goes aside and is retried on later launches; the original 4.x file is left exactly as it is.
            log("The 4.x encrypted store is unreadable under the default master key — kept aside for later launches; starting a new store", t)
            if (!setAside(SECURE_PREFS_NAME, evict = false)) return null
            return startFresh()
        }
        val snapshot = try {
            HashMap(legacy.all)
        } catch (t: Throwable) {
            log("Could not read the 4.x encrypted store to migrate it — using it as is this launch", t)
            return legacy
        }
        val v2 = openOrSetAside(SECURE_PREFS_V2_NAME, SENDORA_MASTER_KEY_ALIAS) ?: return legacy
        val copied = try {
            val e = v2.edit().clear()
            for ((k, v) in snapshot) when (v) {
                is String -> e.putString(k, v)
                is Long -> e.putLong(k, v)
                is Int -> e.putInt(k, v)
                is Boolean -> e.putBoolean(k, v)
                is Float -> e.putFloat(k, v)
                is Set<*> -> e.putStringSet(k, v.filterIsInstance<String>().toSet())
                else -> Unit
            }
            e.commit()
        } catch (t: Throwable) {
            log("Copying the encrypted store to its dedicated master key failed — using the 4.x store this launch", t)
            false
        }
        if (!copied) return legacy
        // The flag lands only after every entry is confirmed on disk; a death in between re-runs the copy (idempotent).
        if (!plain.edit().putString(SECURE_STORE_VERSION_KEY, SECURE_STORE_VERSION_2).commit()) return legacy
        return v2
    }

    /** No 4.x data that could be read: a new v2 store, the flag set. */
    private fun startFresh(): SharedPreferences? {
        val store = openOrSetAside(SECURE_PREFS_V2_NAME, SENDORA_MASTER_KEY_ALIAS) ?: return null
        plain.edit().putString(SECURE_STORE_VERSION_KEY, SECURE_STORE_VERSION_2).commit()
        return store
    }

    /** Open [name]; unreadable content → copy aside (NEVER a plain delete), evict, recreate once; anything else → null. */
    private fun openOrSetAside(name: String, alias: String): SharedPreferences? {
        if (files.hasBytes(name) && !files.hasKeysets(name)) {
            // (H8) An unparseable file loads EMPTY and EncryptedSharedPreferences would write a fresh keyset over it.
            log("The encrypted store $name has content but no readable keyset — keeping a copy aside before it is recreated", null)
            if (!setAside(name)) return null
        }
        val first = try {
            return files.open(name, alias)
        } catch (t: Throwable) {
            t
        }
        if (!isUnreadableSecureStore(first)) {
            log("EncryptedSharedPreferences init failed — auth tokens will not persist (retried later). Refusing plaintext fallback.", first)
            return null
        }
        log("The encrypted store $name cannot be decrypted with this device's key — moved aside (kept, retried on later launches); starting a new one", first)
        if (!setAside(name)) return null
        return try {
            files.open(name, alias)
        } catch (t: Throwable) {
            log("EncryptedSharedPreferences still unavailable after setting the unreadable store aside — auth tokens will not persist. Refusing plaintext fallback.", t)
            null
        }
    }

    /**
     * Copy [name] to `<name>.unreadable-<ts>` (durable) and — only when the copy is verified — evict + remove the original
     * so a new store can be created in its place. `false` = nothing was removed (the caller fails closed).
     */
    private fun setAside(name: String, evict: Boolean = true): Boolean {
        val aside = name + ASIDE_MARK + now()
        if (!files.copyAside(name, aside)) {
            log("Could not keep a copy of the unreadable store $name — leaving it in place (storage unavailable)", null)
            return false
        }
        if (evict && !files.evictAndDelete(name)) {
            log("Could not remove the unreadable store $name after copying it aside", null)
            return false
        }
        return true
    }

    /**
     * (L1) Every aside store that opens NOW — plus, once, a 4.x store left behind by an interrupted migration — with its
     * decrypted entries. A store whose raw view has no keyset is never opened (that would WRITE a keyset over it). One
     * that still fails stays aside and is retried on the next launch.
     */
    @Synchronized
    fun recovered(): List<RecoveredSecureStore> {
        val imported = importedNames()
        val out = mutableListOf<RecoveredSecureStore>()
        for (name in files.listAside().sorted()) {
            if (name in imported || !files.hasKeysets(name)) continue
            val original = name.substringBefore(ASIDE_MARK)
            val alias = if (original == SECURE_PREFS_V2_NAME) SENDORA_MASTER_KEY_ALIAS else DEFAULT_MASTER_KEY_ALIAS
            try {
                out += RecoveredSecureStore(name, HashMap(files.open(name, alias, asName = original).all))
            } catch (t: Throwable) {
                log("The aside store $name still cannot be opened — kept, retried on a later launch", t)
            }
        }
        if (plain.getString(LEGACY_IMPORT_PENDING_KEY, null) != null && files.hasKeysets(SECURE_PREFS_NAME)) {
            try {
                out += RecoveredSecureStore(SECURE_PREFS_NAME, HashMap(files.open(SECURE_PREFS_NAME, DEFAULT_MASTER_KEY_ALIAS).all))
            } catch (t: Throwable) {
                log("The 4.x store could not be re-read for its guests — retried on a later launch", t)
            }
        }
        return out
    }

    /** The guests of [name] are in the live store now: never offer it again. The FILE is kept. */
    @Synchronized
    fun markImported(name: String) {
        if (name == SECURE_PREFS_NAME) { plain.edit().remove(LEGACY_IMPORT_PENDING_KEY).commit(); return }
        val names = importedNames() + name
        plain.edit().putString(SECURE_ASIDE_IMPORTED_KEY, JSONArray(names.toList()).toString()).commit()
    }

    /** The explicit app call: delete every aside copy (their guests are gone with them). Returns how many were removed. */
    @Synchronized
    fun deleteAside(): Int {
        var n = 0
        for (name in files.listAside()) if (files.evictAndDelete(name)) n++
        plain.edit().remove(SECURE_ASIDE_IMPORTED_KEY).commit()
        return n
    }

    private fun importedNames(): Set<String> = runCatching {
        val arr = JSONArray(plain.getString(SECURE_ASIDE_IMPORTED_KEY, null) ?: "[]")
        (0 until arr.length()).map { arr.getString(it) }.toSet()
    }.getOrDefault(emptySet())
}

/** The file operations [SecureStoreOpener] needs — production: `shared_prefs/` + EncryptedSharedPreferences; JVM: a fake. */
internal interface SecureFiles {
    /** `shared_prefs/<name>.xml` exists and is non-empty. */
    fun hasBytes(name: String): Boolean
    /** The RAW (unencrypted) view of `<name>` holds both EncryptedSharedPreferences keyset entries. */
    fun hasKeysets(name: String): Boolean
    /** Durable byte copy `<name>.xml` → `<to>.xml` (fsynced, length verified). */
    fun copyAside(name: String, to: String): Boolean
    /** Evict `<name>` from the process's prefs cache and delete its file (`Context.deleteSharedPreferences`). */
    fun evictAndDelete(name: String): Boolean
    /** The names of every aside copy (`*.unreadable-*`) of the encrypted stores. */
    fun listAside(): List<String>
    /**
     * EncryptedSharedPreferences over the file `<name>` with the master key [alias]; [asName] is the name the store was
     * CREATED under (EncryptedSharedPreferences binds its encrypted key names to it) — an aside copy is opened under its
     * original name. Throws on failure.
     */
    fun open(name: String, alias: String, asName: String = name): SharedPreferences
}

/** Production [SecureFiles]: the app's `shared_prefs/` directory. ⚠ Needs a Context — not JVM-tested (the opener is). */
internal class ContextSecureFiles(private val context: Context) : SecureFiles {
    private val dir: File get() = File(context.dataDir, "shared_prefs")
    private fun file(name: String) = File(dir, "$name.xml")

    override fun hasBytes(name: String): Boolean = file(name).let { it.isFile && it.length() > 0L }

    override fun hasKeysets(name: String): Boolean = runCatching {
        val raw = context.getSharedPreferences(name, Context.MODE_PRIVATE)
        ESP_KEYSET_ENTRIES.all { raw.contains(it) }
    }.getOrDefault(false)

    override fun copyAside(name: String, to: String): Boolean = try {
        val src = file(name)
        val dst = file(to)
        FileInputStream(src).use { input ->
            FileOutputStream(dst).use { out ->
                input.copyTo(out)
                out.flush()
                out.fd.sync()
            }
        }
        dst.length() == src.length() && dst.length() > 0L
    } catch (t: Throwable) {
        SendoraCloudLogger.error("Could not copy $name aside", t)
        false
    }

    override fun evictAndDelete(name: String): Boolean = runCatching { context.deleteSharedPreferences(name) }.getOrDefault(false)

    override fun listAside(): List<String> =
        (dir.listFiles() ?: emptyArray())
            .map { it.name }
            .filter { it.startsWith(SECURE_PREFS_NAME) && it.endsWith(".xml") && ASIDE_MARK in it }
            .map { it.removeSuffix(".xml") }

    override fun open(name: String, alias: String, asName: String): SharedPreferences {
        val ctx: Context = if (asName == name) context else RedirectedPrefsContext(context, asName, name)
        val master = MasterKey.Builder(ctx, alias).setKeyScheme(MasterKey.KeyScheme.AES256_GCM).build()
        return EncryptedSharedPreferences.create(
            ctx,
            asName,
            master,
            EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
            EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM,
        )
    }

    /**
     * EncryptedSharedPreferences (and Tink's keyset reader, through `getApplicationContext()`) open the prefs NAMED like
     * the store; an aside copy keeps its original name for the crypto (encrypted key names are bound to it) while its
     * bytes live in another file.
     */
    private class RedirectedPrefsContext(base: Context, private val asName: String, private val actual: String) : ContextWrapper(base) {
        override fun getApplicationContext(): Context = this
        override fun getSharedPreferences(name: String?, mode: Int): SharedPreferences =
            super.getSharedPreferences(if (name == asName) actual else name, mode)
    }
}

/** (s58.415, L1) The store since s58.415, sealed by [SENDORA_MASTER_KEY_ALIAS]. ⚠ Exclude it from Auto Backup too (README). */
internal const val SECURE_PREFS_V2_NAME = "sendora_sdk_secure_v2"

/** (s58.415, L1) Sendora's OWN master key — never the androidx default alias a host app also uses. */
internal const val SENDORA_MASTER_KEY_ALIAS = "_sendora_sdk_master_key_"

/** androidx `MasterKey.DEFAULT_MASTER_KEY_ALIAS` — what the 4.x store was sealed by. */
internal const val DEFAULT_MASTER_KEY_ALIAS = "_androidx_security_master_key_"

/** The two EncryptedSharedPreferences keyset entries every opened store carries in its raw view. */
internal val ESP_KEYSET_ENTRIES = listOf(
    "__androidx_security_crypto_encrypted_prefs_key_keyset__",
    "__androidx_security_crypto_encrypted_prefs_value_keyset__",
)

/** Plain-tier flags (no secret) of the opener. */
internal const val SECURE_STORE_VERSION_KEY = "secure_store_version"
internal const val SECURE_STORE_VERSION_2 = "2"
internal const val SECURE_ASIDE_IMPORTED_KEY = "secure_aside_imported"
internal const val LEGACY_IMPORT_PENDING_KEY = "secure_legacy_import_pending"

/** An aside copy's name: `<original>.unreadable-<epoch ms>`. */
internal const val ASIDE_MARK = ".unreadable-"
