package com.sendoracloud.sdk.internal

import android.content.SharedPreferences
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import javax.crypto.AEADBadTagException

/**
 * The encrypted tier's OPEN path. 4.29.0 deleted a store that could not be opened (a restored Auto Backup, a replaced
 * master key) and recreated it; ⚠ s58.415 (zero guest-loss L1 / H8 / H9) — NOTHING is deleted any more: an unreadable
 * store is COPIED ASIDE and retried on later launches, the store is sealed by Sendora's OWN master-key alias (migrated
 * once from the androidx default the host app shares), an unparseable file is copied aside before a keyset is generated
 * over it, and a platform failure is "unavailable", re-opened later.
 *
 * ⚠ Converted pins (s58.415): the 4.29.0 tests asserted `wipes == 1` ("deleted and recreated once"); they now assert the
 * opposite — the bytes are kept aside, the original is only EVICTED after a verified copy, and a failed copy fails
 * closed. Driven through the real [SecureStoreOpener] + [Storage] over [FakeSecureFiles].
 */
class SecureStoreRecoveryTest {

    private val logs = mutableListOf<String>()
    private var clock = 1_000L
    private fun opener(files: FakeSecureFiles, plain: MutableMap<String, Any?>) =
        SecureStoreOpener(files, MemoryPrefs(plain), now = { clock++ }) { m, _ -> logs += m }

    private fun launch(files: FakeSecureFiles, plain: MutableMap<String, Any?>): Storage {
        val o = opener(files, plain)
        return Storage(MemoryPrefs(plain), o.open(), MemoryPrefs(mutableMapOf()), o)
    }

    @Test
    fun `a fresh install opens the v2 store under Sendora's own alias`() {
        val files = FakeSecureFiles()
        val plain = mutableMapOf<String, Any?>()
        val s = launch(files, plain)
        assertTrue(s.isSecureAvailable)
        assertEquals(SENDORA_MASTER_KEY_ALIAS, files.files[SECURE_PREFS_V2_NAME]!!.sealedBy)
        assertNull("the 4.x file is never created", files.files[SECURE_PREFS_NAME])
        assertEquals(SECURE_STORE_VERSION_2, plain[SECURE_STORE_VERSION_KEY])
        assertTrue(files.opens.none { it.second == DEFAULT_MASTER_KEY_ALIAS })
    }

    @Test
    fun `L1 - the 4x store is migrated once to the dedicated alias and never touched afterwards`() {
        val files = FakeSecureFiles()
        files.put(SECURE_PREFS_NAME, DEFAULT_MASTER_KEY_ALIAS, AuthKeys.REFRESH to "the-guests-token", AuthKeys.EXPIRES to 5L, "device_id" to "d")
        val plain = mutableMapOf<String, Any?>()
        val s = launch(files, plain)
        assertEquals("every entry copied", "the-guests-token", s.secureRead(AuthKeys.REFRESH))
        assertEquals(5L, s.secureReadLong(AuthKeys.EXPIRES)); assertEquals("d", s.deviceId)
        assertEquals(SENDORA_MASTER_KEY_ALIAS, files.files[SECURE_PREFS_V2_NAME]!!.sealedBy)
        assertEquals("the 4.x file is KEPT as it was (a downgrade still opens it)", "the-guests-token", files.files[SECURE_PREFS_NAME]!!.entries[AuthKeys.REFRESH])
        assertEquals(SECURE_STORE_VERSION_2, plain[SECURE_STORE_VERSION_KEY])
        // Later launches open v2 directly; the 4.x file is never opened again, never written, never offered for import.
        s.secureCommit(listOf(AuthKeys.REFRESH to "rotated"))
        files.opens.clear()
        val again = launch(files, plain)
        assertEquals("rotated", again.secureRead(AuthKeys.REFRESH))
        assertTrue(files.opens.none { it.first == SECURE_PREFS_NAME })
        assertEquals("the-guests-token", files.files[SECURE_PREFS_NAME]!!.entries[AuthKeys.REFRESH])
        assertTrue(again.recoveredStores().isEmpty())
        assertEquals("nothing was ever deleted", 0, files.deletes)
    }

    @Test
    fun `L1 - a migration interrupted before its flag keeps v2 and offers the 4x store for import once`() {
        val files = FakeSecureFiles()
        files.put(SECURE_PREFS_NAME, DEFAULT_MASTER_KEY_ALIAS, AuthKeys.REFRESH to "old")
        files.put(SECURE_PREFS_V2_NAME, SENDORA_MASTER_KEY_ALIAS, AuthKeys.REFRESH to "live")
        val plain = mutableMapOf<String, Any?>()
        val s = launch(files, plain)
        assertEquals("v2 is never overwritten by the 4.x copy", "live", s.secureRead(AuthKeys.REFRESH))
        val rec = s.recoveredStores()
        assertEquals(listOf(SECURE_PREFS_NAME), rec.map { it.name }); assertEquals("old", rec.single().entries[AuthKeys.REFRESH])
        s.markRecoveredImported(SECURE_PREFS_NAME)
        assertTrue(launch(files, plain).recoveredStores().isEmpty())
    }

    @Test
    fun `L1 - an unreadable store is copied aside, never deleted, retried on later launches, deleted only on the explicit call`() {
        val files = FakeSecureFiles()
        files.put(SECURE_PREFS_V2_NAME, SENDORA_MASTER_KEY_ALIAS, AuthKeys.REFRESH to "sealed-by-a-replaced-key", "device_id" to "old")
        files.files[SECURE_PREFS_V2_NAME]!!.unreadable = true
        val plain = mutableMapOf<String, Any?>(SECURE_STORE_VERSION_KEY to SECURE_STORE_VERSION_2)
        val first = launch(files, plain)
        assertTrue("secure storage works again", first.isSecureAvailable)
        assertNull("a new, empty store", first.secureRead(AuthKeys.REFRESH))
        val aside = files.files.keys.single { ASIDE_MARK in it }
        assertTrue(aside.startsWith("$SECURE_PREFS_V2_NAME$ASIDE_MARK"))
        assertEquals("the bytes are KEPT aside", "sealed-by-a-replaced-key", files.files[aside]!!.entries[AuthKeys.REFRESH])
        assertTrue("logged", logs.any { "moved aside" in it })
        // Still unreadable on the next launch: retried, kept, nothing offered.
        val second = launch(files, plain)
        assertTrue(second.recoveredStores().isEmpty()); assertNotNull(files.files[aside])
        assertEquals("the device id persisted in the new store", first.deviceId, second.deviceId)
        // The key works again (a transient Keystore / OEM bug): the aside store opens and its entries are offered — under
        // its ORIGINAL name (EncryptedSharedPreferences binds its encrypted key names to it).
        files.files[aside]!!.unreadable = false
        val rec = second.recoveredStores().single()
        assertEquals(aside, rec.name); assertEquals("sealed-by-a-replaced-key", rec.entries[AuthKeys.REFRESH])
        assertEquals(SECURE_PREFS_V2_NAME, files.opens.last().third)
        second.markRecoveredImported(aside)
        assertTrue("imported → never offered again", launch(files, plain).recoveredStores().isEmpty())
        assertNotNull("…and still not deleted", files.files[aside])
        assertEquals("ONLY the explicit call deletes it", 1, launch(files, plain).deleteUnreadableSecureStores())
        assertNull(files.files[aside])
    }

    @Test
    fun `L1 - a copy aside that fails deletes nothing and fails closed`() {
        val files = FakeSecureFiles().apply { failCopy = true }
        files.put(SECURE_PREFS_V2_NAME, SENDORA_MASTER_KEY_ALIAS, AuthKeys.REFRESH to "the-only-token")
        files.files[SECURE_PREFS_V2_NAME]!!.unreadable = true
        val s = launch(files, mutableMapOf(SECURE_STORE_VERSION_KEY to SECURE_STORE_VERSION_2))
        assertFalse(s.isSecureAvailable)
        assertEquals("the original is untouched", "the-only-token", files.files[SECURE_PREFS_V2_NAME]!!.entries[AuthKeys.REFRESH])
        assertEquals(0, files.deletes)
    }

    @Test
    fun `L1 - the 4x store unreadable under the default alias (the host replaced it) is kept aside and in place`() {
        val files = FakeSecureFiles()
        files.put(SECURE_PREFS_NAME, DEFAULT_MASTER_KEY_ALIAS, AuthKeys.REFRESH to "guest")
        files.files[SECURE_PREFS_NAME]!!.unreadable = true
        val plain = mutableMapOf<String, Any?>()
        val s = launch(files, plain)
        assertTrue(s.isSecureAvailable)
        assertEquals("the original 4.x file is left exactly as it is", "guest", files.files[SECURE_PREFS_NAME]!!.entries[AuthKeys.REFRESH])
        val aside = files.files.keys.single { ASIDE_MARK in it }
        files.files[aside]!!.unreadable = false
        assertEquals("retried under the DEFAULT alias it was sealed with", "guest", s.recoveredStores().single().entries[AuthKeys.REFRESH])
        assertEquals(DEFAULT_MASTER_KEY_ALIAS, files.opens.last().second)
    }

    @Test
    fun `H8 - a non-empty file with no keyset is copied aside BEFORE a new keyset is generated over it`() {
        val files = FakeSecureFiles()
        files.put(SECURE_PREFS_V2_NAME, SENDORA_MASTER_KEY_ALIAS, AuthKeys.REFRESH to "unparsed")
        files.files[SECURE_PREFS_V2_NAME]!!.keysets = false
        val s = launch(files, mutableMapOf(SECURE_STORE_VERSION_KEY to SECURE_STORE_VERSION_2))
        assertTrue(s.isSecureAvailable)
        val aside = files.files.keys.single { ASIDE_MARK in it }
        assertEquals("the bytes survive", "unparsed", files.files[aside]!!.entries[AuthKeys.REFRESH])
        assertTrue("an aside copy with no keyset is never opened (that would write one over it)", s.recoveredStores().isEmpty())
        assertTrue(files.opens.none { it.first == aside })
    }

    @Test
    fun `H9 - a platform failure deletes nothing, copies nothing, and the store is re-opened later`() {
        for (failure in listOf<Throwable>(java.security.KeyStoreException("keystore busy"), NoClassDefFoundError("androidx/security/crypto/MasterKey"), IllegalStateException("x"))) {
            val files = FakeSecureFiles()
            files.put(SECURE_PREFS_V2_NAME, SENDORA_MASTER_KEY_ALIAS, AuthKeys.REFRESH to "kept")
            files.platformFailure = failure
            val s = launch(files, mutableMapOf(SECURE_STORE_VERSION_KEY to SECURE_STORE_VERSION_2))
            assertFalse(s.isSecureAvailable)
            assertEquals("${failure.javaClass.simpleName} must not move or wipe a possibly readable session", 0, files.copies + files.deletes)
            files.platformFailure = null
            assertTrue("re-opened", s.reopenSecure())
            assertEquals("kept", s.secureRead(AuthKeys.REFRESH))
        }
    }

    @Test
    fun `unreadable content is recognised through wrapping exceptions`() {
        assertTrue(isUnreadableSecureStore(java.security.GeneralSecurityException("decrypt failed", AEADBadTagException())))
        assertTrue(isUnreadableSecureStore(RuntimeException(java.io.IOException(InvalidProtocolBufferException()))))
        assertFalse(isUnreadableSecureStore(java.security.KeyStoreException("busy")))
    }

    @Test
    fun `a healthy store is opened as is`() {
        val files = FakeSecureFiles()
        files.put(SECURE_PREFS_V2_NAME, SENDORA_MASTER_KEY_ALIAS, "device_id" to "kept")
        val s = launch(files, mutableMapOf(SECURE_STORE_VERSION_KEY to SECURE_STORE_VERSION_2))
        assertEquals("kept", s.deviceId)
        assertEquals(0, files.copies + files.deletes)
    }

    /**
     * ADR-033 rev 3 (INV-17) — a value that cannot be decrypted on a READ is a different case from the restored
     * store above: the store OPENED fine, one value (or the Keystore, transiently) fails. It must surface as a checked
     * read error — never `null` ("absent"), never a delete, never the whole-file wipe — and never crash.
     */
    @Test
    fun `a per-value decrypt failure is a checked read error - never absent, never deleted, never the whole-file wipe`() {
        val entries = mutableMapOf<String, Any?>(AuthKeys.REFRESH to "the-guests-only-token", AuthKeys.EXPIRES to 5L, "user_id" to "u", "device_id" to "d")
        // ⚠ Converted (step-2, review M2): DETERMINISTIC, like the real store — the failure belongs to the stored BYTES
        // (decrypted with the keyset already in memory), so it fails on every read until a NEW value replaces them. The
        // old `failing = false` → "readable again" modelled a recovery EncryptedSharedPreferences cannot produce.
        val unreadable = setOf<Any?>("the-guests-only-token", 5L, "u", "d")
        val s = Storage(MemoryPrefs(mutableMapOf()), DecryptFailing(MemoryPrefs(entries), entries, unreadable))
        assertTrue(s.isSecureAvailable)
        val e = runCatching { s.secureRead(AuthKeys.REFRESH) }.exceptionOrNull()
        assertTrue("a checked read error, not null: $e", e is StorageReadException)
        assertTrue(runCatching { s.secureReadLong(AuthKeys.EXPIRES) }.exceptionOrNull() is StorageReadException)
        assertEquals("the value is NOT deleted", "the-guests-only-token", entries[AuthKeys.REFRESH])
        // The unchecked readers other modules use do not crash and do not overwrite.
        assertNull(s.cachedUserId)
        val ephemeral = s.deviceId
        assertEquals("d", entries["device_id"]); assertTrue(ephemeral != "d")
        assertTrue("…and it fails AGAIN on the next read (deterministic, no self-healing)", runCatching { s.secureRead(AuthKeys.REFRESH) }.exceptionOrNull() is StorageReadException)
        assertEquals("still not deleted", "the-guests-only-token", entries[AuthKeys.REFRESH])
        // Only a NEW value replaces the unreadable bytes — and that one reads.
        assertTrue(s.secureCommit(listOf(AuthKeys.REFRESH to "a-new-session")))
        assertEquals("a new value written over it reads", "a-new-session", s.secureRead(AuthKeys.REFRESH))
    }

    @Test
    fun `secureCommit writes the record in ONE commit and reports a failed disk write`() {
        val map = mutableMapOf<String, Any?>()
        var ok = true
        val prefs = object : SharedPreferences by MemoryPrefs(map) {
            override fun edit(): SharedPreferences.Editor {
                val inner = MemoryPrefs(map).edit()
                return object : SharedPreferences.Editor by inner {
                    override fun commit(): Boolean { inner.commit(); return ok }
                    override fun apply() = throw AssertionError("a session record must never ride apply()")
                }
            }
        }
        val s = Storage(MemoryPrefs(mutableMapOf()), prefs)
        assertTrue(s.secureCommit(listOf(AuthKeys.REFRESH to "r2", AuthKeys.EXPIRES to 5L, AuthKeys.SESSION to null)))
        assertEquals("r2", map[AuthKeys.REFRESH]); assertEquals(5L, map[AuthKeys.EXPIRES])
        ok = false
        assertFalse("a commit() that returns false is reported", s.secureCommit(listOf(AuthKeys.REFRESH to "r3")))
        assertFalse(Storage(MemoryPrefs(mutableMapOf()), null).secureCommit(listOf(AuthKeys.REFRESH to "x")))
    }

    /** EncryptedSharedPreferences on a value it cannot decrypt: `SecurityException("Could not decrypt value")`. */
    /**
     * EncryptedSharedPreferences on a value it cannot decrypt: `SecurityException("Could not decrypt value")`, every time
     * for the same stored bytes ([unreadable]).
     */
    private class DecryptFailing(private val inner: MemoryPrefs, private val entries: Map<String, Any?>, private val unreadable: Set<Any?>) : SharedPreferences by inner {
        private fun failing(key: String) = entries[key] in unreadable
        override fun getString(key: String, defValue: String?): String? {
            if (failing(key)) throw SecurityException("Could not decrypt value", java.security.GeneralSecurityException(AEADBadTagException()))
            return inner.getString(key, defValue)
        }
        override fun getLong(key: String, defValue: Long): Long {
            if (failing(key)) throw SecurityException("Could not decrypt value")
            return inner.getLong(key, defValue)
        }
    }

    /** Named like protobuf's (Tink shades it), which is all the classifier looks at. */
    private class InvalidProtocolBufferException : java.io.IOException("Protocol message contained an invalid tag")
}

/** An in-memory [SharedPreferences] over a caller-owned map (the "file"). */
internal class MemoryPrefs(private val map: MutableMap<String, Any?>) : SharedPreferences {
    override fun getAll(): MutableMap<String, *> = HashMap(map)
    override fun getString(key: String, defValue: String?): String? = map[key] as? String ?: defValue
    @Suppress("UNCHECKED_CAST")
    override fun getStringSet(key: String, defValues: MutableSet<String>?): MutableSet<String>? = map[key] as? MutableSet<String> ?: defValues
    override fun getInt(key: String, defValue: Int): Int = map[key] as? Int ?: defValue
    override fun getLong(key: String, defValue: Long): Long = map[key] as? Long ?: defValue
    override fun getFloat(key: String, defValue: Float): Float = map[key] as? Float ?: defValue
    override fun getBoolean(key: String, defValue: Boolean): Boolean = map[key] as? Boolean ?: defValue
    override fun contains(key: String): Boolean = map.containsKey(key)
    override fun registerOnSharedPreferenceChangeListener(listener: SharedPreferences.OnSharedPreferenceChangeListener?) {}
    override fun unregisterOnSharedPreferenceChangeListener(listener: SharedPreferences.OnSharedPreferenceChangeListener?) {}
    override fun edit(): SharedPreferences.Editor = object : SharedPreferences.Editor {
        private val puts = mutableMapOf<String, Any?>()
        private val removes = mutableSetOf<String>()
        private var clear = false
        override fun putString(key: String, value: String?) = apply { puts[key] = value }
        override fun putStringSet(key: String, values: MutableSet<String>?) = apply { puts[key] = values }
        override fun putInt(key: String, value: Int) = apply { puts[key] = value }
        override fun putLong(key: String, value: Long) = apply { puts[key] = value }
        override fun putFloat(key: String, value: Float) = apply { puts[key] = value }
        override fun putBoolean(key: String, value: Boolean) = apply { puts[key] = value }
        override fun remove(key: String) = apply { removes += key }
        override fun clear() = apply { clear = true }
        override fun commit(): Boolean { apply(); return true }
        override fun apply() {
            if (clear) map.clear()
            removes.forEach { map.remove(it) }
            puts.forEach { (k, v) -> if (v == null) map.remove(k) else map[k] = v }
        }
    }
}

/**
 * (s58.415) The `shared_prefs/` directory + Keystore as the opener sees them. A file is SEALED by an alias; `unreadable`
 * = its keyset cannot be decrypted by this device's key (a replaced key, a restored backup); `keysets = false` = the
 * loader read it as empty (an unparseable XML) — opening it GENERATES a keyset over it, like Tink.
 */
internal class FakeSecureFiles : SecureFiles {
    class F(val entries: MutableMap<String, Any?>, var sealedBy: String, var unreadable: Boolean = false, var keysets: Boolean = true)
    val files = linkedMapOf<String, F>()
    /** (name, alias, asName) of every open attempt. */
    val opens = mutableListOf<Triple<String, String, String>>()
    var platformFailure: Throwable? = null
    var failCopy = false
    var copies = 0
    var deletes = 0

    fun put(name: String, alias: String, vararg entries: Pair<String, Any?>) { files[name] = F(mutableMapOf(*entries), alias) }

    override fun hasBytes(name: String) = files.containsKey(name)
    override fun hasKeysets(name: String) = files[name]?.keysets == true
    override fun copyAside(name: String, to: String): Boolean {
        if (failCopy) return false
        val f = files[name] ?: return false
        copies++
        files[to] = F(HashMap(f.entries), f.sealedBy, f.unreadable, f.keysets)
        return true
    }
    override fun evictAndDelete(name: String): Boolean { deletes++; files.remove(name); return true }
    override fun listAside() = files.keys.filter { ASIDE_MARK in it }
    override fun open(name: String, alias: String, asName: String): SharedPreferences {
        opens += Triple(name, alias, asName)
        platformFailure?.let { throw it }
        val f = files[name]
        if (f == null || !f.keysets) {
            // EncryptedSharedPreferences over an absent / keyset-less file generates a keyset and writes it (contents lost).
            val fresh = F(mutableMapOf(), alias)
            files[name] = fresh
            return MemoryPrefs(fresh.entries)
        }
        if (f.unreadable || f.sealedBy != alias) throw java.security.GeneralSecurityException("keyset", AEADBadTagException())
        return MemoryPrefs(f.entries)
    }
}
