package com.sendoracloud.sdk.internal

import android.content.Context
import android.content.SharedPreferences
import org.json.JSONArray
import org.json.JSONObject
import java.util.UUID

/**
 * The 4.x encrypted tier's file (frozen name, ADR-023), sealed by the androidx DEFAULT master-key alias. ⚠ Since s58.415
 * (L1) the live store is [SECURE_PREFS_V2_NAME] under Sendora's own alias; this file is migrated once and then only read
 * (a downgrade still opens it) — never written, never deleted. See [SecureStoreOpener].
 */
internal const val SECURE_PREFS_NAME = "sendora_sdk_secure"

/**
 * (ADR-033 rev 3 step-2 T16) The INV-16 refresh marker's OWN plain file. SharedPreferences rewrites a whole file on
 * every `commit()`, and `sendora_sdk` also holds the event queue (up to 1000 events): with the marker there, every
 * refresh re-serialised and fsynced the queue twice — worst exactly when offline (queue full, every attempt rewrites
 * the marker). Additive file; holds nothing but `auth_refresh_inflight` (no token).
 */
internal const val MARKER_PREFS_NAME = "sendora_sdk_auth_marker"

/**
 * 4.29.0 — is this a failure of the STORE'S CONTENT (a keyset the current master
 * key cannot open), as opposed to the platform (no Keystore, missing AndroidX)?
 * Android Auto Backup restores `sendora_sdk_secure.xml` onto a new device (or a
 * reinstall) whose Keystore holds a different master key: the keyset's MAC fails
 * (`AEADBadTagException`, caused by keystore2 `VERIFICATION_FAILED`). A corrupt
 * keyset blob fails protobuf parsing. ⚠ Since s58.415 (L1) such a store is COPIED ASIDE and retried on later
 * launches — never deleted ([SecureStoreOpener]); a transient Keystore error is "unavailable", never a move.
 */
internal fun isUnreadableSecureStore(t: Throwable): Boolean {
    var c: Throwable? = t
    var depth = 0
    while (c != null && depth++ < 16) {
        if (c is javax.crypto.BadPaddingException) return true // incl. AEADBadTagException
        if (c.javaClass.name.endsWith("InvalidProtocolBufferException")) return true
        c = c.cause
    }
    return false
}

/**
 * Persistent storage.
 *  - Non-sensitive (`isFirstLaunch`, `sessionId`) lives in plain SharedPreferences.
 *  - `cachedUserId` + `deviceId` + auth tokens live in EncryptedSharedPreferences
 *    (AES256-GCM, key stored in AndroidKeyStore).
 *  - Event queue persisted as it will be sent (s58.405: `userId` is KEPT — see
 *    [saveEventQueue]); the identity token is never written.
 *
 * **Critical:** if EncryptedSharedPreferences cannot be initialised (corrupt
 * Keystore, missing AndroidX dep), token writes are REFUSED rather than
 * silently downgraded to plaintext SharedPreferences. The previous fallback
 * exposed access + refresh tokens in cleartext on disk — full account
 * takeover on rooted devices or via post-uninstall data extraction.
 * s58.415 (L1 / H8 / H9): the store is opened by [SecureStoreOpener] — Sendora's own master-key alias, an unreadable
 * file COPIED ASIDE (never deleted), a failed open = unavailable and retried ([reopenSecure]). The primary constructor
 * takes the two tiers directly so the JVM suite drives the real class over in-memory prefs.
 */
internal class Storage internal constructor(
    private val prefs: SharedPreferences,
    /**
     * Null when secure storage is unavailable. Every secure getter/setter
     * checks this and refuses the operation if null — token persistence
     * fails closed instead of degrading to plaintext. (s58.415, H9) Re-opened by [reopenSecure].
     */
    securePrefs: SharedPreferences?,
    /** (step-2 T16) The file the refresh marker lives in — never the one holding the event queue. */
    private val markerPrefs: SharedPreferences = prefs,
    /** (s58.415, L1) The opener that produced [securePrefs] — re-open, recovered aside stores, the explicit delete. */
    private val opener: SecureStoreOpener? = null,
) : AuthStore, EventQueueStore {

    @Volatile private var securePrefs: SharedPreferences? = securePrefs

    constructor(context: Context) : this(ContextStorageParts(context))

    private constructor(parts: ContextStorageParts) : this(parts.plain, parts.opener.open(), parts.marker, parts.opener)

    private class ContextStorageParts(context: Context) {
        val plain: SharedPreferences = context.getSharedPreferences("sendora_sdk", Context.MODE_PRIVATE)
        val marker: SharedPreferences = context.getSharedPreferences(MARKER_PREFS_NAME, Context.MODE_PRIVATE)
        val opener = SecureStoreOpener(ContextSecureFiles(context), plain)
    }

    /** (s58.415, H9) A store that failed to OPEN at launch (not unreadable content) is tried again here. */
    @Synchronized
    override fun reopenSecure(): Boolean {
        if (securePrefs != null) return true
        val o = opener ?: return false
        securePrefs = o.open()
        return securePrefs != null
    }

    override fun recoveredStores(): List<RecoveredSecureStore> = opener?.recovered() ?: emptyList()

    override fun markRecoveredImported(name: String) { opener?.markImported(name) }

    /** (s58.415, L1) The explicit app call — `SendoraCloud.deleteUnreadableSecureStorage()`. */
    fun deleteUnreadableSecureStores(): Int = opener?.deleteAside() ?: 0

    /** (step-2 T16) The plain file a key lives in: the refresh marker has its own (it must not rewrite the event queue). */
    private fun plainFile(key: String): SharedPreferences = if (key == AuthKeys.REFRESH_INFLIGHT) markerPrefs else prefs

    /** True when secure storage is available. Auth.signIn etc. should
     *  surface a configuration error to the consumer if false. */
    override val isSecureAvailable: Boolean get() = securePrefs != null

    /**
     * On-device schema/format-version marker (ADR-023 §5). Non-sensitive →
     * plain SharedPreferences (NOT EncryptedSharedPreferences). Written once
     * at init while the format is still v1, so a future SDK can branch a
     * read-old→write-new migration on it (`if (stored < N) migrate()`)
     * instead of guessing. New key — read nowhere yet; never rename existing
     * keys (frozen per ADR-023 §3.4).
     */
    fun ensureSchemaVersion() {
        if (!prefs.contains(AuthKeys.SCHEMA_VERSION)) {
            prefs.edit().putString(AuthKeys.SCHEMA_VERSION, AuthKeys.SCHEMA_VERSION_V1).apply()
        }
    }

    var isFirstLaunch: Boolean
        get() = !prefs.getBoolean("launched", false)
        set(value) { prefs.edit().putBoolean("launched", !value).apply() }

    private val _sessionLock = Any()

    var sessionId: String
        get() = synchronized(_sessionLock) {
            prefs.getString("session_id", null) ?: run {
                val new = UUID.randomUUID().toString()
                prefs.edit().putString("session_id", new).apply()
                new
            }
        }
        set(value) = synchronized(_sessionLock) {
            prefs.edit().putString("session_id", value).apply()
        }

    var cachedUserId: String?
        // rev 3 (INV-17): a value that cannot be decrypted is read as "no cached id" for THIS process only — it is
        // never deleted, and init no longer crashes on it (audit MED-9).
        get() = try { securePrefs?.getString("user_id", null) } catch (t: Throwable) {
            SendoraCloudLogger.error("Could not read the cached user id (kept on disk)", t)
            null
        }
        set(value) {
            val sp = securePrefs ?: return
            val e = sp.edit()
            if (value != null) e.putString("user_id", value) else e.remove("user_id")
            e.apply()
        }

    /**
     * Process-lifetime fallback id, minted at most once when secure storage
     * is unavailable. Cached so every caller in the same process sees ONE id
     * (otherwise each getter returned a fresh UUID, fanning a single install
     * out to multiple device ids across attribution/deferred reports and
     * breaking backend dedup). Guarded by `_sessionLock`.
     */
    private var ephemeralDeviceId: String? = null

    val deviceId: String
        get() = synchronized(_sessionLock) {
            val sp = securePrefs
            if (sp == null) {
                // Cannot persist — return a per-process random id so events
                // still have a STABLE id within the process. Cache it so all
                // callers agree; log loudly the first time so the developer
                // notices.
                ephemeralDeviceId?.let { return it }
                SendoraCloudLogger.error("deviceId requested but secure storage unavailable; returning ephemeral id")
                val ephemeral = UUID.randomUUID().toString()
                ephemeralDeviceId = ephemeral
                return ephemeral
            }
            val existing = try {
                sp.getString("device_id", null)
            } catch (t: Throwable) {
                // rev 3 (INV-17): unreadable right now ≠ absent. Never overwrite the stored id over a read
                // failure — serve a process-lifetime id and leave the disk alone.
                ephemeralDeviceId?.let { return it }
                SendoraCloudLogger.error("deviceId unreadable right now; returning an ephemeral id (stored id kept)", t)
                return UUID.randomUUID().toString().also { ephemeralDeviceId = it }
            }
            if (existing != null) return existing
            val newId = UUID.randomUUID().toString()
            sp.edit().putString("device_id", newId).apply()
            newId
        }

    fun regenerateDeviceId() {
        synchronized(_sessionLock) {
            ephemeralDeviceId = null
            securePrefs?.edit()?.remove("device_id")?.apply()
        }
    }

    // --- Auth Service material (EncryptedSharedPreferences ONLY) ---
    //
    // ADR-033 wave 1: the auth machine writes through the [AuthStore] seam
    // below, naming keys only via [AuthKeys] (INV-1). The typed properties that
    // follow are thin wrappers kept for the other modules (`cachedUserId` is
    // the analytics id, not auth material, and stays above).

    /**
     * Unchecked read for callers outside the auth hydrate: a value that cannot be read right now comes back
     * `null` (logged, NEVER deleted). The auth machine hydrates through [secureRead], which reports the failure.
     */
    override fun secureGet(key: String): String? = try {
        securePrefs?.getString(key, null)
    } catch (t: Throwable) {
        SendoraCloudLogger.error("Could not read $key (kept on disk)", t)
        null
    }

    /**
     * INV-17 (ADR-033 rev 3). `SecurityException("Could not decrypt value")` from EncryptedSharedPreferences, a
     * busy Keystore, a wrong stored type → [StorageReadException]. ⚠ The key is NOT removed and the whole-file
     * recovery ([openSecureStoreWithRecovery], open-time only) is NOT invoked: a per-value failure may be
     * transient, and the value may be a guest's only credential.
     */
    override fun secureRead(key: String): String? {
        val sp = securePrefs ?: return null
        return try {
            sp.getString(key, null)
        } catch (t: Throwable) {
            throw StorageReadException(key, t)
        }
    }

    override fun secureReadLong(key: String): Long {
        val sp = securePrefs ?: return 0L
        return try {
            sp.getLong(key, 0L)
        } catch (t: Throwable) {
            throw StorageReadException(key, t)
        }
    }

    /**
     * INV-16 (ADR-033 rev 3): ONE editor, `commit()` — the whole record lands or the call says it did not.
     * `apply()` (what [securePut] uses) queues the disk write and reports nothing: a disk-full or a process death
     * before QueuedWork drains loses a rotated refresh token the server already spent the old one for.
     */
    override fun secureCommit(entries: List<Pair<String, Any?>>): Boolean {
        val sp = securePrefs
        if (sp == null) {
            SendoraCloudLogger.error("Refusing to persist ${entries.map { it.first }} — secure storage unavailable")
            return false
        }
        return try {
            val e = sp.edit()
            for ((key, value) in entries) {
                when (value) {
                    null -> e.remove(key)
                    is String -> e.putString(key, value)
                    is Long -> if (value > 0) e.putLong(key, value) else e.remove(key)
                    else -> throw IllegalArgumentException("unsupported value for $key")
                }
            }
            e.commit()
        } catch (t: Throwable) {
            SendoraCloudLogger.error("Secure write of ${entries.map { it.first }} failed", t)
            false
        }
    }

    override fun plainCommit(key: String, value: String?): Boolean = try {
        val e = plainFile(key).edit()
        if (value != null) e.putString(key, value) else e.remove(key)
        e.commit()
    } catch (t: Throwable) {
        SendoraCloudLogger.error("Write of $key failed", t)
        false
    }

    override fun securePut(key: String, value: String?) {
        val sp = securePrefs
        if (sp == null) {
            // Fail CLOSED: never downgrade a token to the plaintext tier.
            SendoraCloudLogger.error("Refusing to persist $key — secure storage unavailable")
            return
        }
        val e = sp.edit()
        if (value != null) e.putString(key, value) else e.remove(key)
        e.apply()
    }

    override fun secureGetLong(key: String): Long = try {
        securePrefs?.getLong(key, 0L) ?: 0L
    } catch (t: Throwable) {
        SendoraCloudLogger.error("Could not read $key (kept on disk)", t)
        0L
    }

    override fun securePutLong(key: String, value: Long) {
        val sp = securePrefs ?: return
        val e = sp.edit()
        if (value > 0) e.putLong(key, value) else e.remove(key)
        e.apply()
    }

    override fun plainGet(key: String): String? = plainFile(key).getString(key, null)

    override fun plainPut(key: String, value: String?) {
        val e = plainFile(key).edit()
        if (value != null) e.putString(key, value) else e.remove(key)
        e.apply()
    }

    /** Synchronous read of the cached access token (the frozen `auth_access_token` key). */
    val authAccessToken: String? get() = secureGet(AuthKeys.ACCESS)

    val authRefreshToken: String? get() = secureGet(AuthKeys.REFRESH)

    /** Unix-millis when the cached access token expires. 0 = unknown. */
    val authAccessExpiresAt: Long get() = secureGetLong(AuthKeys.EXPIRES)

    /** JSON-encoded `AuthUser`. Decoded by SendoraCloudAuth. */
    val authUserJson: String? get() = secureGet(AuthKeys.USER)

    /**
     * ⚠ s58.405: this used to strip `userId` (and a `properties.traits` key), claiming they would be
     * "re-injected from `currentUserId` at send time" — nothing ever did, and the user at send time is not
     * necessarily the one who produced the event. An identified event carries `userId` INSTEAD of
     * `anonymousId` (`buildEventPayload`), so a restored event went out with NEITHER (unattributed) and could
     * never get its send-time identity token (`decorateWithIdentity` matches on `userId`). The strip never
     * covered `identify()`'s traits either: they are the `properties` of `user.identified`. The identity token
     * is never stored (attached at send time only; removed here as a belt). Backward compatible: a queue
     * written by ≤ 4.29.0 has no `userId`, which reads back as absent — exactly what those builds sent.
     */
    override fun saveEventQueue(events: List<Map<String, Any?>>) {
        try {
            val jsonArray = JSONArray()
            events.forEach { event ->
                jsonArray.put(JSONObject(if (event.containsKey("identityToken")) event - "identityToken" else event))
            }
            prefs.edit().putString("event_queue", jsonArray.toString()).apply()
        } catch (e: Exception) {
            SendoraCloudLogger.error("Failed to save event queue", e)
        }
    }

    override fun loadEventQueue(): List<Map<String, Any?>> {
        val json = prefs.getString("event_queue", null) ?: return emptyList()
        return try {
            val array = JSONArray(json)
            (0 until array.length()).map { i ->
                val obj = array.getJSONObject(i)
                obj.keys().asSequence().associateWith { key -> obj.get(key) }
            }
        } catch (e: Exception) {
            emptyList()
        }
    }

    override fun clearEventQueue() {
        prefs.edit().remove("event_queue").apply()
    }

    /**
     * 4.28.0 — per-event attempt counts, a JSON int array parallel to the
     * frozen `event_queue` (ADR-023: additive key, the queue's own format is
     * unchanged; a 4.27.0 simply never reads it). Plain tier: counts only.
     */
    override fun loadEventAttempts(): List<Int> {
        val json = prefs.getString(EVENT_QUEUE_ATTEMPTS_KEY, null) ?: return emptyList()
        return try {
            val array = JSONArray(json)
            (0 until array.length()).map { i -> array.optInt(i, 0) }
        } catch (e: Exception) {
            emptyList()
        }
    }

    override fun saveEventAttempts(attempts: List<Int>) {
        val e = prefs.edit()
        if (attempts.isEmpty()) e.remove(EVENT_QUEUE_ATTEMPTS_KEY) else e.putString(EVENT_QUEUE_ATTEMPTS_KEY, JSONArray(attempts).toString())
        e.apply()
    }

    private companion object {
        const val EVENT_QUEUE_ATTEMPTS_KEY = "event_queue_attempts"
    }
}
