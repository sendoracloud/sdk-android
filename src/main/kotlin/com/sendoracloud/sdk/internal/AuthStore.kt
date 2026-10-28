package com.sendoracloud.sdk.internal

/**
 * The persistence seam the auth machine writes through (ADR-033 wave 1).
 *
 * `Storage` (EncryptedSharedPreferences + plain SharedPreferences) implements it
 * in production; the JVM conformance suite implements it with an in-memory
 * double that RECORDS every write, so a row that prescribes "zero storage
 * writes" (a withheld hydrate) is asserted byte for byte rather than by
 * reading the source. Keys are the literals in [AuthKeys]; nothing else names
 * one (INV-1).
 *
 * The secure tier fails CLOSED: when it is unavailable a write is refused and
 * logged, never downgraded to plaintext (the pre-4.x fallback exposed tokens on
 * disk). Callers check [isSecureAvailable] before minting anything that would
 * need persisting.
 */
internal interface AuthStore : PlainStore {
    val isSecureAvailable: Boolean

    fun secureGet(key: String): String?

    /** `null` removes the key. */
    fun securePut(key: String, value: String?)

    /** 0 = absent (the `auth_access_expires` contract). */
    fun secureGetLong(key: String): Long

    /** `<= 0` removes the key. */
    fun securePutLong(key: String, value: Long)

    // ── ADR-033 rev 3 §3.8 (s58.415) — the durability seam ──────────────────

    /**
     * INV-17 — the CHECKED read the auth machine hydrates with. Returns the value or `null` when the key is
     * ABSENT; throws [StorageReadException] when a value is there but cannot be read right now (a value
     * EncryptedSharedPreferences cannot decrypt — `SecurityException("Could not decrypt value")` — a busy
     * Keystore, a wrong type). ⚠ It NEVER deletes the key: a read failure is not absence, and deleting it would
     * turn a transient error into the loss of a guest's only credential (the audit's MED-9 sketch). Distinct from
     * the 4.29.0 whole-file recovery, which only runs when the store cannot be OPENED.
     */
    fun secureRead(key: String): String?

    /** [secureRead] for the `Long` key (`auth_access_expires`); 0 = absent. */
    fun secureReadLong(key: String): Long

    /**
     * INV-16 — write ONE record in ONE editor and `commit()` it: synchronous, and `true` only when the write
     * reached the disk. A value is a `String`, a `Long` (`<= 0` removes) or `null` (removes). `false` = the write
     * is NOT known to have landed (disk full, I/O error, secure tier unavailable) — the caller keeps what it
     * needs in memory and retries; it never assumes the bytes are there.
     */
    fun secureCommit(entries: List<Pair<String, Any?>>): Boolean

    /** [secureCommit] for one plain-tier key (the INV-16 refresh marker). */
    fun plainCommit(key: String, value: String?): Boolean

    // ── s58.415 (zero guest-loss, Android H9 / L1) ──────────────────────────

    /**
     * (H9) The secure tier could not be OPENED at launch (a Keystore error that is not unreadable content): try to open
     * it again now. `true` when it is open. A store that never failed answers [isSecureAvailable].
     */
    fun reopenSecure(): Boolean = isSecureAvailable

    /**
     * (L1) Encrypted stores that were set ASIDE (never deleted) because they could not be opened, and that open NOW —
     * their entries, for the auth machine to import the guests they hold. Empty when there are none.
     */
    fun recoveredStores(): List<RecoveredSecureStore> = emptyList()

    /** (L1) The guests of [name] are all on this store now: never offer it again (its file is still kept). */
    fun markRecoveredImported(name: String) {}
}

/** (s58.415, L1) An aside encrypted store that opened on a later launch: its decrypted entries, by key. */
internal class RecoveredSecureStore(val name: String, val entries: Map<String, Any?>)

/** INV-17: a stored value that exists but cannot be read right now. Never means "absent". */
internal class StorageReadException(val key: String, cause: Throwable) : Exception("could not read $key", cause)

/**
 * The plain (non-secret) `sendora_sdk` SharedPreferences tier — the part of
 * [AuthStore] other modules need (4.28.0: the links revoke-token map). Split
 * out so a module that keeps no secret cannot reach the encrypted tier.
 */
internal interface PlainStore {
    fun plainGet(key: String): String?

    /** `null` removes the key. */
    fun plainPut(key: String, value: String?)
}

/**
 * The network seam. `ApiClient` is the production implementation; the suite
 * substitutes a scripted stub that records every request (path, body,
 * headers), which is how "the request carries NO guest hint" (INV-3) and "no
 * network" rows are asserted on what was SENT, not on what the source says.
 *
 * ⚠ Never throws on a non-2xx (s58.335): a refusal is the returned envelope
 * with `success:false` + `error.{code,status,details}`; a transport failure or
 * timeout is `null`. A discarded return therefore hides a refusal — every
 * caller must inspect the value.
 */
internal interface AuthTransport {
    suspend fun post(path: String, body: Map<String, Any?>, extraHeaders: Map<String, String>? = null): Map<String, Any?>?
    suspend fun get(path: String, extraHeaders: Map<String, String>? = null): Map<String, Any?>?
    suspend fun delete(path: String, extraHeaders: Map<String, String>? = null): Map<String, Any?>?
}

/**
 * The proactive-refresh scheduler the commit funnel arms and disarms (INV-1:
 * only `commit()` starts or stops it). The production implementation is the
 * 60 s coroutine tick + the `ProcessLifecycleOwner` foreground tick; the suite
 * installs a recorder so "arm the cron" / "no cron" / "stop the cron" are
 * assertions on calls, not on the source.
 */
internal interface RefreshCron {
    /** Idempotent: a second `arm` while armed is a no-op. */
    fun arm(tick: suspend () -> Unit)
    fun disarm()
    val isArmed: Boolean
}
