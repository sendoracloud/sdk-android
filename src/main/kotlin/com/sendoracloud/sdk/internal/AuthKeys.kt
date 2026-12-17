package com.sendoracloud.sdk.internal

/**
 * ADR-033 INV-1 / INV-10 — the ONE module that names the on-device auth keys.
 *
 * Every key the auth machine writes is a literal here and nowhere else, so
 * "the storage key names appear in exactly one module per SDK" (INV-1's
 * source guard) is a property of the file layout, not a convention. The
 * conformance suite asserts that the secure key set below is EXACTLY the four
 * frozen keys + `auth_session` + the K fixture slot names, and that every key
 * the machine writes during a replay is a member of it — a held-slot name
 * built dynamically (`"held_" + userId`) is not in the set and turns the suite
 * red (§5 wave 1 "build a held key name dynamically → red").
 *
 * ⚠ ADR-023 FROZEN. The four `auth_*` keys and `schema_version` are read by
 * every installed app; never rename or remove one. `auth_session` and
 * `auth_held_0..4` are ADDITIVE (4.26.0) — a 4.25.0 simply does not read them.
 */
internal object AuthKeys {
    // ── the four frozen keys (ADR-023 §3.4) — format unchanged ──────────────
    const val ACCESS = "auth_access_token"
    const val REFRESH = "auth_refresh_token"
    /** Unix-millis `Long` (EncryptedSharedPreferences `putLong`). 0 = unknown. */
    const val EXPIRES = "auth_access_expires"
    /** JSON-encoded user record (legacy shape + an OPTIONAL `project` key since 4.26.0). */
    const val USER = "auth_user"

    /**
     * ADR-033 wave 1 — the single session record, written beside the four
     * frozen keys on every install (dual-write), read FIRST on hydrate, written
     * forward from the legacy keys when absent. Carries the user, the token
     * trio, the deadline and the non-secret `heldReportPending` list. NEVER
     * carries held-guest material (§3.2: held slots are their own keys).
     */
    const val SESSION = "auth_session"

    /** K = 5 FIXED held-guest slots (`auth_held_0` … `auth_held_4`). */
    val HELD_SLOT_KEYS: List<String> = List(5) { "auth_held_$it" }

    /**
     * ADR-033 rev 3 §3.8 (s58.415) — Q = 3 FIXED quarantine slots (`auth_quarantine_0` … `_2`): the CURRENT guest
     * whose refresh came back `reuse` is moved here instead of being cleared (operator decision D). Not counted in
     * T, never auto-restored, never refreshed in the background. Fixed names for the same reason as the held slots.
     */
    val QUARANTINE_SLOT_KEYS: List<String> = List(3) { "auth_quarantine_$it" }

    /** The five keys that make up the current-session slot; a ClearTx removes exactly these. */
    val SLOT_KEYS: List<String> = listOf(ACCESS, REFRESH, EXPIRES, USER, SESSION)

    /** Everything routed to EncryptedSharedPreferences — the INV-10 `SECURE_KEYS` list (+ the rev-3 quarantine slots). */
    val SECURE_KEYS: List<String> = SLOT_KEYS + HELD_SLOT_KEYS + QUARANTINE_SLOT_KEYS

    /**
     * INV-16 (rev 3) — the PLAIN-tier marker `{v:1, sid, startedAt}` written AND CONFIRMED (`commit()`) before
     * every `/token/refresh` of the current session, removed only after the rotated pair's write confirmed. No
     * token in it (not a secret). A hydrate that finds it refreshes at once (inside the 60 s grace the server
     * replays the pair whose answer was lost).
     */
    const val REFRESH_INFLIGHT = "auth_refresh_inflight"

    /** The hydrate read list (`AUTH_HYDRATE_KEYS`): the slot + every held slot + the marker + every quarantine slot. */
    val HYDRATE_KEYS: List<String> = SLOT_KEYS + HELD_SLOT_KEYS + REFRESH_INFLIGHT + QUARANTINE_SLOT_KEYS

    // ── plain (non-secret) tier ─────────────────────────────────────────────
    /** ADR-023 §5 marker in the plain `sendora_sdk` prefs. "1" until wave 1; "2" once `auth_session` exists. */
    const val SCHEMA_VERSION = "schema_version"
    const val SCHEMA_VERSION_V1 = "1"
    const val SCHEMA_VERSION_V2 = "2"
    /**
     * ADR-033 B10 — the per-ATTEMPT mint key, persisted in the non-secret tier
     * until MINT_OK so a retry after a process death re-presents the same key
     * and gets the same guest back. Not a credential (the server stores a hash
     * with a 24 h expiry); cleared by the mint's install commit.
     */
    const val MINT_KEY = "auth_mint_key"

    // ── device-scoped secrets (4.28.0) — encrypted, OUTSIDE the slot ────────
    /**
     * F23 / F67 — the server's `knownDeviceToken`s, one per account this
     * device signed into with a password: a JSON array of
     * `{k: sha256(normalised email), t: token, at: unix ms}`, newest first,
     * at most 20. The token authenticates NOTHING; it only exempts this device
     * from the account-wide login lockouts (`login-admission.ts`).
     *
     * ⚠ Deliberately NOT in [SECURE_KEYS] / [SLOT_KEYS]: those are the
     * session's keys, and a sign-out clears exactly the slot — this map must
     * survive a sign-out AND `SendoraCloud.reset()` (the next sign-in on this
     * device is the one it is for). Only `deleteAccount()` removes an entry —
     * the deleted account's. Encrypted all the same
     * ([DEVICE_SECRET_KEYS] routes it to the secure tier); never logged.
     */
    const val KNOWN_DEVICE_TOKENS = "auth_known_devices"

    /** Secure-tier keys that are NOT session state (survive sign-out and reset; deleteAccount prunes its own entry). */
    /**
     * ADR-039 (4.34.0) — the device keys bound sessions are proven with, and the server's proof nonce (`DeviceProofs`).
     * Secure tier, ONE entry. Like [KNOWN_DEVICE_TOKENS] it is NOT a session slot key (not in [SECURE_KEYS] /
     * [SLOT_KEYS]): the machine never clears it — the binding drops a key when its session ends. The keys themselves
     * live in the Android Keystore, which is never part of a backup; this entry names them.
     */
    const val DEVICE_BINDING = "auth_pop"

    val DEVICE_SECRET_KEYS: List<String> = listOf(KNOWN_DEVICE_TOKENS, DEVICE_BINDING)

    // ── s58.415 (zero guest-loss, D3) — Google Block Store ──────────────────
    /**
     * PLAIN-tier flag (no token): an explicit sign-out / discard / account deletion asked for the Block Store copy of
     * the current guest to be removed, and that removal has not been confirmed yet. While it is set, a fresh install
     * never restores the CURRENT entry from Block Store (it would resurrect a session the user left).
     */
    const val BACKUP_CLEAR_PENDING = "auth_backup_clear_pending"

    /** The Block Store entry keys (Block Store's own namespace, per app; at most 16 entries per app, 4 KB each). */
    const val BACKUP_CURRENT_KEY = "com.sendoracloud.sdk.guest.current"
    const val BACKUP_SLOTS_KEY = "com.sendoracloud.sdk.guest.slots"
}

/**
 * The two closed sets the refresh verdicts are classified by — the Kotlin
 * copies of `DEAD_CODES` / `RELEASE_HELD_ON_END_REASONS` in
 * `packages/shared/src/auth-machine/states.ts`. The conformance suite asserts
 * they EQUAL the fixture's (`deadCodes`, `releaseHeldOnEndReasons`), and the
 * machine reads them from here, so a widened set is both a fixture diff and a
 * behavioural red.
 */
internal object AuthMachineSets {
    /** ONLY the per-user verdict ends a session (INV-6) — never a generic 401 / 429 / 5xx. */
    val DEAD_CODES: Set<String> = setOf("INVALID_REFRESH_TOKEN")
    /**
     * ⚠⚠ (s58.415, zero guest-loss G1) A guest's token is thrown away ONLY on a server-CONFIRMED `deleted` (every refresh
     * sends `accessTokenHint`). Every other dead verdict (`revoked` / `expired` / `reuse` / `unknown` / absent) moves the
     * token to QUARANTINE. Was `deleted|revoked|expired` (B11) — and `deleted` was also the answer for a token sent to
     * ANOTHER backend. Mirrors the shared `RELEASE_HELD_ON_END_REASONS`.
     */
    val RELEASE_HELD_ON_END_REASONS: Set<String> = setOf("deleted")

    /** (s58.415, G2) The longest `accessTokenHint` the route accepts (`routes.ts`: ≤ 8192); a longer token is not sent. */
    const val ACCESS_TOKEN_HINT_MAX: Int = 8192

    // ── ADR-033 rev 3 §3.8 — asserted EQUAL to the fixture's durability vocabularies ──
    /** INV-16 (C): grace retries of a current-session refresh, measured from the start of each attempt (step-2 T1), same token. */
    val REFRESH_RETRY_OFFSETS_MS: List<Long> = listOf(2_000L, 5_000L, 15_000L, 35_000L)
    /** …inside this end-to-end deadline; past it the cron takes over. */
    const val REFRESH_RETRY_DEADLINE_MS: Long = 50_000L
    /** INV-17: how long a session-installing verb waits on an unreadable store before it rejects `STORAGE_UNAVAILABLE`. */
    const val STORAGE_UNAVAILABLE_QUEUE_MS: Long = 10_000L
}
