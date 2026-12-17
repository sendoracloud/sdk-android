package com.sendoracloud.sdk

import com.sendoracloud.sdk.internal.AuthCodecs
import com.sendoracloud.sdk.internal.AuthKeys
import com.sendoracloud.sdk.internal.AuthMachineSets
import com.sendoracloud.sdk.internal.AuthRecord
import com.sendoracloud.sdk.internal.AuthStore
import com.sendoracloud.sdk.internal.AuthTransport
import com.sendoracloud.sdk.internal.GuestBackupStore
import com.sendoracloud.sdk.internal.RecoveredSecureStore
import com.sendoracloud.sdk.internal.unknownOccupant
import com.sendoracloud.sdk.internal.HeldGuest
import com.sendoracloud.sdk.internal.HeldSlot
import com.sendoracloud.sdk.internal.PROJECT_CLAIM
import com.sendoracloud.sdk.internal.KnownDeviceTokens
import com.sendoracloud.sdk.internal.ProjectVerdict
import com.sendoracloud.sdk.internal.QuarantineSlot
import com.sendoracloud.sdk.internal.QuarantinedGuest
import com.sendoracloud.sdk.internal.StorageReadException
import com.sendoracloud.sdk.internal.RefreshCron
import com.sendoracloud.sdk.internal.RefreshSchedule
import com.sendoracloud.sdk.internal.SendoraCloudLogger
import com.sendoracloud.sdk.internal.decodeJwtPayload
import com.sendoracloud.sdk.internal.projectVerdict
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.net.URLEncoder
import java.security.SecureRandom
import kotlin.coroutines.CoroutineContext
import kotlin.random.Random
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Auth Service surface for the Android SDK — ADR-033 wave 1 (4.26.0): "One
 * Slot, Two Verbs".
 *
 *   - **Sign-in never carries the guest.** A credentialed sign-in from a guest
 *     device HOLDS the guest in a fixed on-device slot and switches; the server
 *     row survives. No request body ever carries `prevAnonRefreshToken`,
 *     `linkAnonymous` or `onCredentialInUse` (INV-3).
 *   - **Link is the only upgrade.** `signUp()`, `loginSocial(link = true)`,
 *     `signInWithPlayGames(link = true)`, `link*()` and the typed `link()` all
 *     go to `/me/link/…` on the current Bearer session — same `sub`; a collision
 *     is a typed result with nothing mutated; over an IDENTIFIED session they
 *     attach or error, never switch (INV-14).
 *   - **One slot, one writer.** `commit()` is the ONLY code that assigns the
 *     user / tokens, writes the frozen keys + `auth_session`, arms the refresh
 *     cron, decides the emitted event and tells the parent SDK the wipe reason
 *     (INV-1). Every public method is sugar for one row of the shared table
 *     (`packages/shared/src/auth-machine/transitions.ts`), replayed by
 *     `AuthMachineConformanceTest`.
 *   - **Proposal, then CAS.** A network call changes nothing until it succeeds,
 *     and its result is applied only if the session it was derived from is
 *     still current — the `sid` family for identity commits, the refresh token
 *     that was SENT for token commits (INV-2).
 *
 * All mutating public ops are serialized through a single Mutex so a UI
 * double-submit can't mint two anonymous users or interleave a signIn +
 * signOut. Tokens persist in `EncryptedSharedPreferences` only; when secure
 * storage is unavailable persistence FAILS instead of falling back to
 * plaintext.
 */

data class SendoraCloudAuthUser(
    val id: String,
    val email: String?,
    val emailVerified: Boolean,
    val name: String?,
    val isAnonymous: Boolean,
    /**
     * How this account was FIRST created (`signupMethod`, immutable) and how it
     * MOST RECENTLY authenticated (`lastLoginMethod`). Free-form provider tokens
     * (`password`/`anonymous`/`google`/`apple`/`gamecenter`/`playgames`/
     * `magic_link`/`passkey`/`oidc`/…). Read-only, display-only — never an
     * authorization signal. `null` against a backend older than s58.266, or for a
     * row created before it (backfilled on next sign-in). Defaulted so cached
     * users from a pre-4.8.0 build still construct. sdk-android 4.8.0+.
     */
    val signupMethod: String? = null,
    val lastLoginMethod: String? = null,
    /**
     * ADR-033 B17 (4.26.0) — the account's project pool, the same value as the
     * JWT `project` claim: a project UUID, or `null` for the ORG-WIDE pool
     * (SSO/SCIM accounts). ⚠ `null` is only meaningful when [projectKnown] is
     * true — a backend older than B17 never sends the field, and absent is not
     * the same answer as org-wide.
     */
    val project: String? = null,
    val projectKnown: Boolean = false,
)

/**
 * What a `link = true` sign-in should do when the credential you present already
 * belongs to ANOTHER account (4.15.0; re-based on ADR-033 in 4.26.0).
 *
 * Since 4.26.0 a collision exists only on the LINK path, and nothing is ever
 * destroyed by resolving it: [ADOPT] falls through to a plain switch into the
 * owning account — from a guest the guest is HELD on this device (see
 * [SendoraCloudAuth.heldGuests]); from an identified account nothing is held.
 * [REJECT], or null, fails with [SendoraCloudAuthError.CredentialInUse] so the
 * app can ask the player (the typed [LinkResult.CredentialInUse] from
 * [SendoraCloudAuth.link] is the richer form).
 *
 * ⚠ The field is never sent on the wire any more (INV-3) — it is a client
 * routing choice.
 */
enum class CredentialCollisionPolicy(val wire: String) {
    ADOPT("adopt"),
    REJECT("reject"),
}

/**
 * Closed set of auth failure categories (4.12.0). Branch on
 * [SendoraCloudAuthError.kind] instead of matching the ~20 raw codes the
 * backend and the transport between them can produce.
 *
 * ADR-033's two project-guard refusals (`SESSION_WITHHELD`, `PROJECT_MISMATCH`)
 * reuse [CONFIG] — this set is deliberately NOT widened (every SDK switches on
 * it); read [SendoraCloudAuthError.code] for the specific one.
 */
enum class SendoraCloudAuthErrorKind {
    NETWORK,
    SERVER,
    RATE_LIMITED,
    INVALID_CREDENTIAL,
    ACCOUNT_LOCKED,
    CREDENTIAL_IN_USE,

    /**
     * Refusing to unlink the ONLY way into this account (409). The account
     * would still exist and still hold the user's data with nothing able to
     * authenticate into it — permanent lockout. Add another credential first.
     */
    LAST_CREDENTIAL,
    /**
     * The credential is VALID; the authentication behind it is too old to
     * authorise a credential change (403 `RECENT_AUTH_REQUIRED`). NOT a bad
     * credential — re-run a sign-in the user already has and retry the SAME
     * call. `details.maxAgeSeconds` is the freshness window.
     */
    RECENT_AUTH_REQUIRED,
    ALREADY_IDENTIFIED,
    CANCELLED,
    CONFIG,
    UNKNOWN;

    /**
     * True when retrying the SAME input can plausibly succeed later, for this kind
     * in general. ⚠ [ACCOUNT_LOCKED] is true here but an individual error decides
     * with its wait: [SendoraCloudAuthError.retryable] is false for a lock with no
     * `retryAfterSeconds` (the 100-failure hard stop, which does not lift with time).
     */
    val retryable: Boolean
        get() = this == NETWORK || this == SERVER || this == RATE_LIMITED || this == ACCOUNT_LOCKED

    companion object {
        /**
         * Map a raw error code (+ HTTP status when known) onto the taxonomy.
         * Unknown codes fall back to a status-derived kind, then [UNKNOWN] — a
         * backend that adds a code this SDK has never heard of still classifies
         * sanely instead of being reported as retryable.
         */
        fun classify(code: String?, status: Int? = null): SendoraCloudAuthErrorKind {
            when (code) {
                "NETWORK_ERROR", "NETWORK_TIMEOUT" -> return NETWORK
                "PARSE_ERROR" -> return SERVER
                "RATE_LIMITED", "RATE_LIMIT", "RATE_LIMIT_EXCEEDED", "QUOTA_EXCEEDED" -> return RATE_LIMITED
                "ACCOUNT_LOCKED" -> return ACCOUNT_LOCKED
                "CREDENTIAL_IN_USE" -> return CREDENTIAL_IN_USE
                "LAST_CREDENTIAL" -> return LAST_CREDENTIAL
                // ⚠ A CODE arm, not a status one. The status block below maps
                // any >= 400 to INVALID_CREDENTIAL ("needs new input"), which is
                // the opposite of what a step-up refusal means.
                "RECENT_AUTH_REQUIRED" -> return RECENT_AUTH_REQUIRED
                "NOT_ANONYMOUS", "FORBIDDEN_NON_ANONYMOUS" -> return ALREADY_IDENTIFIED
                "PASSKEY_USER_CANCELLED", "GAME_CENTER_CANCELLED",
                "PLAY_GAMES_CANCELLED", "SSO_CANCELLED" -> return CANCELLED
                "GAME_CENTER_UNAVAILABLE", "PLAY_GAMES_UNAVAILABLE",
                "ENTITLEMENT_ERROR", "tier_required",
                // ADR-033 project guard + held-guest preconditions — client-side,
                // not retryable, the app must act (discard / restore / re-init).
                "SESSION_WITHHELD", "PROJECT_MISMATCH", "HELD_GUEST_LIMIT",
                "HELD_GUEST_PROJECT_MISMATCH", "AMBIGUOUS_HELD_GUEST",
                // s58.415 (G5): a slot verb named the CURRENT user — nothing sent.
                "SLOT_IS_CURRENT" -> return CONFIG
                // ADR-033 rev 3 §3.8 (`AUTH_DURABILITY_CODES`) — both RETRYABLE.
                "STORAGE_UNAVAILABLE" -> return NETWORK
                "QUARANTINE_UNRECOVERABLE" -> return SERVER
                "UNAUTHORIZED", "INVALID_CREDENTIALS", "INVALID_REFRESH_TOKEN",
                "EMAIL_OTP_INVALID", "MAGIC_LINK_INVALID", "PASSKEY_RP_MISMATCH",
                "NOT_SIGNED_IN" -> return INVALID_CREDENTIAL
            }
            if (status != null) {
                if (status == 429) return RATE_LIMITED
                if (status >= 500) return SERVER
                // 401/403/404/409/422 on an auth attempt all mean "this
                // credential/input will not work as-is" — the app must collect
                // something new.
                if (status >= 400) return INVALID_CREDENTIAL
            }
            return UNKNOWN
        }
    }
}

sealed class SendoraCloudAuthError(
    message: String,
    /**
     * Category of the failure — the field to branch on (4.12.0). See
     * [SendoraCloudAuthErrorKind]. Derived from [code] (+ HTTP status when
     * known); the error CLASSES are unchanged, so existing `when (err)` /
     * `is SendoraCloudAuthError.Unauthorized` checks keep working.
     */
    val kind: SendoraCloudAuthErrorKind,
    /** Raw backend/transport code when one reached the SDK, else null. */
    val code: String? = null,
    /** HTTP status when the failure came from a response (absent when offline). */
    val status: Int? = null,
    /**
     * Seconds to wait before retrying, when the server told us (429 backoff, or
     * an ACCOUNT_LOCKED cool-off). Absent means "no server-provided hint" — for
     * [SendoraCloudAuthErrorKind.ACCOUNT_LOCKED] specifically, absent means the
     * lock does NOT lift with time: reset the password, or sign in another way
     * (magic link, email code, social), to continue — and [retryable] is false.
     */
    val retryAfterSeconds: Int? = null,
) : Throwable(message) {
    /**
     * True when retrying the SAME input can plausibly succeed later. An
     * ACCOUNT_LOCKED error is retryable ONLY when the server said when the lock
     * lifts ([retryAfterSeconds]); the 100-failure hard stop carries none.
     */
    val retryable: Boolean
        get() = if (kind == SendoraCloudAuthErrorKind.ACCOUNT_LOCKED) retryAfterSeconds != null else kind.retryable

    class EmailAlreadyTaken(message: String, code: String? = null, status: Int? = null) :
        SendoraCloudAuthError(message, SendoraCloudAuthErrorKind.INVALID_CREDENTIAL, code, status)
    /** `signUp()` on a session already signed in with an identity (ADR-030 §4).
     *  Use `linkEmailPassword()` / `linkGoogle()` / … to add a credential to THIS
     *  account, or sign out first — do not create a second account. */
    class AlreadyIdentified(message: String, code: String? = null, status: Int? = null) :
        SendoraCloudAuthError(message, SendoraCloudAuthErrorKind.ALREADY_IDENTIFIED, code, status)
    /** A credential passed to `link*()` / a `link = true` sign-in is already
     *  attached to a DIFFERENT account (ADR-030 §2). Sendora never auto-merges
     *  two real accounts. `provider` / `collision` carry the B14 payload when
     *  the server sent one (4.26.0, additive). */
    class CredentialInUse(
        message: String,
        code: String? = null,
        status: Int? = null,
        val provider: String? = null,
        val collision: LinkCollision? = null,
    ) : SendoraCloudAuthError(message, SendoraCloudAuthErrorKind.CREDENTIAL_IN_USE, code, status)
    class Unauthorized(message: String, code: String? = null, status: Int? = null) :
        SendoraCloudAuthError(message, SendoraCloudAuthErrorKind.INVALID_CREDENTIAL, code, status)
    class Network(message: String) :
        SendoraCloudAuthError(message, SendoraCloudAuthErrorKind.NETWORK, "NETWORK_ERROR")
    class SecureStorageUnavailable(message: String) :
        SendoraCloudAuthError(message, SendoraCloudAuthErrorKind.CONFIG, "SECURE_STORAGE_UNAVAILABLE")

    // ── ADR-033 wave 1 (4.26.0) — all CONFIG unless noted; none retryable ──

    /**
     * The SDK is [AuthStatus.WITHHELD]: a stored session's JWT `project` claim
     * disagrees with `expectedProjectId`, and the verb you called is one of
     * those refused there. Nothing was sent, nothing was written. Exit via
     * [SendoraCloudAuth.discardWithheld] or relaunch with the matching key.
     */
    class SessionWithheld(message: String) :
        SendoraCloudAuthError(message, SendoraCloudAuthErrorKind.CONFIG, "SESSION_WITHHELD")
    /**
     * A session minted by THIS process (mint / sign-in / upgrade response)
     * carries the wrong `project` claim — a wrong-key build. Nothing was
     * installed; the minted refresh token was revoked; `status()` is unchanged.
     */
    class ProjectMismatch(message: String, val expectedProjectId: String, val actualProjectId: String?) :
        SendoraCloudAuthError(message, SendoraCloudAuthErrorKind.CONFIG, "PROJECT_MISMATCH")
    /**
     * Every held slot is full (K = 5) and the verb would need a free one
     * (`forceNew` at the cap), or no held guest is eligible for auto-restore
     * (all held when an account was deleted / project-withheld). Nothing
     * mutated: [SendoraCloudAuth.restoreHeldGuest] or
     * [SendoraCloudAuth.discardHeldGuest] one of them.
     */
    class HeldGuestLimit(message: String) :
        SendoraCloudAuthError(message, SendoraCloudAuthErrorKind.CONFIG, "HELD_GUEST_LIMIT")
    /** The held guest's `project` (recorded at hold) is not this build's project. Slot kept; no network. */
    class HeldGuestProjectMismatch(message: String, val slotProject: String?, val expectedProjectId: String?) :
        SendoraCloudAuthError(message, SendoraCloudAuthErrorKind.CONFIG, "HELD_GUEST_PROJECT_MISMATCH")
    /** Two or more guests are held and the verb was called without an `id`. Nothing mutated. */
    class AmbiguousHeldGuest(message: String) :
        SendoraCloudAuthError(message, SendoraCloudAuthErrorKind.CONFIG, "AMBIGUOUS_HELD_GUEST")
    /**
     * The held guest was presented and the server CONFIRMED it gone (`endReason` `deleted` — s58.415: the only verdict
     * that releases a guest's token; it was deleted|revoked|expired before). Slot released.
     * `code` is `HELD_GUEST_GONE` (step-2 T17 — it was lowercase `held_guest_gone` through 4.32, unlike RN / web / iOS).
     */
    class HeldGuestGone(message: String, val endReason: String?) :
        SendoraCloudAuthError(message, SendoraCloudAuthErrorKind.INVALID_CREDENTIAL, "HELD_GUEST_GONE")
    /**
     * The held guest's token was refused with a verdict that does NOT prove the
     * guest is gone (anything but `deleted`). Since s58.415 the token is MOVED to a
     * quarantine slot ([SendoraCloudAuth.getQuarantinedGuests] /
     * [SendoraCloudAuth.recoverQuarantinedGuest]); with the quarantine full it stays
     * in its held slot with `autoRestore = false`. Never thrown away; retry later.
     */
    class RestoreFailed(message: String, val endReason: String?) :
        SendoraCloudAuthError(message, SendoraCloudAuthErrorKind.SERVER, "restore_failed")
    /** `switchAccount()` re-fetched a credential that is not the one the player confirmed. Nothing mutated. */
    class CredentialChanged(message: String) :
        SendoraCloudAuthError(message, SendoraCloudAuthErrorKind.INVALID_CREDENTIAL, "credential_changed")
    /** The result landed after the session it was derived from changed (INV-2 CAS); it was dropped and its tokens revoked. */
    class Superseded(message: String) :
        SendoraCloudAuthError(message, SendoraCloudAuthErrorKind.CANCELLED, "SUPERSEDED")

    class Unknown(
        message: String,
        code: String? = null,
        status: Int? = null,
        retryAfterSeconds: Int? = null,
        kind: SendoraCloudAuthErrorKind = SendoraCloudAuthErrorKind.classify(code, status),
    ) : SendoraCloudAuthError(message, kind, code, status, retryAfterSeconds)
}

/**
 * Coerce anything thrown out of an auth operation into a typed
 * [SendoraCloudAuthError], so every failure a caller sees carries a
 * [SendoraCloudAuthError.kind] it can branch on.
 *
 * ⚠ The default MUST stay non-fatal. That is what makes the one-code
 * dead-refresh allow-list safe rather than merely lucky: an unmapped failure
 * classifies as [SendoraCloudAuthErrorKind.UNKNOWN] — not retryable, but never
 * "your token is dead" — so a new failure mode can only become session-fatal
 * through a deliberate edit. Firebase enforces the same rule at its HTTP
 * boundary.
 *
 * [CancellationException] never reaches here: every call site rethrows it
 * first. Turning a cancellation into a `Result.failure` would let a coroutine
 * the caller already abandoned run on and report, breaking every
 * structured-concurrency guarantee above the SDK.
 *
 * Android's transport does not surface a timeout as a throwable —
 * `ApiClient` wraps each call in `withTimeoutOrNull` and hands back null, which
 * [SendoraCloudAuth.parseError] already turns into
 * [SendoraCloudAuthError.Network]. The timeout family is mapped anyway because
 * the fallible work around the transport is not the transport: an
 * EncryptedSharedPreferences read against an invalidated Keystore key, a
 * host-supplied `onAnonymousWipe`. A stalled carrier network is the case an
 * offline-first app most needs to branch on, so it must not classify as
 * `UNKNOWN`.
 */
internal fun asAuthError(t: Throwable): SendoraCloudAuthError = when (t) {
    // Already typed — including EmailAlreadyTaken / AlreadyIdentified /
    // CredentialInUse, which shipped apps match by CLASS. Rewrapping those
    // would silently break every `is`-check written against them.
    is SendoraCloudAuthError -> t
    // SocketTimeoutException extends InterruptedIOException, so both the
    // connect and the read timeout land here.
    is java.io.InterruptedIOException,
    is java.util.concurrent.TimeoutException,
    -> SendoraCloudAuthError.Unknown(
        t.message ?: "Request timed out",
        code = "NETWORK_TIMEOUT",
        kind = SendoraCloudAuthErrorKind.NETWORK,
    )
    else -> SendoraCloudAuthError.Unknown(
        t.message ?: t.javaClass.simpleName,
        code = "UNKNOWN_ERROR",
        kind = SendoraCloudAuthErrorKind.UNKNOWN,
    )
}

/**
 * Detail handed to onDeviceTakeover subscribers. LEGACY after ADR-033: fires
 * only when the SERVER reports a retirement, which this SDK never requests
 * (no sign-in body carries a guest credential). Kept so installed listeners
 * compile and never fire for 4.26.0 sign-ins.
 */
data class DeviceTakeoverEvent(
    val retiredAnonUserId: String,
    val identifiedUserId: String,
    val at: Long,
)

/**
 * What happened to the guest ("anonymous") account this device presented, on a
 * sign-in that produced an identified session (s58.278). LEGACY after ADR-033:
 * a 4.26.0 sign-in never presents the guest, so the server always answers
 * [NONE]; the device-local answer is [SendoraCloudAuth.heldGuests].
 */
enum class AnonRetirementOutcome(val wire: String) {
    /** The guest row was deleted; its id arrives via onDeviceTakeover. */
    RETIRED("retired"),
    /** A guest token WAS sent and the guest was NOT retired — it still exists. */
    PRESERVED("preserved"),
    /** No guest token was sent; nothing to reconcile. */
    NONE("none");

    companion object {
        fun fromWire(raw: String?): AnonRetirementOutcome? =
            entries.firstOrNull { it.wire == raw }
    }
}

/**
 * Detail handed to [SendoraCloudAuth.onDeletionCancelled] subscribers (s58.269).
 * Fires once per sign-in that cancelled a pending self-service account deletion
 * within its grace window — the account is restored with the SAME user_id.
 */
data class DeletionCancelledEvent(
    val userId: String,
    val at: Long,
)

/**
 * Why the local session ended (4.12.0). Before this, a session that died in the
 * background emitted NOTHING — an app could not tell a deliberate sign-out apart
 * from an expired refresh token, and only discovered the difference when
 * `getAccessToken()` started returning null.
 *
 * - [USER]            — the app called `signOut()` (or `discardWithheld()`).
 * - [SESSION_EXPIRED] — the server rejected the stored refresh token. EVERY
 *                       dead verdict, whatever the server's detail: read
 *                       [AuthStateChange.SignedOut.endReason] (`revoked` /
 *                       `deleted` / `expired` / `reuse` / `unknown`) for that.
 *                       Transient network failures and rate limits do NOT
 *                       produce this.
 * - [ACCOUNT_DELETED] — `deleteAccount()` succeeded.
 * - [REVOKED] / [EVICTED] / [DELETED] — ⚠ emitted by 4.26.0 ONLY, never since
 *   4.26.1. 4.26.0 put the server's `endReason` here, which renamed "account
 *   deleted elsewhere" / "sessions revoked" (both SESSION_EXPIRED through
 *   4.25.0) and silently broke listeners matching SESSION_EXPIRED. Kept so code
 *   written against 4.26.0 still compiles. ⚠ Branch with an `else`.
 */
enum class AuthSignedOutReason(val wire: String) {
    USER("user"),
    SESSION_EXPIRED("session_expired"),
    ACCOUNT_DELETED("account_deleted"),
    REVOKED("revoked"),
    EVICTED("evicted"),
    DELETED("deleted"),
}

/**
 * A single auth-state transition (4.12.0; widened in 4.26.0 — ADR-033 INV-7
 * "events are confirmed transitions"). Subscribe with
 * [SendoraCloudAuth.onAuthStateChanged] — one stream covering everything.
 * [event] is the shared snake_case wire name. ⚠ `when` over this type MUST
 * have an `else` branch; members are added additively.
 */
sealed class AuthStateChange {
    abstract val event: String

    /** A session was established or replaced. `cause` is `null` only on the replay to a new subscriber. */
    data class SignedIn(val user: SendoraCloudAuthUser, val cause: AuthSignedInCause? = null) : AuthStateChange() {
        override val event: String get() = "signed_in"
    }
    /** `endReason` (4.26.1) = the server's own verdict on a dead refresh token (B11 wire value); `null` on USER / ACCOUNT_DELETED and from an older backend. */
    data class SignedOut(val reason: AuthSignedOutReason, val endReason: String? = null) : AuthStateChange() {
        override val event: String get() = "signed_out"
    }
    /** LEGACY — fires only when the server reports a retirement, which this SDK never requests. */
    data class DeviceTakeover(
        val user: SendoraCloudAuthUser?,
        val retiredAnonUserId: String,
    ) : AuthStateChange() {
        override val event: String get() = "device_takeover"
    }
    data class DeletionCancelled(val user: SendoraCloudAuthUser?) : AuthStateChange() {
        override val event: String get() = "deletion_cancelled"
    }
    /**
     * The settled boot state, exactly once per subscriber — INCLUDING `SIGNED_OUT`, `UNKNOWN` and `WITHHELD`.
     * [storageUnavailable] (rev 3, INV-17) ⇔ `UNKNOWN` because a storage READ is failing (a value the encrypted
     * store cannot decrypt right now): the session is NOT gone — do not mint; it is re-read when the device
     * unlocks / the app returns to the foreground / the next session verb runs. (A body property, not a
     * constructor parameter, so every 4.26.0 constructor / `copy` signature is unchanged.)
     */
    data class Initial(val status: AuthStatus, val user: SendoraCloudAuthUser?, val withheld: WithheldInfo? = null) : AuthStateChange() {
        override val event: String get() = "initial"
        var storageUnavailable: Boolean = false
            internal set
    }
    /** Same `sub`, a different user object (a link, an unlink, a refresh that changed the user, a claim). Never a `SignedIn`. */
    data class UserUpdated(val user: SendoraCloudAuthUser, val cause: AuthUserUpdatedCause) : AuthStateChange() {
        override val event: String get() = "user_updated"
    }
    /** A guest was moved into a held slot by a sign-in / `forceNew` mint / restore-over-guest. `count` = held slots now occupied. */
    data class GuestHeld(val userId: String, val count: Int) : AuthStateChange() {
        override val event: String get() = "guest_held"
    }
    /** A held slot was emptied; `reason` names the exit, `endReason` qualifies [GuestReleasedReason.DEAD]. */
    data class GuestReleased(val userId: String, val reason: GuestReleasedReason, val endReason: String? = null) : AuthStateChange() {
        override val event: String get() = "guest_released"
    }
    /** An in-process transition INTO `WITHHELD` (a refresh answered with a mismatching `project`). Never replayed. */
    data class SessionWithheld(val expectedProjectId: String, val actualProjectId: String?, val userId: String) : AuthStateChange() {
        override val event: String get() = "session_withheld"
        val reason: String get() = "project_mismatch"
    }
    /**
     * (ADR-033 rev 3; s58.415 G1) A guest's token came back dead with any verdict but a server-CONFIRMED `deleted`
     * (`reuse`, `revoked`, `expired`, `unknown`, or none — reported as `"unknown"` here): it was moved to a quarantine
     * slot (never auto-restored) instead of being thrown away. For the CURRENT guest it is followed by
     * `SignedOut(SESSION_EXPIRED, endReason)`; for a held guest by `GuestReleased(DEAD, endReason)`. An occupant the SDK
     * could not determine is named `unknown:<16 hex>`. [SendoraCloudAuth.recoverQuarantinedGuest] /
     * [SendoraCloudAuth.discardQuarantinedGuest].
     */
    data class GuestQuarantined(val userId: String, val endReason: String = "reuse") : AuthStateChange() {
        override val event: String get() = "guest_quarantined"
    }
}

/** What the parent SDK must do when the auth slot is cleared (the `onAnonymousWipe` effect sink, one column of the commit table). */
data class AuthWipeEffects(
    /** Rotate the analytics anonymous id — only at a person boundary (explicit signOut, reset, account deletion). */
    val rotateDeviceId: Boolean,
    /** Drop the queued analytics events — only on account deletion and reset (s58.353). */
    val clearQueue: Boolean,
    /** Forget the persisted analytics `user_id`. False for `discardWithheld()`, which keeps it. */
    val clearUserId: Boolean,
)

/** Init-time machine options, resolved by `SendoraCloud.init` from [SendoraCloudConfig]. */
internal data class AuthMachineConfig(
    val projectId: String? = null,
    val expectedProjectId: String? = null,
    val autoRestoreHeldGuest: Boolean = true,
    /**
     * (s58.415, G3) The configured API base URL's origin ([com.sendoracloud.sdk.internal.apiOrigin]). Stamped on the
     * session record and every slot; a stored token of another origin is never sent here. `null` = no binding (tests).
     */
    val origin: String? = null,
)

class SendoraCloudAuth internal constructor(
    private val client: AuthTransport,
    private val storage: AuthStore,
    private val onIdentityChange: (String?) -> Unit,
    /** The parent SDK's effect sink for a cleared slot (anon-id rotation, queue, `user_id`). */
    private val onAnonymousWipe: suspend (AuthWipeEffects) -> Unit,
    private val machine: AuthMachineConfig = AuthMachineConfig(),
    /** ADR-033 2c: nulls the parent's analytics user id IN MEMORY only; the persisted `user_id` is untouched. */
    private val onIdentityWithheld: () -> Unit = {},
    cron: RefreshCron? = null,
    private val clock: () -> Long = { System.currentTimeMillis() },
    background: ((suspend () -> Unit) -> Unit)? = null,
    /** Test seam: every emission, synchronously, in order — the listener fan-out stays asynchronous. */
    private val eventSink: ((AuthStateChange) -> Unit)? = null,
    /** (rev 3) Test seam: the wait between STORAGE_UNAVAILABLE re-reads (production: `delay`). */
    private val sleep: suspend (Long) -> Unit = { delay(it) },
    /** (rev 3) Test seam: run the block after `delayMs` (the INV-16 grace retries, the marker's immediate refresh). */
    schedule: ((Long, suspend () -> Unit) -> Unit)? = null,
    /**
     * (rev 3, step-2 T16) Where every public verb runs — its synchronous `commit()` writes included. Production: the IO
     * dispatcher, so an app calling `getAccessToken()` / `signOut()` from `lifecycleScope` (Main) never fsyncs on the
     * main thread (StrictMode `DiskWriteViolation`, jank → ANR on slow eMMC).
     */
    private val io: CoroutineContext = Dispatchers.IO,
    /**
     * (rev 3, step-2 T2) Is the device's user unlocked right now (`UserManager.isUserUnlocked`)? A read that keeps
     * failing for the whole `STORAGE_UNAVAILABLE_QUEUE_MS` window while this is true is PERMANENT (an
     * EncryptedSharedPreferences per-value decrypt failure is deterministic: same bytes, same in-memory keyset).
     */
    private val deviceUnlocked: () -> Boolean = { true },
    /**
     * (s58.415, D3) Where a GUEST's session (and the held / quarantined guests) is backed up — Google Block Store in
     * production, a fake in the JVM suites; `null` = no backup. Best effort: it never blocks or fails an auth verb.
     */
    private val backup: GuestBackupStore? = null,
    /**
     * (4.34.0, INV-18) Is the app process in the foreground (`ProcessLifecycleOwner` at least STARTED)? A refresh the
     * SDK starts on its own — the 60 s tick — starts only then. Production: `SendoraCloud`'s `ForegroundState`; the
     * default (`true`) is for the JVM suites that do not exercise it.
     */
    private val foreground: () -> Boolean = { true },
) {
    // ─── the ONE slot (§3.2) ────────────────────────────────────────────────
    private sealed class AuthSlot {
        object Empty : AuthSlot()
        data class Session(val record: AuthRecord) : AuthSlot()
        /** LIMBO_A / unreadable claim: a refresh token is on disk, the identity is not settled. */
        data class Limbo(val refreshToken: String, val accessToken: String?, val expiresAt: Long, val user: SendoraCloudAuthUser?) : AuthSlot()
        /** A stored session refused by the project guard (or, s58.415, its origin) — in memory only, never persisted (§3.2). */
        data class Withheld(val refreshToken: String, val accessToken: String?, val expiresAt: Long, val info: WithheldInfo, val origin: String? = null) : AuthSlot()
    }

    @Volatile private var slot: AuthSlot = AuthSlot.Empty
    /** The K physical held slots, in storage order; `null` = free. An unparseable slot is KEPT (non-null raw, null parse). */
    private val heldSlots: Array<HeldSlot?> = arrayOfNulls(AuthKeys.HELD_SLOT_KEYS.size)
    /** B15 pending-report flag (non-secret, lives in `auth_session`). */
    @Volatile private var heldReportPending: List<String> = emptyList()
    /**
     * True once the constructor finished hydrating. `status()` is `UNKNOWN`
     * before that; `authStateReady()` resolves after it and NEVER waits on the
     * network.
     */
    @Volatile private var hydrated = false
    /**
     * Set once we have PROOF the device clock runs fast: a token the server
     * minted SECONDS AGO already reads past its own `exp`. A fresh token is
     * never genuinely expired, so the clock we measured it with is the liar.
     * Releases the `exp` guard for this process.
     *
     * ⚠ NEVER PERSIST. Re-learned for the cost of one refresh, and a stored
     * "clock is fast" belief would outlive the correction that made it false —
     * the same stale-frame bug this guard closes, one level up.
     *
     * ⚠ Without it the `exp` guard alone is a REFRESH LOOP on any clock fast by
     * more than the token TTL: every freshly-minted token reads as already
     * expired, so every call refreshes. Measured on the React Native reference
     * implementation at 10 reads -> 10 refreshes.
     */
    @Volatile private var clockSkewConfirmed = false
    /** §3.3 scheduling rule: the proactive cron does not start a refresh while an identity attempt is pending. */
    @Volatile private var identityAttemptPending = false
    private val mutex = Mutex()
    private val refreshMutex = Mutex()
    private val settleWaiters = mutableListOf<CompletableDeferred<Unit>>()
    // s58.116 — inline device-takeover listeners. UUID-keyed so
    // callers can unsubscribe via the returned lambda.
    private val takeoverListeners = java.util.concurrent.ConcurrentHashMap<java.util.UUID, (DeviceTakeoverEvent) -> Unit>()
    @Volatile private var lastTakeover: DeviceTakeoverEvent? = null
    private val deletionCancelledListeners = java.util.concurrent.ConcurrentHashMap<java.util.UUID, (DeletionCancelledEvent) -> Unit>()
    @Volatile private var lastDeletionCancelled: DeletionCancelledEvent? = null
    @Volatile private var lastAnonRetirement: AnonRetirementOutcome? = null
    // 4.12.0 — single auth-state stream. Same UUID-keyed posture as the two
    // listeners above; those keep firing unchanged alongside it.
    private val authStateListeners = java.util.concurrent.ConcurrentHashMap<java.util.UUID, (AuthStateChange) -> Unit>()
    // Long-lived coroutine scope for the proactive-refresh cron (s58.73), the
    // ordered listener fan-out and fire-and-forget calls. SupervisorJob so a
    // single failure doesn't kill the loop.
    private val scope = CoroutineScope(Dispatchers.IO + SupervisorJob())
    private val refreshSafetyMs = 30_000L
    private val cron: RefreshCron = cron ?: CoroutineRefreshCron(scope)
    private val background: (suspend () -> Unit) -> Unit = background ?: { block -> scope.launch { runCatching { block() } } }
    /** Ordered fan-out: a channel consumed by ONE coroutine, so listeners see events in emission order. */
    private val emissions = Channel<Pair<AuthStateChange, List<(AuthStateChange) -> Unit>>>(Channel.UNLIMITED)
    private val schedule: (Long, suspend () -> Unit) -> Unit = schedule ?: { ms, block -> scope.launch { delay(ms); runCatching { block() } } }

    // ─── ADR-033 rev 3 §3.8 durability state (declared BEFORE `init`: hydrate reads it) ──────────
    /** The Q quarantine slots, in storage order; `null` = free; `parsed == null` = RESERVED (unreadable / unparseable). */
    private val quarantineSlots: Array<QuarantineSlot?> = arrayOfNulls(AuthKeys.QUARANTINE_SLOT_KEYS.size)
    /** INV-17: a session key's READ is failing — `status()` is UNKNOWN, nothing is written or removed, nothing minted. */
    @Volatile private var storageUnavailable = false
    /** INV-16: a rotated pair is installed in memory but its write has not confirmed; the marker stays on disk. */
    @Volatile private var pendingCommit = false
    /** INV-16 (C): the grace-retry schedule of one refresh ATTEMPT of `sent` (step-2 T1: a new attempt starts a new one). */
    private class GraceRetry(val sent: String, val firstAt: Long) { @Volatile var armed = false }
    @Volatile private var graceRetry: GraceRetry? = null
    private val hydrateLock = Any()
    /** (step-2 T9) `signOut()` was called while a session read was failing: executed once storage is readable. */
    @Volatile private var deferredSignOut = false
    /**
     * (step-2 T2) Slot keys given up as permanently unreadable: hydrate reads them as ABSENT, and their bytes are
     * never removed by the SDK (a clear skips them) — only a new session's write replaces them.
     */
    private val permanentlyUnreadable: MutableSet<String> = java.util.Collections.synchronizedSet(mutableSetOf())
    /**
     * (s58.415, Batch C2 — Codex #3) Keys given up as unreadable that NOTHING may be written over: ten seconds of failed
     * reads on an unlocked device do not prove the bytes are not a guest's only credential. Every session-installing verb
     * re-reads them first ([guardGivenUpKeys]); only a re-read that succeeds (→ re-hydrate) or an EXPLICIT `signOut()`
     * (the user authorised replacing that session) lifts the guard.
     */
    private val overwriteGuard: MutableSet<String> = java.util.Collections.synchronizedSet(mutableSetOf())
    /** (step-2 T2) The slot keys whose read failed at the last hydrate. */
    @Volatile private var sessionReadErrors: Set<String> = emptySet()
    /**
     * (step-2, review M7) Back-off of the CURRENT session's refresh after a transient failure (1, 2, 4 … 30 s, never
     * shorter than the server's wait): an app-triggered refresh inside it sends nothing. The scheduled grace retries
     * are exempt (they ARE the schedule). Reset by any answer that settles the token.
     */
    @Volatile private var refreshFailureCount = 0
    @Volatile private var refreshCooldownUntil = 0L
    /** (step-2 T8) Held / quarantine slots whose rotated token is in memory but not confirmed on disk — re-written, never re-rotated. */
    private val pendingHeldWrites: MutableSet<Int> = java.util.Collections.synchronizedSet(mutableSetOf())
    private val pendingQuarantineWrites: MutableSet<Int> = java.util.Collections.synchronizedSet(mutableSetOf())

    // ─── s58.415 zero guest-loss state (declared BEFORE `init`: hydrate reads it) ──────────
    /** (G6) A minted session's write did not confirm: its mint key is cleared when the pending commit lands. */
    @Volatile private var mintKeyClearPending = false
    /** (D3) Hydrate found no local session and the Block Store backup has not been read yet: NOTHING is written to it. */
    @Volatile private var backupRestorePending = false
    /** (D3) The backup was read (and its guests imported) in this process. */
    @Volatile private var backupReconciled = false
    /** (D3) A backup sync is scheduled (coalesces bursts of commits into one write). */
    private val backupScheduled = AtomicBoolean(false)
    /** (D3) Serialises the syncs: whichever runs last snapshots the latest state. */
    private val backupMutex = Mutex()

    init {
        scope.launch {
            for ((change, listeners) in emissions) {
                for (fn in listeners) runCatching { fn(change) }
            }
        }
        hydrate()
    }

    // ─── status & synchronous readers ──────────────────────────────────────

    /**
     * The settled client state (ADR-033 §3.2). `UNKNOWN` ≠ `SIGNED_OUT` ≠
     * `WITHHELD`: [currentUser] is `null` in all three, so this is the ONLY
     * way to tell them apart. ⚠ Branch with an `else`.
     */
    fun status(): AuthStatus {
        if (!hydrated) return AuthStatus.UNKNOWN
        // rev 3, INV-17: an unreadable store is UNKNOWN (never SIGNED_OUT — the session may be right there).
        if (storageUnavailable) return AuthStatus.UNKNOWN
        return when (val s = slot) {
            AuthSlot.Empty -> AuthStatus.SIGNED_OUT
            is AuthSlot.Limbo -> AuthStatus.UNKNOWN
            is AuthSlot.Withheld -> AuthStatus.WITHHELD
            is AuthSlot.Session -> if (s.record.user.isAnonymous) AuthStatus.ANONYMOUS else AuthStatus.IDENTIFIED
        }
    }

    /**
     * Resolves after hydrate with the settled status — possibly `UNKNOWN`
     * (offline with an unreadable record) or `WITHHELD`. Never waits on the
     * network; on Android hydrate runs in the constructor, so this is immediate.
     */
    suspend fun authStateReady(): AuthStatus = status()

    /** Alias kept: the current user, `null` in `UNKNOWN` / `SIGNED_OUT` / `WITHHELD`. */
    val currentUser: SendoraCloudAuthUser? get() = (slot as? AuthSlot.Session)?.record?.user

    /** Synchronous read — returns whatever's cached, even if expired; `null` in `WITHHELD`.
     *  Prefer `getAccessToken()` for transparent refresh. */
    val accessToken: String?
        get() = when (val s = slot) {
            is AuthSlot.Session -> s.record.accessToken
            is AuthSlot.Limbo -> s.accessToken
            else -> null
        }

    /**
     * The stored refresh token (an integrator journalling it before a sign-in
     * no longer needs to — the SDK holds a replaced guest itself). `null` in
     * `SIGNED_OUT` and `WITHHELD`.
     */
    fun getRefreshToken(): String? = when (val s = slot) {
        is AuthSlot.Session -> s.record.refreshToken
        is AuthSlot.Limbo -> s.refreshToken
        else -> null
    }

    /**
     * Every held guest on this device, newest first, tokens never exposed. Best-effort (§3.2). (s58.415, G5 / G3) Never
     * the CURRENT user, never a slot of another API origin (reserved — it is never presented here).
     */
    fun heldGuests(): List<HeldGuestSummary> =
        heldSlots.mapNotNull { it?.parsed }
            .filter { it.userId != currentUser?.id && originMatches(it.origin) }
            .sortedByDescending { it.heldAt }
            .map { HeldGuestSummary(it.userId, it.heldAt, it.autoRestore, it.project) }

    /** The newest held guest, or `null`. */
    fun heldGuest(): HeldGuestSummary? = heldGuests().firstOrNull()

    /** Why the stored session is being refused, while `status() == WITHHELD`; else `null`. */
    fun withheld(): WithheldInfo? = (slot as? AuthSlot.Withheld)?.info

    /** Lockstep spelling of [heldGuests] (RN / web / ADR-033 §3.5 `getHeldGuests()`). */
    fun getHeldGuests(): List<HeldGuestSummary> = heldGuests()

    /** Lockstep spelling of [heldGuest] (`getHeldGuest()`). */
    fun getHeldGuest(): HeldGuestSummary? = heldGuest()

    /** Lockstep spelling of [withheld] (`getWithheld()`). */
    fun getWithheld(): WithheldInfo? = withheld()

    /**
     * (ADR-033 rev 3 §3.8) Guests whose CURRENT session came back `reuse`: their refresh token was spent and the
     * successor never reached this device. Newest first; tokens never exposed. They are never auto-restored and
     * never refreshed in the background — [recoverQuarantinedGuest] / [discardQuarantinedGuest] reach them.
     */
    fun getQuarantinedGuests(): List<QuarantinedGuestSummary> =
        quarantineSlots.mapNotNull { it?.parsed }
            .filter { it.userId != currentUser?.id && originMatches(it.origin) }
            .sortedByDescending { it.quarantinedAt }
            .map { QuarantinedGuestSummary(it.userId, it.quarantinedAt, it.project) }

    // ─── access token (two-deadline guard, s58.281 — unchanged) ────────────

    /**
     * The cached-token guard, and the only place the two deadlines are
     * combined. Both must agree before a cached token is served:
     *
     *  1. the locally-tracked deadline (`now + expiresIn` at mint) — immune to
     *     a constantly-wrong clock, blind to a clock that MOVES;
     *  2. the token's own `exp` — immune to a clock that moves, wrong by the
     *     full offset on a constantly-wrong clock.
     *
     * Guard 2 is released once [clockSkewConfirmed] proves which failure mode
     * we are in. Reported by Word Hurdle with a token 1929s past its `exp`.
     */
    private fun canServeToken(token: String?, expiresAt: Long, nowMs: Long): Boolean {
        if (token.isNullOrEmpty() || expiresAt <= 0L) return false
        if (nowMs >= expiresAt - refreshSafetyMs) return false
        if (clockSkewConfirmed) return true
        return accessTokenExpIsFuture(token, nowMs)
    }

    private fun currentTokenAndDeadline(): Pair<String?, Long> = when (val s = slot) {
        is AuthSlot.Session -> s.record.accessToken to s.record.expiresAt
        is AuthSlot.Limbo -> s.accessToken to s.expiresAt
        else -> null to 0L
    }

    /** Guard 1 alone: does the locally-tracked deadline still claim life? */
    private fun trackedDeadlineAlive(nowMs: Long): Boolean {
        val (token, exp) = currentTokenAndDeadline()
        return !token.isNullOrEmpty() && exp > 0L && nowMs < exp - refreshSafetyMs
    }

    /** True when a cached token is unusable ONLY because `exp` contradicts a tracked deadline that still claims life. */
    private fun deadlinesDisagree(nowMs: Long): Boolean {
        val (token, exp) = currentTokenAndDeadline()
        return trackedDeadlineAlive(nowMs) && !canServeToken(token, exp, nowMs)
    }

    private fun learnClockSkewFrom(freshToken: String, nowMs: Long) {
        if (!accessTokenExpIsFuture(freshToken, nowMs)) clockSkewConfirmed = true
    }

    /**
     * Refresh — and when the two deadlines disagree, let the token that comes
     * back say which one was lying.
     *
     * ⚠ THE TIMING IS THE MECHANISM, and the obvious placement is wrong.
     * Probing at every mint site looks equivalent and is not: in the reported
     * failure the token was MINTED while the clock was fast and only read after
     * the correction, so a mint-time probe records "clock is fast" and then
     * waves through the very token the guard exists to refuse. Probing only on
     * a refresh performed BECAUSE `exp` contradicted a live tracked deadline
     * separates the cases.
     */
    private suspend fun refreshAndReconcile(nowMs: Long, staleToken: String? = null): String? {
        val reconciling = deadlinesDisagree(nowMs)
        val token = refreshAccessToken(staleToken)
        if (reconciling && !token.isNullOrEmpty()) {
            learnClockSkewFrom(token, clock())
        }
        return token
    }

    /**
     * Returns a non-expired access token, refreshing single-flight when the
     * cached one is past expiry (or when the two deadlines disagree). Also
     * drives the single gap-fill refresh of an `UNKNOWN` record. `null` when
     * signed out and — ADR-033 2c — in `WITHHELD`: a withheld session's tokens
     * are never served, never refreshed.
     *
     * @param forceRefresh skip the cache when the caller has out-of-band
     *   evidence that the tracked deadline is wrong (it decoded `exp` itself,
     *   or ate a 401). Does NOT bypass the refresh mutex or the backoff
     *   cooldown.
     */
    @JvmOverloads
    suspend fun getAccessToken(forceRefresh: Boolean = false): String? = guardedValue {
        when (slot) {
            is AuthSlot.Withheld, AuthSlot.Empty -> return@guardedValue null
            else -> Unit
        }
        val nowMs = clock()
        val (token, expiresAt) = currentTokenAndDeadline()
        // UNKNOWN (LIMBO_A / unreadable claim) never serves its cached token: the
        // identity behind it is not settled, so the call IS the gap-fill.
        val settled = slot is AuthSlot.Session
        if (settled && !forceRefresh && canServeToken(token, expiresAt, nowMs)) return@guardedValue token
        // `forceRefresh` names the token the caller distrusts, so the re-check
        // under the refresh mutex cannot hand that same token straight back
        // (the pre-4.26.0 re-check did, which made `forceRefresh` a no-op on a
        // token whose deadline still claimed life). A rotation that landed
        // meanwhile is a DIFFERENT token and is served without a second refresh.
        refreshAndReconcile(nowMs, staleToken = if (forceRefresh || !settled) token ?: STALE_NONE else null)
    }

    // ─── listeners ─────────────────────────────────────────────────────────

    /**
     * Register a callback fired when the backend retires an anon
     * `user_id` during a signin on this device. Returns an unsubscribe lambda.
     *
     * ⚠ LEGACY after ADR-033 (4.26.0). A 4.26.0 sign-in never presents the
     * guest's refresh token, so the server never retires a guest for it:
     * signIn / loginSocial / **signInWithPlayGames** / challengeMfa /
     * verifyMagicLink / verifyEmailOtp / passkey authenticate all HOLD a
     * replaced guest on this device instead (`AuthStateChange.GuestHeld`,
     * [heldGuests]). The listener stays registered and compiles; it fires only
     * if the SERVER reports a retirement (`retiredAnonUserId` on a response),
     * which happens for pre-4.26.0 installs only. Read [heldGuests] for the
     * device-local answer. For server-pipeline cleanup subscribe to the
     * `auth.device_takeover` webhook (legacy installs) and `auth.user_merged`.
     */
    fun onDeviceTakeover(listener: (DeviceTakeoverEvent) -> Unit): () -> Unit {
        val key = java.util.UUID.randomUUID()
        takeoverListeners[key] = listener
        return { takeoverListeners.remove(key) }
    }

    /** The most recent takeover the SDK observed in this session, or null if none. */
    fun getLastDeviceTakeover(): DeviceTakeoverEvent? = lastTakeover

    /**
     * Internal — fired only when a response carries `retiredAnonUserId`, which
     * a 4.26.0 request never causes. Validates UUID shape before firing (a
     * tampered value handed to a path-interpolating listener is an injection
     * sink in the host app).
     */
    internal fun fireDeviceTakeover(retiredAnonUserId: String, identifiedUserId: String) {
        if (retiredAnonUserId.isEmpty()) return
        if (!isCanonicalUuid(retiredAnonUserId)) return
        val evt = DeviceTakeoverEvent(
            retiredAnonUserId = retiredAnonUserId,
            identifiedUserId = identifiedUserId,
            at = clock(),
        )
        lastTakeover = evt
        for (fn in takeoverListeners.values.toList()) {
            runCatching { fn(evt) }
        }
    }

    /**
     * Subscribe to deletion-cancelled events (s58.269): fires when a sign-in
     * cancelled a pending self-service account deletion within its grace window
     * (the account is restored, same user_id). Also surfaced as
     * [SignInResult.Done.reactivated]. Returns an unsubscribe function.
     */
    fun onDeletionCancelled(listener: (DeletionCancelledEvent) -> Unit): () -> Unit {
        val key = java.util.UUID.randomUUID()
        deletionCancelledListeners[key] = listener
        return { deletionCancelledListeners.remove(key) }
    }

    /** The most recent deletion-cancelled event this session, or null. */
    fun getLastDeletionCancelled(): DeletionCancelledEvent? = lastDeletionCancelled

    /**
     * What the last sign-in did with this device's guest account, or null if no
     * sign-in has happened this session (s58.278). LEGACY: a 4.26.0 sign-in
     * never presents the guest, so the server answers [AnonRetirementOutcome.NONE];
     * the replaced guest is in [heldGuests].
     */
    fun getLastAnonRetirement(): AnonRetirementOutcome? = lastAnonRetirement

    internal fun fireDeletionCancelled(identifiedUserId: String) {
        val evt = DeletionCancelledEvent(userId = identifiedUserId, at = clock())
        lastDeletionCancelled = evt
        for (fn in deletionCancelledListeners.values.toList()) {
            runCatching { fn(evt) }
        }
    }

    /**
     * Subscribe to every auth-state transition — the single stream that answers
     * "what happened to my session?". Returns an unsubscribe lambda.
     *
     * Replays the settled boot state to the new subscriber exactly once as
     * [AuthStateChange.Initial] — INCLUDING `SIGNED_OUT`, `UNKNOWN` and
     * `WITHHELD`, which the 4.12.0 replay could not express — and, when a
     * session is on disk, the legacy [AuthStateChange.SignedIn] replay the
     * 4.12.0 contract documented (ADR-023: never remove an emission a
     * subscriber may key on). Nothing is ever emitted before hydrate completes.
     *
     * A FAILED attempt emits nothing — the session is unchanged, so there is no
     * transition to report. A rotation emits nothing. Listeners are best-effort
     * (a throwing listener is swallowed), dispatched OFF the caller's coroutine
     * in emission order, and never affect auth state. This is a transition
     * stream, not a health signal (s58.355 A6).
     */
    fun onAuthStateChanged(listener: (AuthStateChange) -> Unit): () -> Unit {
        val key = java.util.UUID.randomUUID()
        authStateListeners[key] = listener
        if (hydrated) {
            val user = currentUser
            val initial = AuthStateChange.Initial(status(), user, withheld()).also { it.storageUnavailable = storageUnavailable }
            runCatching { listener(initial) }
            user?.let { runCatching { listener(AuthStateChange.SignedIn(it)) } }
        }
        return { authStateListeners.remove(key) }
    }

    /**
     * Fan a state change out to subscribers. Never throws. Dispatched OFF the
     * caller's coroutine because every emission site runs while `mutex` is
     * held: a listener that calls back into any suspend auth method would
     * otherwise deadlock permanently. Order is preserved (one consumer).
     */
    private fun emitAuthState(change: AuthStateChange) {
        eventSink?.invoke(change)
        val snapshot = authStateListeners.values.toList()
        if (snapshot.isEmpty()) return
        emissions.trySend(change to snapshot)
    }

    // ═══════════════════════════════════════════════════════════════════════
    // MINT (§3.3 rows 6–11)
    // ═══════════════════════════════════════════════════════════════════════

    /**
     * Return the session this device already holds, or establish one.
     *
     *  - `ANONYMOUS` / `IDENTIFIED` → the current user, no network (the 1.29 /
     *    4.25.0 A2 guard as one table row). `forceNew = true` is the single
     *    explicit replace: a current GUEST is HELD on this device
     *    (`GuestHeld`), an identified account is left server-side, and a fresh
     *    guest is minted.
     *  - `SIGNED_OUT` → with `autoRestoreHeldGuest` (default) and an eligible
     *    held guest, the NEWEST one is RESTORED instead of minting — visibly:
     *    `SignedIn(cause = RESTORE)` then `GuestReleased(RESTORED)`. A held
     *    guest the server reports gone is released (`GuestReleased(DEAD)`) and
     *    the next is tried; none left → a fresh mint in the same call, so this
     *    never resolves without a session because of a dead slot. Otherwise
     *    `POST /anonymous` (with a per-attempt `mintKey`, so a retry after a
     *    process death gets the same guest back).
     *  - `UNKNOWN` → QUEUED until the single gap-fill refresh settles the
     *    status (offline it waits; it never mints over an unsettled record).
     *  - `WITHHELD` → rejects `SESSION_WITHHELD`.
     *
     * The held-slot bound is enforced HERE: T = held + (current guest ? 1 : 0)
     * ≤ 5. `forceNew` at the cap, or no eligible guest at the cap, fails with
     * [SendoraCloudAuthError.HeldGuestLimit] and mutates nothing — the one boot
     * corner that does not self-heal (§8-Q22): restore or discard a held guest.
     */
    suspend fun signInAnonymously(
        name: String? = null,
        metadata: Map<String, Any>? = null,
        forceNew: Boolean = false,
    ): Result<SendoraCloudAuthUser> {
        awaitSettledIfUnknown()?.let { return Result.failure(it) }
        return serialize {
            if (!storage.isSecureAvailable) {
                return@serialize Result.failure(SendoraCloudAuthError.SecureStorageUnavailable(
                    "EncryptedSharedPreferences unavailable — refusing to mint a session that can't be persisted securely"
                ))
            }
            rejectIfWithheld()?.let { return@serialize Result.failure(it) }
            val existing = currentUser
            if (!forceNew && existing != null) {
                return@serialize Result.success(existing)
            }
            // (s58.415, D3) A fresh install / new phone: read the Block Store backup BEFORE any mint — a guest found there
            // lands in a held slot and the auto-restore below brings it back (refresh first; a cloned token's `reuse`
            // quarantines it, never destroys it). Best effort: a failed read never blocks the mint.
            reconcileBackupIfPending()
            when (status()) {
                AuthStatus.UNKNOWN -> Result.failure(SendoraCloudAuthError.Network("Session state is unknown — the stored session could not be refreshed"))
                AuthStatus.ANONYMOUS, AuthStatus.IDENTIFIED -> {
                    // `mint.force_new_at_cap`: T = |held| + (current anonymous ? 1 : 0).
                    // At T == K the current guest has no free slot to be HELD in.
                    if (totalGuests() >= HELD_CAPACITY) {
                        return@serialize Result.failure(heldLimitError())
                    }
                    mintFresh(name, metadata, holdCurrentGuest = true)
                }
                else -> if (forceNew) {
                    if (totalGuests() >= HELD_CAPACITY) Result.failure(heldLimitError()) else mintFresh(name, metadata, holdCurrentGuest = false)
                } else {
                    mintOrRestore(name, metadata)
                }
            }
        }
    }

    /** Alias of [signInAnonymously] with no options — "make sure I have a session". */
    suspend fun ensureSession(): Result<SendoraCloudAuthUser> = signInAnonymously()

    /** The `SIGNED_OUT | MINT` rows: restore the newest eligible held guest, else mint. */
    private suspend fun mintOrRestore(name: String?, metadata: Map<String, Any>?): Result<SendoraCloudAuthUser> {
        val eligible = eligibleHeldIndicesNewestFirst()
        val held = heldCount()
        if (eligible.isEmpty()) {
            return if (held >= HELD_CAPACITY) Result.failure(heldLimitError()) else mintFresh(name, metadata, holdCurrentGuest = false)
        }
        if (!machine.autoRestoreHeldGuest && held < HELD_CAPACITY) {
            return mintFresh(name, metadata, holdCurrentGuest = false)
        }
        for (index in eligible) {
            when (val r = restoreSlot(index)) {
                is RestoreOutcome.Restored -> return Result.success(r.user)
                // Released (dead) or kept (reuse / absent endReason / project claim
                // learned on the response): try the next-newest eligible slot.
                is RestoreOutcome.Dead, is RestoreOutcome.Kept, is RestoreOutcome.Mismatch -> continue
                is RestoreOutcome.Failed -> return Result.failure(r.error)
            }
        }
        return if (heldCount() >= HELD_CAPACITY) Result.failure(heldLimitError()) else mintFresh(name, metadata, holdCurrentGuest = false)
    }

    /** `POST /anonymous` (+ B10 `mintKey`) → ProjectGuard on the response → install (`SignedIn(MINT)`). */
    private suspend fun mintFresh(name: String?, metadata: Map<String, Any>?, holdCurrentGuest: Boolean): Result<SendoraCloudAuthUser> =
        identityAttempt { expect ->
            // (s58.415, G6 / Android R5) The mint key is this attempt's only durable handle on the guest the server is about
            // to create: it is written and CONFIRMED before `/anonymous`, or nothing is minted.
            val mintKey = storage.plainGet(AuthKeys.MINT_KEY) ?: newMintKey().also {
                if (!commit(AuthTx.MintKey(it))) {
                    // SharedPreferences keeps a failed commit's value in MEMORY: drop it, so the next attempt never mistakes
                    // an unconfirmed key for a durable one.
                    storage.plainCommit(AuthKeys.MINT_KEY, null)
                    return@identityAttempt Result.failure(storageUnavailableError())
                }
            }
            val body = mutableMapOf<String, Any?>("mintKey" to mintKey)
            name?.let { body["name"] = it }
            metadata?.let { body["metadata"] = it }
            val response = client.post("/auth-service/anonymous", body)
            parseError(response)?.let { return@identityAttempt Result.failure(it) }
            val record = parseRecord(response, clock())
                ?: return@identityAttempt Result.failure(SendoraCloudAuthError.Unknown("Malformed response"))
            val tx = AuthTx.Install(
                record = record,
                reason = InstallReason.MINT,
                expectIdentity = expect,
                holdPreviousGuest = holdCurrentGuest,
                revokePreviousIdentified = true,
                emit = Emit.SignedIn(AuthSignedInCause.MINT),
            )
            when (val outcome = commitIdentity(tx)) {
                is CommitOutcome.Applied -> Result.success(record.user)
                else -> Result.failure(outcome.asError(record))
            }
        }

    // ═══════════════════════════════════════════════════════════════════════
    // SIGN-IN / SWITCH (§3.3 rows 18–19) — legacy signatures, unchanged
    // ═══════════════════════════════════════════════════════════════════════

    /**
     * Sign in to an existing account. A plain SWITCH: the request carries the
     * credential and NOTHING about this device's guest (INV-3). On success a
     * current guest is HELD on this device (`GuestHeld` then ONE
     * `SignedIn(cause = SIGN_IN)`, no `SignedOut`); a different identified
     * account's session is revoked fire-and-forget. A failed attempt — wrong
     * password, 429, airplane mode — leaves the caller exactly as found.
     * Queued in `UNKNOWN`; rejects `SESSION_WITHHELD`.
     */
    suspend fun signIn(email: String, password: String): Result<SendoraCloudAuthUser> =
        switchWithLegacyResult("/auth-service/login", mapOf("email" to email, "password" to password))

    /**
     * Login outcome — `Authenticated` for the standard path,
     * `MfaRequired` when the account has MFA enabled. Caller follows
     * up with `challengeMfa()` to mint the actual session.
     */
    sealed class SignInOutcome {
        data class Authenticated(val user: SendoraCloudAuthUser) : SignInOutcome()
        data class MfaRequired(val challengeToken: String, val userId: String) : SignInOutcome()
    }

    /**
     * Like `signIn()` but discriminates the MFA-required path. The current
     * session survives the challenge: the response may be a challenge rather
     * than a session, and a user who abandons the TOTP prompt keeps their
     * account (the context lives in the result, never in a nullable field).
     */
    suspend fun signInWithMfaSupport(email: String, password: String): Result<SignInOutcome> {
        awaitSettledIfUnknown()?.let { return Result.failure(it) }
        return serialize {
            if (!storage.isSecureAvailable) {
                return@serialize Result.failure(SendoraCloudAuthError.SecureStorageUnavailable("EncryptedSharedPreferences unavailable"))
            }
            rejectIfWithheld()?.let { return@serialize Result.failure(it) }
            performSwitch("/auth-service/login", mapOf("email" to email, "password" to password)).map { r ->
                when (r) {
                    is SignInResult.Done -> SignInOutcome.Authenticated(r.user)
                    is SignInResult.MfaRequired -> SignInOutcome.MfaRequired(r.challengeToken, mfaUserIdHint ?: "")
                }
            }
        }
    }

    /** `data.user.id` of the last MFA challenge envelope — carried for [SignInOutcome.MfaRequired.userId] only. */
    @Volatile private var mfaUserIdHint: String? = null

    /**
     * Exchange the MFA challenge token + TOTP/recovery code for a session (a
     * SIGN-IN continuation — the guest, if any, is held when the session
     * installs). A wrong or expired code leaves the current session intact.
     */
    suspend fun challengeMfa(challengeToken: String, code: String): Result<SendoraCloudAuthUser> =
        switchWithLegacyResult("/auth-service/mfa/challenge", mapOf("challengeToken" to challengeToken, "code" to code))

    // --- Magic link ---

    suspend fun sendMagicLink(email: String): Result<Unit> = guardedResult {
        val response = client.post("/auth-service/magic-link/request", mapOf("email" to email))
        parseError(response)?.let { Result.failure(it) } ?: Result.success(Unit)
    }

    // --- Social sign-in (8 providers) ---

    /**
     * Verify an IdP-issued credential and mint a Sendora session. Provider is
     * one of: google, github, apple, microsoft, linkedin, facebook, twitter,
     * discord. Pass either `code` + `redirectUri` (authorization-code flow) OR
     * `idToken` (native style).
     *
     * `link = true` (ADR-025 → ADR-033 INV-14): a client ROUTING hint, never a
     * wire field. From a GUEST or an IDENTIFIED session the call goes to
     * `/me/link/social` and attaches to the CURRENT account (same `sub`); over
     * identified it attaches or errors — it never switches. Already attached →
     * a quiet success with no event. Owned by another account → see
     * [onCredentialInUse]. A session too old to attach a NEW credential fails
     * with kind `RECENT_AUTH_REQUIRED` (403). From `SIGNED_OUT` there is nothing
     * to attach to and the call is a plain sign-in (reinstall recovery).
     * `link = false` is a plain SWITCH: a current guest is held on-device.
     */
    suspend fun loginSocial(
        provider: String,
        code: String? = null,
        idToken: String? = null,
        redirectUri: String? = null,
        codeVerifier: String? = null,
        appleFirstName: String? = null,
        appleLastName: String? = null,
        link: Boolean = false,
        /**
         * What to do when `link = true` collides with another account's identity:
         * [CredentialCollisionPolicy.ADOPT] falls through to a plain switch (a
         * guest is HELD); null or [CredentialCollisionPolicy.REJECT] fails with
         * [SendoraCloudAuthError.CredentialInUse] so the app can ask the player.
         */
        onCredentialInUse: CredentialCollisionPolicy? = null,
    ): Result<SendoraCloudAuthUser> {
        val credential = Credential.Social(provider, code, idToken, redirectUri, codeVerifier, appleFirstName, appleLastName)
        return legacyCredentialed(credential, link, onCredentialInUse)
    }

    suspend fun signInWithGoogle(code: String, redirectUri: String, link: Boolean = false) =
        loginSocial(provider = "google", code = code, redirectUri = redirectUri, link = link)

    /**
     * Google Play Games sign-in (email-less, player-keyed). Pass the
     * serverAuthCode from
     * `PlayGames.getGamesSignInClient(activity).requestServerSideAccess(webClientId, false)`.
     * `link = true` attaches the player identity to the CURRENT account (guest
     * or identified, same user id) — see [loginSocial]; `link = false` switches
     * and holds a current guest on-device.
     */
    suspend fun signInWithPlayGames(
        serverAuthCode: String,
        link: Boolean = false,
        onCredentialInUse: CredentialCollisionPolicy? = null,
    ): Result<SendoraCloudAuthUser> =
        legacyCredentialed(Credential.PlayGames(serverAuthCode), link, onCredentialInUse)

    suspend fun signInWithGitHub(code: String, redirectUri: String) =
        loginSocial(provider = "github", code = code, redirectUri = redirectUri)

    /** Apple Sign In. Pass `idToken` from the native flow + name fields on first sign-in. `link` = attach to the current account. */
    suspend fun signInWithApple(
        idToken: String,
        firstName: String? = null,
        lastName: String? = null,
        link: Boolean = false,
    ) = loginSocial(
        provider = "apple",
        idToken = idToken,
        appleFirstName = firstName,
        appleLastName = lastName,
        link = link,
    )

    suspend fun signInWithMicrosoft(code: String, redirectUri: String) =
        loginSocial(provider = "microsoft", code = code, redirectUri = redirectUri)

    suspend fun signInWithLinkedIn(code: String, redirectUri: String) =
        loginSocial(provider = "linkedin", code = code, redirectUri = redirectUri)

    suspend fun signInWithFacebook(code: String, redirectUri: String) =
        loginSocial(provider = "facebook", code = code, redirectUri = redirectUri)

    suspend fun signInWithDiscord(code: String, redirectUri: String) =
        loginSocial(provider = "discord", code = code, redirectUri = redirectUri)

    /** A magic-link token is routinely expired or pre-fetched by a mail scanner; a rejection costs the current session nothing. */
    suspend fun verifyMagicLink(token: String): Result<SendoraCloudAuthUser> =
        switchWithLegacyResult("/auth-service/magic-link/verify", mapOf("token" to token))

    // --- Email OTP (6-digit cross-device code) ---

    suspend fun sendEmailOtp(email: String): Result<Unit> = guardedResult {
        val response = client.post("/auth-service/email-otp/request", mapOf("email" to email))
        parseError(response)?.let { Result.failure(it) } ?: Result.success(Unit)
    }

    /** A mistyped code is the common outcome; the current session survives it. */
    suspend fun verifyEmailOtp(email: String, code: String): Result<SendoraCloudAuthUser> =
        switchWithLegacyResult("/auth-service/email-otp/verify", mapOf("email" to email, "code" to code))

    // ═══════════════════════════════════════════════════════════════════════
    // TYPED VERBS (ADR-033 §3.5, additive)
    // ═══════════════════════════════════════════════════════════════════════

    /**
     * Sign in with a typed [Credential] — the SWITCH verb. Never attaches, never
     * sends a guest hint; a current guest is HELD (`previous.held == true`), a
     * different identified account's session is revoked. `MfaRequired` carries
     * the challenge; `verify(code)` completes it.
     */
    suspend fun signInWith(credential: Credential): Result<SignInResult> {
        awaitSettledIfUnknown()?.let { return Result.failure(it) }
        return serialize {
            if (!storage.isSecureAvailable) {
                return@serialize Result.failure(SendoraCloudAuthError.SecureStorageUnavailable("EncryptedSharedPreferences unavailable"))
            }
            rejectIfWithheld()?.let { return@serialize Result.failure(it) }
            val (path, body) = switchRequest(credential)
            performSwitch(path, body)
        }
    }

    /**
     * Attach a credential to the CURRENT account — the ONLY upgrade (INV-4),
     * `/me/link/…` on the Bearer session, same `sub`. From a guest the account
     * is promoted in place (`upgraded == true`, rotated tokens installed, ONE
     * `UserUpdated(cause = LINK)`); from an identified account it attaches
     * (`UserUpdated(LINK)`) or is a quiet `alreadyLinked` no-op. Collisions and
     * stale sessions are RESULTS, not failures, with nothing mutated. Linkable:
     * [Credential.Password], [Credential.Social], [Credential.PlayGames].
     * Fails `Unauthorized` when signed out (nothing to attach to — use
     * [signInWith]); queued in `UNKNOWN`; rejects `SESSION_WITHHELD`.
     */
    suspend fun link(credential: Credential): Result<LinkResult> {
        awaitSettledIfUnknown()?.let { return Result.failure(it) }
        return serialize {
            rejectIfWithheld()?.let { return@serialize Result.failure(it) }
            val req = linkRequest(credential)
                ?: return@serialize Result.failure(SendoraCloudAuthError.Unknown(
                    "This credential kind cannot be linked; use signInWith() or SendoraCloud.passkeys.register()",
                    code = "NOT_LINKABLE", kind = SendoraCloudAuthErrorKind.CONFIG,
                ))
            performLink(req.path, req.body, req.provider, credential, legacySignedIn = false)
        }
    }

    // ═══════════════════════════════════════════════════════════════════════
    // UPGRADE (§3.3 rows 15–17)
    // ═══════════════════════════════════════════════════════════════════════

    /**
     * Create an account, routed by status (never calls `/upgrade`):
     *  - `ANONYMOUS` → `POST /me/link/email` on the Bearer session: the guest is
     *    promoted in place (same user id) and — legacy signature — emits ONE
     *    `SignedIn(cause = LINK)`. A taken email fails [SendoraCloudAuthError.EmailAlreadyTaken].
     *  - `SIGNED_OUT` → `POST /signup`.
     *  - `IDENTIFIED` → [SendoraCloudAuthError.AlreadyIdentified] LOCALLY, no
     *    round-trip (ADR-030 §4): use `linkEmailPassword()` or sign out first.
     *  - `UNKNOWN` → waits for the status to settle; `WITHHELD` → rejects.
     */
    suspend fun signUp(
        email: String,
        password: String,
        name: String? = null,
        metadata: Map<String, Any>? = null,
    ): Result<SendoraCloudAuthUser> {
        awaitSettledIfUnknown()?.let { return Result.failure(it) }
        return serialize {
            if (!storage.isSecureAvailable) {
                return@serialize Result.failure(SendoraCloudAuthError.SecureStorageUnavailable(
                    "EncryptedSharedPreferences unavailable — refusing to persist auth tokens"
                ))
            }
            rejectIfWithheld()?.let { return@serialize Result.failure(it) }
            when (status()) {
                AuthStatus.IDENTIFIED -> Result.failure(SendoraCloudAuthError.AlreadyIdentified(
                    "Already signed in. Use linkEmailPassword() to add a password to this account, or sign out first."
                ))
                AuthStatus.ANONYMOUS -> {
                    val body = mutableMapOf<String, Any?>("email" to email, "password" to password)
                    name?.let { body["name"] = it }
                    performLink("/auth-service/me/link/email", body, "password", Credential.Password(email, password), legacySignedIn = true)
                        .fold(
                            onSuccess = { r ->
                                when (r) {
                                    is LinkResult.Done -> Result.success(r.user)
                                    is LinkResult.CredentialInUse -> Result.failure(SendoraCloudAuthError.EmailAlreadyTaken(
                                        "An account with this email already exists", "CREDENTIAL_IN_USE", 409,
                                    ))
                                    LinkResult.RecentAuthRequired -> Result.failure(SendoraCloudAuthError.Unknown(
                                        "Recent authentication required", code = "RECENT_AUTH_REQUIRED", status = 403,
                                    ))
                                }
                            },
                            onFailure = { Result.failure(it) },
                        )
                }
                AuthStatus.SIGNED_OUT -> {
                    val body = mutableMapOf<String, Any?>("email" to email, "password" to password)
                    name?.let { body["name"] = it }
                    metadata?.let { body["metadata"] = it }
                    performSwitch("/auth-service/signup", body).map { (it as SignInResult.Done).user }
                }
                else -> Result.failure(SendoraCloudAuthError.Network("Session state is unknown — the stored session could not be refreshed"))
            }
        }
    }

    // --- Identity linking (ADR-030, legacy signatures) ---
    //
    // Attach a SECOND credential to the CURRENT signed-in account, preserving the
    // same user id (sub). Bearer-authenticated. From an identified account there
    // is NO token rotation; from a guest the account is promoted in place and
    // the rotated pair is installed (the old refresh token is revoked
    // server-side). Collision -> CredentialInUse (never merges). Already
    // attached -> quiet success, no event. Emits `UserUpdated(cause = LINK)`.

    /** Link email + password to the current account (sub preserved). */
    suspend fun linkEmailPassword(email: String, password: String): Result<SendoraCloudAuthUser> =
        legacyLink(Credential.Password(email, password))

    /** Link an OAuth social identity. Pass a native `idToken` OR a web `code` + `redirectUri`. */
    suspend fun linkSocial(
        provider: String,
        idToken: String? = null,
        code: String? = null,
        redirectUri: String? = null,
    ): Result<SendoraCloudAuthUser> =
        legacyLink(Credential.Social(provider = provider, code = code, idToken = idToken, redirectUri = redirectUri))

    /** Convenience: link a Google identity (native `idToken`, or web `code`+`redirectUri`). */
    suspend fun linkGoogle(idToken: String? = null, code: String? = null, redirectUri: String? = null): Result<SendoraCloudAuthUser> =
        linkSocial("google", idToken, code, redirectUri)

    /** Convenience: link an Apple identity. */
    suspend fun linkApple(idToken: String? = null, code: String? = null, redirectUri: String? = null): Result<SendoraCloudAuthUser> =
        linkSocial("apple", idToken, code, redirectUri)

    /** Link a Google Play Games identity to the current account (same input as [signInWithPlayGames]). */
    suspend fun linkPlayGames(serverAuthCode: String): Result<SendoraCloudAuthUser> =
        legacyLink(Credential.PlayGames(serverAuthCode))

    /** The `link*()` legacy wrappers: typed outcomes become the shipped error classes. */
    private suspend fun legacyLink(credential: Credential): Result<SendoraCloudAuthUser> {
        awaitSettledIfUnknown()?.let { return Result.failure(it) }
        return serialize {
            rejectIfWithheld()?.let { return@serialize Result.failure(it) }
            if (status() == AuthStatus.SIGNED_OUT) {
                return@serialize Result.failure(SendoraCloudAuthError.Unauthorized("Sign in before linking a credential"))
            }
            val req = linkRequest(credential) ?: return@serialize Result.failure(SendoraCloudAuthError.Unknown("Not linkable", code = "NOT_LINKABLE"))
            performLink(req.path, req.body, req.provider, credential, legacySignedIn = false).fold(
                onSuccess = { r -> legacyLinkResult(r, credential, onCredentialInUse = null) },
                onFailure = { Result.failure(it) },
            )
        }
    }

    /**
     * The `link = true` legacy sign-ins (`loginSocial`, `signInWithPlayGames`):
     * `ANONYMOUS` | `IDENTIFIED` → LINK row (attach-or-typed-error);
     * `SIGNED_OUT` → plain SIGN-IN; `link = false` → plain SIGN-IN.
     */
    private suspend fun legacyCredentialed(
        credential: Credential,
        link: Boolean,
        onCredentialInUse: CredentialCollisionPolicy?,
    ): Result<SendoraCloudAuthUser> {
        awaitSettledIfUnknown()?.let { return Result.failure(it) }
        return serialize {
            if (!storage.isSecureAvailable) {
                return@serialize Result.failure(SendoraCloudAuthError.SecureStorageUnavailable("EncryptedSharedPreferences unavailable"))
            }
            rejectIfWithheld()?.let { return@serialize Result.failure(it) }
            val st = status()
            if (link && (st == AuthStatus.ANONYMOUS || st == AuthStatus.IDENTIFIED)) {
                val req = linkRequest(credential) ?: return@serialize Result.failure(SendoraCloudAuthError.Unknown("Not linkable", code = "NOT_LINKABLE"))
                performLink(req.path, req.body, req.provider, credential, legacySignedIn = true).fold(
                    onSuccess = { r -> legacyLinkResult(r, credential, onCredentialInUse) },
                    onFailure = { Result.failure(it) },
                )
            } else {
                val (path, body) = switchRequest(credential)
                performSwitch(path, body).map { (it as SignInResult.Done).user }
            }
        }
    }

    /**
     * Map a typed [LinkResult] onto the legacy `Result<User>` contract. ADOPT =
     * the explicit consent to switch into the owning account: the same
     * credential the link just presented (fresh by construction) goes to the
     * plain sign-in route — INV-14's bound switch, with `mutex` already held.
     */
    private suspend fun legacyLinkResult(
        r: LinkResult,
        credential: Credential,
        onCredentialInUse: CredentialCollisionPolicy?,
    ): Result<SendoraCloudAuthUser> = when (r) {
        is LinkResult.Done -> Result.success(r.user)
        is LinkResult.CredentialInUse ->
            if (onCredentialInUse == CredentialCollisionPolicy.ADOPT) {
                val (path, body) = switchRequest(credential)
                performSwitch(path, body).map { (it as SignInResult.Done).user }
            } else {
                Result.failure(SendoraCloudAuthError.CredentialInUse(
                    "This credential already belongs to another account", "CREDENTIAL_IN_USE", 409, r.provider, r.collision,
                ))
            }
        LinkResult.RecentAuthRequired -> Result.failure(SendoraCloudAuthError.Unknown(
            "Recent authentication required", code = "RECENT_AUTH_REQUIRED", status = 403,
        ))
    }

    private class LinkRequest(val path: String, val body: Map<String, Any?>, val provider: String)

    /** The `/me/link/…` request for a linkable credential; `null` for kinds with no link route. */
    private fun linkRequest(c: Credential): LinkRequest? = when (c) {
        is Credential.Password -> LinkRequest("/auth-service/me/link/email", mapOf("email" to c.email, "password" to c.password), "password")
        is Credential.Social -> LinkRequest("/auth-service/me/link/social", socialBody(c), c.provider)
        is Credential.PlayGames -> LinkRequest("/auth-service/me/link/play-games", mapOf("serverAuthCode" to c.serverAuthCode), "playgames")
        else -> null
    }

    /** The plain sign-in request for a credential. ⚠ INV-3: no guest hint field exists to add. */
    private fun switchRequest(c: Credential): Pair<String, Map<String, Any?>> = when (c) {
        is Credential.Password -> "/auth-service/login" to mapOf("email" to c.email, "password" to c.password)
        is Credential.Social -> "/auth-service/login/social" to socialBody(c)
        is Credential.PlayGames -> "/auth-service/login/play-games" to mapOf("serverAuthCode" to c.serverAuthCode)
        is Credential.MagicLink -> "/auth-service/magic-link/verify" to mapOf("token" to c.token)
        is Credential.EmailOtp -> "/auth-service/email-otp/verify" to mapOf("email" to c.email, "code" to c.code)
        is Credential.Passkey -> "/auth-service/passkeys/authenticate/finish" to mapOf("response" to c.assertion)
        is Credential.Mfa -> "/auth-service/mfa/challenge" to mapOf("challengeToken" to c.challengeToken, "code" to c.code)
    }

    private fun socialBody(c: Credential.Social): Map<String, Any?> = buildMap {
        put("provider", c.provider)
        c.code?.let { put("code", it) }
        c.idToken?.let { put("idToken", it) }
        c.redirectUri?.let { put("redirectUri", it) }
        c.codeVerifier?.let { put("codeVerifier", it) }
        if (c.appleFirstName != null || c.appleLastName != null) {
            put("appleName", buildMap<String, String> {
                c.appleFirstName?.let { put("firstName", it) }
                c.appleLastName?.let { put("lastName", it) }
            })
        }
    }

    /** Legacy `Result<User>` wrapper over a plain switch (queued in UNKNOWN, rejected in WITHHELD). */
    private suspend fun switchWithLegacyResult(path: String, body: Map<String, Any?>): Result<SendoraCloudAuthUser> {
        awaitSettledIfUnknown()?.let { return Result.failure(it) }
        return serialize {
            if (!storage.isSecureAvailable) {
                return@serialize Result.failure(SendoraCloudAuthError.SecureStorageUnavailable("EncryptedSharedPreferences unavailable"))
            }
            rejectIfWithheld()?.let { return@serialize Result.failure(it) }
            performSwitch(path, body).fold(
                onSuccess = { r ->
                    when (r) {
                        is SignInResult.Done -> Result.success(r.user)
                        is SignInResult.MfaRequired -> Result.failure(SendoraCloudAuthError.Unknown(
                            "MFA required — use signInWithMfaSupport() and challengeMfa()", code = "MFA_REQUIRED",
                            kind = SendoraCloudAuthErrorKind.INVALID_CREDENTIAL,
                        ))
                    }
                },
                onFailure = { Result.failure(it) },
            )
        }
    }

    /**
     * The SIGN-IN / SWITCH row, with `mutex` held. Awaits any in-flight refresh
     * at start AND at commit; the request carries no guest hint; the result is
     * applied only if the session it was derived from is still current (sid
     * CAS); a current guest is HELD (slot written FIRST), a different identified
     * account is revoked; emits `GuestHeld` (if held) then ONE `SignedIn`.
     */
    private suspend fun performSwitch(path: String, body: Map<String, Any?>): Result<SignInResult> = identityAttempt { expect ->
        val response = client.post(path, withKnownDeviceToken(path, body))
        parseError(response)?.let { return@identityAttempt Result.failure(it) }
        @Suppress("UNCHECKED_CAST")
        val data = response?.get("data") as? Map<String, Any?>
            ?: return@identityAttempt Result.failure(SendoraCloudAuthError.Unknown("Malformed response"))
        // 4.28.0: remember the server's device token for this account (a success
        // only — parseError above returned every refusal). Before the MFA branch:
        // a password step that needs MFA mints nothing today, but if it ever
        // does, it is the same account.
        rememberKnownDeviceToken(path, body, data)
        if (data["mfaRequired"] == true) {
            val challengeToken = data["mfaChallengeToken"] as? String
                ?: return@identityAttempt Result.failure(SendoraCloudAuthError.Unknown("Missing mfaChallengeToken"))
            (body["email"] as? String)?.let { rememberMfaEmail(challengeToken, it) }
            @Suppress("UNCHECKED_CAST")
            mfaUserIdHint = (data["user"] as? Map<String, Any?>)?.get("id") as? String
            // Nothing minted yet; the current session stays live. The context
            // lives in the result — abandoning the prompt leaves everything as is.
            return@identityAttempt Result.success(SignInResult.MfaRequired(challengeToken) { code ->
                challengeMfaTyped(challengeToken, code)
            })
        }
        val record = parseRecord(response, clock())
            ?: return@identityAttempt Result.failure(SendoraCloudAuthError.Unknown("Malformed response"))
        val previous = currentUser
        val tx = AuthTx.Install(
            record = record,
            reason = InstallReason.SIGN_IN,
            expectIdentity = expect,
            holdPreviousGuest = true,
            revokePreviousIdentified = true,
            emit = Emit.SignedIn(AuthSignedInCause.SIGN_IN),
        )
        when (val outcome = commitIdentity(tx)) {
            is CommitOutcome.Applied -> {
                recordLegacyResponseSignals(data, record.user)
                Result.success(SignInResult.Done(
                    user = record.user,
                    previous = previous?.let { PreviousSession(it.id, it.isAnonymous, outcome.heldPrevious) },
                    reactivated = data["reactivatedFromDeletion"] as? Boolean == true,
                ))
            }
            else -> Result.failure(outcome.asError(record))
        }
    }

    // ─── knownDeviceToken (4.28.0, F23/F67) ─────────────────────────────────
    //
    // `/login` and `/mfa/challenge` successes carry an additive
    // `data.knownDeviceToken`; `/login` accepts it back. It authenticates
    // nothing — it only exempts THIS device from the account-wide login
    // lockouts, so a stranger hammering a player's email cannot lock the
    // player out on their own phone. Stored encrypted under
    // `AuthKeys.KNOWN_DEVICE_TOKENS` (outside the session slot), written only
    // through `commit(AuthTx.KnownDevice / ForgetKnownDevice)`, never logged.
    // ⚠ Lifetime rule (all four SDKs): it survives signOut() AND
    // SendoraCloud.reset() (apps call reset() at logout — dropping it there
    // would undo the protection exactly when it matters); ONLY deleteAccount()
    // removes an entry, and only the deleted account's.

    /** challengeToken → the email that started it, so an MFA success can file its device token. Bounded. */
    private val mfaEmailByChallenge = LinkedHashMap<String, String>()

    private fun rememberMfaEmail(challengeToken: String, email: String) {
        synchronized(mfaEmailByChallenge) {
            mfaEmailByChallenge.remove(challengeToken)
            mfaEmailByChallenge[challengeToken] = email
            while (mfaEmailByChallenge.size > 8) mfaEmailByChallenge.remove(mfaEmailByChallenge.keys.first())
        }
    }

    private fun knownDeviceEntries(): List<KnownDeviceTokens.Entry> =
        KnownDeviceTokens.decode(storage.secureGet(AuthKeys.KNOWN_DEVICE_TOKENS))

    /** The `/login` body with this device's token for that email (every password sign-in goes through here). */
    private fun withKnownDeviceToken(path: String, body: Map<String, Any?>): Map<String, Any?> {
        if (path != "/auth-service/login" || body.containsKey("knownDeviceToken")) return body
        val email = body["email"] as? String ?: return body
        val token = KnownDeviceTokens.lookup(knownDeviceEntries(), email) ?: return body
        return body + ("knownDeviceToken" to token)
    }

    private fun rememberKnownDeviceToken(path: String, body: Map<String, Any?>, data: Map<String, Any?>) {
        val token = data["knownDeviceToken"] as? String
        if (!KnownDeviceTokens.isUsable(token)) return
        val email = when (path) {
            "/auth-service/login" -> body["email"] as? String
            "/auth-service/mfa/challenge" -> (body["challengeToken"] as? String)
                ?.let { ct -> synchronized(mfaEmailByChallenge) { mfaEmailByChallenge.remove(ct) } }
                ?: (objectField(data["user"])?.get("email") as? String)
            else -> null
        } ?: return
        commit(AuthTx.KnownDevice(email, token!!))
    }


    /** `SignInResult.MfaRequired.verify` — a SIGN-IN continuation under the mutex. */
    private suspend fun challengeMfaTyped(challengeToken: String, code: String): Result<SignInResult> = serialize {
        rejectIfWithheld()?.let { return@serialize Result.failure(it) }
        performSwitch("/auth-service/mfa/challenge", mapOf("challengeToken" to challengeToken, "code" to code))
    }

    /**
     * The LINK rows, with `mutex` held. `POST /me/link/…` on a FRESH Bearer;
     * 409 → typed `CredentialInUse` (bound `switchAccount`); 403
     * `RECENT_AUTH_REQUIRED` → typed; `alreadyLinked` → quiet (no write, no
     * event); `upgraded` → install the rotated pair, same `sub` (legacy-signature
     * callers emit `SignedIn(LINK)`, `link*()`/`link()` emit `UserUpdated(LINK)`,
     * never both); attached → `UserUpdated(LINK)`.
     */
    private suspend fun performLink(
        path: String,
        body: Map<String, Any?>,
        provider: String,
        credential: Credential,
        legacySignedIn: Boolean,
    ): Result<LinkResult> = identityAttempt { expect ->
        val token = getAccessToken()
            ?: return@identityAttempt Result.failure(SendoraCloudAuthError.Unauthorized("Sign in before linking a credential"))
        val headers = mapOf("Authorization" to "Bearer $token")
        val response = client.post(path, body, headers)
        parseError(response)?.let { err ->
            val details = objectField(objectField(response?.get("error"))?.get("details"))
            return@identityAttempt when {
                err.code == "CREDENTIAL_IN_USE" -> {
                    val refusedAt = clock()
                    val refusedProvider = details?.get("provider") as? String ?: provider
                    val collision = LinkCollision.fromWire(details?.get("collision") as? String)
                    Result.success(LinkResult.CredentialInUse(refusedProvider, collision) { refetch ->
                        switchFromRefusedLink(credential, refusedAt, refetch)
                    })
                }
                err.code == "RECENT_AUTH_REQUIRED" || err.kind == SendoraCloudAuthErrorKind.RECENT_AUTH_REQUIRED ->
                    Result.success(LinkResult.RecentAuthRequired)
                else -> Result.failure(err)
            }
        }
        @Suppress("UNCHECKED_CAST")
        val data = response?.get("data") as? Map<String, Any?>
            ?: return@identityAttempt Result.failure(SendoraCloudAuthError.Unknown("Malformed link response"))
        @Suppress("UNCHECKED_CAST")
        val user = (data["user"] as? Map<String, Any?>)?.let(AuthCodecs::userFromMap)
            ?: return@identityAttempt Result.failure(SendoraCloudAuthError.Unknown("Malformed link response"))
        if (data["alreadyLinked"] == true) {
            // B13: a quiet 200 — no write, no event, no revoke, no step-up.
            return@identityAttempt Result.success(LinkResult.Done(user, upgraded = false, alreadyLinked = true))
        }
        val emit = if (legacySignedIn) Emit.SignedIn(AuthSignedInCause.LINK) else Emit.UserUpdated(AuthUserUpdatedCause.LINK)
        val rotated = if (data["upgraded"] == true) parseRecord(response, clock()) else null
        if (rotated != null) {
            // A guest promoted in place: the server rotated the session (the
            // `is_anonymous` claim changed) and revoked the old refresh token —
            // installing the pair is NOT optional.
            val tx = AuthTx.Install(
                record = rotated,
                reason = InstallReason.UPGRADE,
                expectIdentity = expect,
                holdPreviousGuest = false,
                revokePreviousIdentified = false,
                emit = emit,
            )
            return@identityAttempt when (val outcome = commitIdentity(tx)) {
                is CommitOutcome.Applied -> Result.success(LinkResult.Done(rotated.user, upgraded = true, alreadyLinked = false))
                else -> Result.failure(outcome.asError(rotated))
            }
        }
        if (!commitIdentityUser(AuthTx.UpdateUser(user, AuthUserUpdatedCause.LINK, expect))) {
            return@identityAttempt Result.failure(SendoraCloudAuthError.Superseded("The session changed while the link was in flight"))
        }
        Result.success(LinkResult.Done(user, upgraded = false, alreadyLinked = false))
    }

    /**
     * INV-14 — `switchAccount()` is BOUND to the refused credential: the same
     * payload under 5 minutes, else a re-fetched credential that must name the
     * same identity (Play Games `playerId`, email, OIDC `sub`, passkey id),
     * aborting `credential_changed` otherwise. Called by the app OUTSIDE the
     * mutex (the link already returned), so it goes through [signInWith].
     */
    private suspend fun switchFromRefusedLink(
        refused: Credential,
        refusedAt: Long,
        refetch: (suspend () -> Credential)?,
    ): Result<SignInResult> {
        val cred = boundCredential(refused, refusedAt, refetch).getOrElse { return Result.failure(it) }
        return signInWith(cred)
    }

    private suspend fun boundCredential(refused: Credential, refusedAt: Long, refetch: (suspend () -> Credential)?): Result<Credential> {
        if (clock() - refusedAt < SWITCH_PAYLOAD_MAX_AGE_MS) return Result.success(refused)
        val again = refetch?.invoke()
            ?: return Result.failure(SendoraCloudAuthError.CredentialChanged(
                "The refused credential is older than 5 minutes; obtain it again natively and pass it to switchAccount(refetch)",
            ))
        if (!sameIdentity(refused, again)) {
            return Result.failure(SendoraCloudAuthError.CredentialChanged(
                "The re-fetched credential names a different identity than the one the player confirmed",
            ))
        }
        return Result.success(again)
    }

    /**
     * Client-side identity comparison for a re-fetched credential. Conservative:
     * when the two payloads cannot be compared (an authorization code, a Play
     * Games code with no `playerId`) they are NOT the same identity — the SDK
     * never signs the player into whatever the device now says.
     */
    private fun sameIdentity(a: Credential, b: Credential): Boolean = when {
        a is Credential.Password && b is Credential.Password -> a.email.equals(b.email, ignoreCase = true)
        a is Credential.EmailOtp && b is Credential.EmailOtp -> a.email.equals(b.email, ignoreCase = true)
        a is Credential.MagicLink && b is Credential.MagicLink -> a.token == b.token
        a is Credential.Mfa && b is Credential.Mfa -> a.challengeToken == b.challengeToken
        a is Credential.PlayGames && b is Credential.PlayGames -> a.playerId != null && a.playerId == b.playerId
        a is Credential.Passkey && b is Credential.Passkey -> a.assertion["id"] != null && a.assertion["id"] == b.assertion["id"]
        a is Credential.Social && b is Credential.Social -> {
            val subA = decodeJwtPayload(a.idToken)?.optString("sub", "")?.takeIf { it.isNotEmpty() }
            val subB = decodeJwtPayload(b.idToken)?.optString("sub", "")?.takeIf { it.isNotEmpty() }
            a.provider == b.provider && subA != null && subA == subB
        }
        else -> false
    }

    // ═══════════════════════════════════════════════════════════════════════
    // HELD GUESTS (§3.3 rows 29–32) — the three destructive/identity verbs
    // ═══════════════════════════════════════════════════════════════════════

    /**
     * Fold a held guest INTO the current identified account (`POST /merge`):
     * events, profiles, entities and push registrations move to this account,
     * the guest row is deleted server-side and `auth.user_merged` fires. This
     * is DESTRUCTIVE and irreversible, Sendora-side only (your own data keyed
     * on the guest's id is untouched), and OPTIONAL — an app whose backend does
     * not act on `auth.user_merged` MUST NOT call it. Identified sessions only.
     * `id` may be omitted only when exactly one guest is held
     * ([SendoraCloudAuthError.AmbiguousHeldGuest] otherwise). The held token is
     * refreshed first and the rotation persisted into its slot BEFORE the merge
     * (a spent parent inside the 60 s grace is repaired, liveness is proven).
     * Emits `UserUpdated(cause = MERGE)` then `GuestReleased(CLAIMED)`.
     */
    suspend fun claimHeldGuest(id: String? = null): Result<ClaimResult> = serialize {
        rejectIfWithheld()?.let { return@serialize Result.failure(it) }
        if (status() != AuthStatus.IDENTIFIED) {
            return@serialize Result.failure(SendoraCloudAuthError.Unauthorized(
                "claimHeldGuest() requires an identified session — the current account is the merge target",
            ))
        }
        val index = resolveHeldIndex(id).getOrElse { return@serialize Result.failure(it) }
        claimSlot(index)
    }

    /**
     * Sign back in as a held guest WITHOUT merging — the guest becomes the
     * current session again. From `SIGNED_OUT` or an identified account (whose
     * session is revoked fire-and-forget); from a GUEST the current guest is
     * held in turn (slot written first, so there is never a window with zero
     * handles to either). The slot's `project` recorded at hold must be this
     * build's project ([SendoraCloudAuthError.HeldGuestProjectMismatch], no
     * network); a guest the server reports gone is released and fails
     * `HELD_GUEST_GONE`. Emits `SignedIn(cause = RESTORE)` then
     * `GuestReleased(RESTORED)`; re-register push on it. Queued in `UNKNOWN`;
     * rejects `SESSION_WITHHELD`.
     */
    suspend fun restoreHeldGuest(id: String? = null): Result<SendoraCloudAuthUser> {
        awaitSettledIfUnknown()?.let { return Result.failure(it) }
        return serialize {
            rejectIfWithheld()?.let { return@serialize Result.failure(it) }
            val index = resolveHeldIndex(id).getOrElse { return@serialize Result.failure(it) }
            when (val r = restoreSlot(index)) {
                is RestoreOutcome.Restored -> Result.success(r.user)
                is RestoreOutcome.Dead -> Result.failure(SendoraCloudAuthError.HeldGuestGone(
                    "The held guest is no longer available (${r.endReason})", r.endReason,
                ))
                is RestoreOutcome.Kept -> Result.failure(SendoraCloudAuthError.RestoreFailed(
                    "The held guest's token was refused without proof it is gone; the slot is kept — retry later", r.endReason,
                ))
                is RestoreOutcome.Mismatch -> Result.failure(SendoraCloudAuthError.HeldGuestProjectMismatch(
                    "The held guest belongs to project ${r.slotProject}, not ${r.expected}", r.slotProject, r.expected,
                ))
                is RestoreOutcome.Failed -> Result.failure(r.error)
            }
        }
    }

    /**
     * Delete a held guest for good (`POST /guest/discard` with the guest's own
     * refresh token — a REAL server delete: data, credentials, row,
     * `auth.user_deleted { reason: "guest_discarded" }`, no grace). The app is
     * the requester on behalf of its player; the SDK never calls this on its
     * own. A 404 (already gone) also releases the slot; a 5xx / network failure
     * keeps it (the guest is not gone). Emits `GuestReleased(DISCARDED)`.
     */
    suspend fun discardHeldGuest(id: String? = null): Result<Unit> = discardHeldGuest(id, keepSupportTickets = false)

    /**
     * [discardHeldGuest] with the opt-in `keepSupportTickets` (parity RN 1.45.0).
     * When true, the server first moves the guest's support tickets — replies,
     * rating and read state — to the CURRENT signed-in account, then erases the
     * guest exactly as the plain discard does. Needs an identified session:
     * anything else fails `KEEP_TICKETS_REQUIRES_IDENTIFIED` (kind CONFIG, not
     * retryable) with nothing sent and the slot kept. The account's fresh access
     * token goes as `Authorization: Bearer` (the server refuses 401 without it,
     * 422 for an anonymous / other-project Bearer). A 2xx or 404 releases the
     * slot; any other failure keeps it. With `false` the request is byte-for-byte
     * the plain discard's.
     *
     * A separate overload (no default on [keepSupportTickets]) so the 4.26.0
     * `discardHeldGuest(id)` keeps its JVM signature and `discardHeldGuest()` /
     * `discardHeldGuest("id")` stay unambiguous; call it as
     * `discardHeldGuest(id, keepSupportTickets = true)` or
     * `discardHeldGuest(keepSupportTickets = true)`.
     */
    suspend fun discardHeldGuest(id: String? = null, keepSupportTickets: Boolean): Result<Unit> = serialize {
        rejectIfWithheld()?.let { return@serialize Result.failure(it) }
        if (keepSupportTickets && status() != AuthStatus.IDENTIFIED) {
            return@serialize Result.failure(SendoraCloudAuthError.Unknown(
                "keepSupportTickets moves the guest's tickets to the signed-in account; sign in first",
                code = "KEEP_TICKETS_REQUIRES_IDENTIFIED", kind = SendoraCloudAuthErrorKind.CONFIG,
            ))
        }
        val index = resolveHeldIndex(id).getOrElse { return@serialize Result.failure(it) }
        // Safe under `mutex`: getAccessToken() refreshes under the separate
        // `refreshMutex` (the deleteAccount / listLinkedIdentities pattern).
        val bearer = if (keepSupportTickets) {
            val token = getAccessToken()
                ?: return@serialize Result.failure(SendoraCloudAuthError.Unauthorized("Not signed in"))
            mapOf("Authorization" to "Bearer $token")
        } else null
        discardSlot(index, bearer)
    }

    /**
     * Shared body of [discardHeldGuest] and `deleteAccount(alsoDiscardHeldGuests)`.
     * [keepTicketsBearer] non-null = the keep-tickets variant (body flag + the
     * account's Bearer); null = the plain discard, unchanged.
     */
    private suspend fun discardSlot(index: Int, keepTicketsBearer: Map<String, String>? = null): Result<Unit> {
        val guest = heldSlots[index]?.parsed ?: return Result.failure(SendoraCloudAuthError.Unknown("Held guest not found", code = "HELD_GUEST_NOT_FOUND"))
        val response = (
            if (keepTicketsBearer != null) client.post(
                "/auth-service/guest/discard",
                mapOf("refreshToken" to guest.refreshToken, "keepSupportTickets" to true),
                keepTicketsBearer,
            ) else client.post("/auth-service/guest/discard", mapOf("refreshToken" to guest.refreshToken))
        ) ?: return Result.failure(SendoraCloudAuthError.Network("discardHeldGuest failed (network error)"))
        val err = parseError(response)
        if (err != null && err.status != 404) return Result.failure(err)
        commit(AuthTx.Release(index, guest.userId, GuestReleasedReason.DISCARDED, endReason = null, heldAt = guest.heldAt))
        return Result.success(Unit)
    }

    /**
     * ⚠ DEPRECATED — kept callable. Claims the held guest whose current OR
     * at-hold refresh token matches (the integrator-journalled token keeps
     * routing to the right slot after a rotation); a token no slot knows goes
     * to `POST /merge` raw, as before. Either way a DESTRUCTIVE claim (INV-8).
     */
    @Deprecated("Use claimHeldGuest(id) — the SDK journals a replaced guest itself (ADR-033).", ReplaceWith("claimHeldGuest(id)"))
    suspend fun merge(anonRefreshToken: String): Result<ClaimResult> = serialize {
        rejectIfWithheld()?.let { return@serialize Result.failure(it) }
        if (status() != AuthStatus.IDENTIFIED) {
            return@serialize Result.failure(SendoraCloudAuthError.Unauthorized("merge() requires an identified session"))
        }
        val index = heldSlots.indexOfFirst { it?.parsed?.let { g -> g.refreshToken == anonRefreshToken || g.tokenAtHold == anonRefreshToken } == true }
        if (index >= 0) {
            val g = heldSlots[index]!!.parsed!!
            if (g.userId == currentUser?.id) return@serialize Result.failure(slotIsCurrentError())
            if (!originMatches(g.origin)) return@serialize Result.failure(SendoraCloudAuthError.Unknown("No held guest with this token", code = "HELD_GUEST_NOT_FOUND"))
            return@serialize claimSlot(index)
        }
        identityAttempt { expect -> mergeRaw(anonRefreshToken, expect) }
    }

    // ═══════════════════════════════════════════════════════════════════════
    // SIGN OUT / DELETE / WITHHELD DISCARD / RESET (§3.3 rows 14, 27, 28, 33)
    // ═══════════════════════════════════════════════════════════════════════

    /**
     * Sign out — local-first (the one deliberate exception to proposal-then-CAS:
     * the user is logged out on device even if the revoke request hangs). KEEPS
     * held guests, keeps the event queue, rotates the analytics anonymous id. In
     * `WITHHELD` this is [discardWithheld]. Emits `SignedOut(USER)` when a
     * session was cleared; nothing when there was none.
     *
     * ⚠ (ADR-033 rev 3, operator decision C, 2026-10-26) **A guest signs out
     * exactly like an account**: its token is dropped from this device (local
     * clear + fire-and-forget `/token/revoke`) and the server account is left
     * alone — there is no way back in to it, the industry standard (Firebase,
     * Supabase). Offer a link (`signUp` / `link*`) before you let a guest sign
     * out. A guest REPLACED by a sign-in is still held (that is the accidental
     * path). Use `signOut(discardGuest = true)` to also erase the guest
     * server-side.
     *
     * While the device's storage cannot be read (`status()` `UNKNOWN`,
     * `Initial.storageUnavailable`) the call deletes nothing and returns; the
     * sign-out runs once the storage is readable (step-2 T9). **This overload
     * never throws** (4.32 call sites — `lifecycleScope.launch { auth.signOut();
     * goToLogin() }` — must not crash).
     */
    suspend fun signOut(): Any = try {
        signOutImpl(discardGuest = false)
    } catch (e: CancellationException) {
        throw e
    } catch (t: Throwable) {
        // Nothing a plain sign-out does can fail in a way the caller could act on (the clear is local, the revoke is
        // fire-and-forget); report it and never crash the app (step-2, review M6).
        SendoraCloudLogger.error("signOut() failed", t)
        Unit
    }

    /**
     * [signOut] with the explicit destruction option (ADR-033 rev 3; INV-8):
     * with [discardGuest] a GUEST is erased server-side (`POST /guest/discard`
     * with its own token — data, credentials, row; a 404 means it was already
     * gone) and then the session clears. A refused discard still clears locally
     * (and revokes the token), then throws the error. Over an identified
     * session the flag changes nothing. A separate overload, so the 4.26.0
     * `signOut()` keeps its JVM signature. `signOut(discardGuest = false)` is
     * the plain [signOut] and never throws. With `true` while the storage
     * cannot be read it throws `STORAGE_UNAVAILABLE` (retryable) and changes
     * nothing — an erasure is never deferred silently.
     */
    suspend fun signOut(discardGuest: Boolean) {
        if (discardGuest) signOutImpl(discardGuest = true) else signOut()
    }

    private suspend fun signOutImpl(discardGuest: Boolean): Any = guardedValue {
        mutex.withLock {
            // INV-17 / step-2 T9: never clear over a store we cannot read — the bytes on disk are unknown. A plain
            // sign-out is DEFERRED (run once the store reads, [runDeferredSignOut]); nothing is deleted, nothing thrown.
            if (storageUnavailable && !recoverStorage()) {
                if (discardGuest) throw storageUnavailableError()
                deferredSignOut = true
                return@withLock Unit
            }
            deferredSignOut = false
            // (s58.415, Batch C2) an explicit sign-out authorises replacing a session whose keys were given up as unreadable.
            overwriteGuard.clear()
            val effects = AuthWipeEffects(rotateDeviceId = true, clearQueue = false, clearUserId = true)
            // (s58.415, D3) An explicit sign-out removes the Block Store copy of the current guest — and until that removal
            // is confirmed, a fresh install never restores it (it would resurrect a session the user left).
            if (slot is AuthSlot.Session || slot is AuthSlot.Limbo) markBackupClearPending()
            when (val s = slot) {
                // (s58.415, G4) an anonymous withheld session is MOVED to a held slot, never revoked; HELD_GUEST_LIMIT → thrown
                // (the plain signOut() logs it and returns — it never throws).
                is AuthSlot.Withheld -> discardWithheldLocked(s).getOrThrow()
                is AuthSlot.Session -> if (discardGuest && s.record.user.isAnonymous) {
                    discardGuestAndClear(s.record.refreshToken, effects)
                } else commit(AuthTx.Clear(
                    reason = AuthSignedOutReason.USER, expectRefresh = null, revokeToken = s.record.refreshToken,
                    effects = effects, stampHeldNoAutoRestore = false,
                ))
                // `sign_out.deferred_unreadable` (LIMBO_A — a readable token, no readable user): clear + revoke.
                is AuthSlot.Limbo -> if (discardGuest && limboIsGuest(s)) {
                    discardGuestAndClear(s.refreshToken, effects)
                } else commit(AuthTx.Clear(
                    reason = AuthSignedOutReason.USER, expectRefresh = null, revokeToken = s.refreshToken,
                    effects = effects, stampHeldNoAutoRestore = false,
                ))
                // Nothing to clear and nothing to report (INV-7); the shared-device
                // anon-id rotation an explicit sign-out always performed is kept.
                AuthSlot.Empty -> onAnonymousWipe(effects)
            }
        }
    }

    /** `sign_out.discard_guest` (rev 3). Runs under `mutex`. */
    private suspend fun discardGuestAndClear(refresh: String, effects: AuthWipeEffects): Boolean {
        val response = client.post("/auth-service/guest/discard", mapOf("refreshToken" to refresh))
        val failure = if (response == null) SendoraCloudAuthError.Network("discard failed (network error)")
        else parseError(response)?.takeIf { it.status != 404 }
        // Erased → nothing to revoke. Refused → the guest still exists: clear locally, revoke, then report.
        commit(AuthTx.Clear(
            reason = AuthSignedOutReason.USER, expectRefresh = refresh, revokeToken = if (failure == null) null else refresh,
            effects = effects, stampHeldNoAutoRestore = false,
        ))
        failure?.let { throw it }
        return true
    }

    /**
     * (step-2 T9) A plain sign-out requested while storage was unreadable — run it now that the session can be read.
     * Scheduled (never inline): [recoverStorage] can be reached under `mutex`.
     */
    private fun runDeferredSignOut() {
        if (!deferredSignOut || storageUnavailable) return
        schedule(0L) { if (deferredSignOut) signOut() }
    }

    /**
     * Outcome of [deleteAccount]. [status] is `"purged"` (hard-deleted now,
     * grace = 0) or `"pending"` (deactivated + sessions revoked now, hard
     * delete scheduled at [scheduledPurgeAt]; cancellable by signing back in).
     * [heldGuests] (4.26.0) counts the guests still held on this device after
     * the call; [heldGuestDiscardFailures] names those `alsoDiscardHeldGuests`
     * could not delete (they stay held).
     */
    data class AccountDeletionResult(
        val status: String,
        val scheduledPurgeAt: String?,
        val graceDays: Int,
        val heldGuests: Int = 0,
        val heldGuestDiscardFailures: List<String> = emptyList(),
    )

    /**
     * Delete the signed-in user's account (Apple App Store Guideline 5.1.1(v)).
     * Resolves a FRESH access token first (a 401 from a stale token would
     * strand the user with an undeleted account), requires a CONFIRMED success
     * before clearing anything, then clears the session, rotates the anonymous
     * id, drops the queued events (s58.353) and emits `SignedOut(ACCOUNT_DELETED)`.
     *
     * ⚠ Held guests SURVIVE on the device and the server — deleting an account
     * never deletes a guest saved on this device unless you ask: with
     * [alsoDiscardHeldGuests] each held guest is discarded after the 2xx
     * (failures reported, those slots kept). By default they are only marked
     * so that the next `ensureSession()` mints a fresh guest instead of
     * reviving one (explicit [restoreHeldGuest] still works). Your privacy
     * copy must say so.
     */
    suspend fun deleteAccount(alsoDiscardHeldGuests: Boolean = false): Result<AccountDeletionResult> = serialize {
        rejectIfWithheld()?.let { return@serialize Result.failure(it) }
        val token = getAccessToken()
            ?: return@serialize Result.failure(SendoraCloudAuthError.Unauthorized("Not signed in"))
        val sentRefresh = getRefreshToken()
        val headers = mapOf("Authorization" to "Bearer $token")
        val res = client.delete("/auth-service/me", headers)
            ?: return@serialize Result.failure(SendoraCloudAuthError.Network("deleteAccount failed (network error)"))
        // Require a CONFIRMED success before wiping. Keying off the presence of
        // an `error` object let a `success: false` body with no error through —
        // the account survives server-side while the device throws away the only
        // credential that could reach it again.
        if (res["success"] as? Boolean != true) {
            val err = objectField(res["error"])
            val msg = err?.get("message") as? String ?: "deleteAccount failed"
            return@serialize Result.failure(SendoraCloudAuthError.Network(msg))
        }
        @Suppress("UNCHECKED_CAST")
        val data = res["data"] as? Map<String, Any?>
        // 4.28.0: the deleted account's known-device token is useless now — forget
        // THAT entry only (other accounts on this device keep theirs).
        currentUser?.email?.let { commit(AuthTx.ForgetKnownDevice(it)) }
        markBackupClearPending()
        commit(AuthTx.Clear(
            reason = AuthSignedOutReason.ACCOUNT_DELETED, expectRefresh = sentRefresh, revokeToken = null,
            effects = AuthWipeEffects(rotateDeviceId = true, clearQueue = true, clearUserId = true),
            stampHeldNoAutoRestore = true,
        ))
        val failures = mutableListOf<String>()
        if (alsoDiscardHeldGuests) {
            for (index in heldSlots.indices) {
                val guest = heldSlots[index]?.parsed ?: continue
                // (s58.415, G3) a slot of another API origin is never presented here — kept, reported as not discarded.
                if (!originMatches(guest.origin)) { failures += guest.userId; continue }
                discardSlot(index).onFailure { failures += guest.userId }
            }
        }
        Result.success(AccountDeletionResult(
            status = data?.get("status") as? String ?: "pending",
            scheduledPurgeAt = data?.get("scheduledPurgeAt") as? String,
            graceDays = (data?.get("graceDays") as? Number)?.toInt() ?: 0,
            heldGuests = heldCount(),
            heldGuestDiscardFailures = failures,
        ))
    }

    /**
     * Leave `WITHHELD`, LOCAL ONLY — never a server delete, never `/guest/discard`. Held guests, the event queue and
     * the analytics `user_id` are kept. Emits `SignedOut(USER)`. Resolves `false` and does nothing when
     * `status() != WITHHELD`.
     *
     * ⚠ (s58.415, zero guest-loss G4) An ANONYMOUS withheld session — another project's or another API origin's guest —
     * is MOVED to a held slot (`autoRestore = false`, its project and origin; confirmed on disk) and NEVER revoked: it is
     * kept for the build it belongs to. No free held slot → stays `WITHHELD` and fails [SendoraCloudAuthError.HeldGuestLimit];
     * a hold that does not reach the disk fails `STORAGE_UNAVAILABLE`. An IDENTIFIED withheld session is cleared and its
     * token revoked fire-and-forget, as before (the account still has its credential).
     */
    suspend fun discardWithheld(): Result<Boolean> = serialize {
        val s = slot as? AuthSlot.Withheld ?: return@serialize Result.success(false)
        discardWithheldLocked(s)
    }

    private suspend fun discardWithheldLocked(s: AuthSlot.Withheld): Result<Boolean> {
        val effects = AuthWipeEffects(rotateDeviceId = false, clearQueue = false, clearUserId = false)
        if (!s.info.isAnonymous) {
            return Result.success(commit(AuthTx.Clear(
                reason = AuthSignedOutReason.USER, expectRefresh = s.refreshToken, revokeToken = s.refreshToken,
                effects = effects, stampHeldNoAutoRestore = false,
            )))
        }
        val free = freeHeldIndex() ?: return Result.failure(heldLimitError())
        val claims = decodeJwtPayload(s.accessToken)
        val held = HeldGuest(
            userId = s.info.userId.ifEmpty { claims?.optString("sub", "")?.takeIf { it.isNotEmpty() } ?: unknownOccupant(s.refreshToken) },
            sid = claims?.optString("sid", "")?.takeIf { it.isNotEmpty() },
            refreshToken = s.refreshToken, tokenAtHold = s.refreshToken, heldAt = nextHeldAt(),
            project = s.info.actualProjectId, autoRestore = false,
            accessToken = s.accessToken, origin = s.origin ?: machine.origin,
        )
        if (!writeHeld(free, held)) {
            heldSlots[free] = null
            storage.secureCommit(listOf(AuthKeys.HELD_SLOT_KEYS[free] to null))
            return Result.failure(storageUnavailableError())
        }
        // (s58.415, C5) the move is a hold: `guest_held{userId}` before `signed_out{user}`.
        emitAuthState(AuthStateChange.GuestHeld(held.userId, heldCount()))
        return Result.success(commit(AuthTx.Clear(
            reason = AuthSignedOutReason.USER, expectRefresh = s.refreshToken, revokeToken = null,
            effects = effects, stampHeldNoAutoRestore = false,
        )))
    }

    /**
     * The machine's RESET transaction (fixture row `reset.keeps_held`): the
     * sign-out row + clear the event queue; in `WITHHELD` the withheld discard +
     * queue clear. KEEPS held guests unless [includeHeldGuests], which releases
     * every slot LOCALLY (`GuestReleased(RESET)` each) with no server delete.
     *
     * ⚠ NOT wired to `SendoraCloud.reset()` on Android. 4.25.0's `reset()` never
     * signed out (it only forgets the analytics identity), and the wave-1
     * lockstep ruling is that a MINOR must not widen it, so the public call
     * keeps its 4.25.0 semantics. This transaction is the conformance replay's
     * subject for the RESET row and the single place a future auth-clearing
     * reset must go through.
     */
    internal suspend fun resetSession(includeHeldGuests: Boolean) {
        mutex.withLock {
            val effects = AuthWipeEffects(rotateDeviceId = true, clearQueue = true, clearUserId = true)
            // Decision C (2026-10-26): the sign-out row — a guest's token is dropped like an account's (clear + revoke).
            when (val s = slot) {
                // (s58.415, G4) RESET in withheld = DISCARD_WITHHELD: an anonymous withheld session is held, never revoked.
                is AuthSlot.Withheld -> discardWithheldLocked(s).getOrThrow().also { onAnonymousWipe(effects) }
                is AuthSlot.Session -> commit(AuthTx.Clear(AuthSignedOutReason.USER, null, s.record.refreshToken, effects, stampHeldNoAutoRestore = false))
                is AuthSlot.Limbo -> commit(AuthTx.Clear(AuthSignedOutReason.USER, null, s.refreshToken, effects, stampHeldNoAutoRestore = false))
                AuthSlot.Empty -> onAnonymousWipe(effects)
            }
            if (includeHeldGuests) {
                for (index in heldSlots.indices) {
                    val g = heldSlots[index]?.parsed ?: continue
                    if (!originMatches(g.origin)) continue // (G3) another origin's guest is never released here
                    commit(AuthTx.Release(index, g.userId, GuestReleasedReason.RESET, endReason = null, heldAt = g.heldAt))
                }
                // rev 3: the quarantine slots are guest handles too — released only here.
                for (index in quarantineSlots.indices) {
                    val q = quarantineSlots[index]?.parsed ?: continue
                    if (!originMatches(q.origin)) continue
                    commit(AuthTx.QuarantineRelease(index, q.userId, GuestReleasedReason.RESET, endReason = null, quarantinedAt = q.quarantinedAt))
                }
            }
        }
    }

    // ═══════════════════════════════════════════════════════════════════════
    // QUARANTINE (ADR-033 rev 3 §3.8) — recover / discard
    // ═══════════════════════════════════════════════════════════════════════

    /**
     * Try to sign back in as a quarantined guest: its token is presented to
     * `/token/refresh`. OK → installed exactly like [restoreHeldGuest]
     * (`SignedIn(RESTORE)` then `GuestReleased(RESTORED)`; a current guest is
     * held first, a current identified account is revoked). A server-confirmed
     * `deleted` (s58.415: the only one) → the slot is released (`GuestReleased(DEAD)`)
     * and this fails [SendoraCloudAuthError.HeldGuestGone]. Any other verdict →
     * the slot is KEPT and this fails `QUARANTINE_UNRECOVERABLE` (kind SERVER,
     * retryable). The slot's last access token rides as `accessTokenHint`. A slot
     * naming the CURRENT user fails `SLOT_IS_CURRENT` (kind CONFIG, nothing sent);
     * a slot of another API origin is never presented (`QUARANTINE_UNRECOVERABLE`,
     * kept). Queued in `UNKNOWN`; rejects `SESSION_WITHHELD`.
     */
    suspend fun recoverQuarantinedGuest(userId: String): Result<SendoraCloudAuthUser> {
        awaitSettledIfUnknown()?.let { return Result.failure(it) }
        return serialize {
            rejectIfWithheld()?.let { return@serialize Result.failure(it) }
            if (userId == currentUser?.id) return@serialize Result.failure(slotIsCurrentError())
            val index = quarantineSlots.indexOfFirst { it?.parsed?.userId == userId }
            if (index < 0) return@serialize Result.failure(quarantineNotFound(userId))
            val q = quarantineSlots[index]!!.parsed!!
            if (!originMatches(q.origin)) {
                return@serialize Result.failure(SendoraCloudAuthError.Unknown(
                    "This guest's token was issued by another API origin (${q.origin}); it is kept and never sent to this one",
                    code = "QUARANTINE_UNRECOVERABLE", kind = SendoraCloudAuthErrorKind.SERVER,
                ))
            }
            if (status() == AuthStatus.ANONYMOUS && freeHeldIndex() == null) return@serialize Result.failure(heldLimitError())
            // (s58.415, Batch C1) an undurable rotation of THIS slot is confirmed first — never re-rotated (no network).
            if (index in pendingQuarantineWrites &&
                settleSlotWrite(pendingQuarantineWrites, index, writeQuarantine(index, quarantineSlots[index]!!.parsed!!)) != SlotWrite.OK
            ) return@serialize Result.failure(storageUnavailableError())
            identityAttempt { expect ->
                // (s58.415, L2) the POST and the rotation's write run non-cancellably: a caller cancelled after the server
                // rotated must not leave the spent token in the slot.
                val (response, rotation) = withContext(NonCancellable) {
                    val r = client.post("/auth-service/token/refresh", refreshBody(q.refreshToken, q.accessToken))
                    r to r?.let { persistQuarantineRotation(index, q, it) }
                }
                if (response == null) return@identityAttempt Result.failure(SendoraCloudAuthError.Network("Could not reach the server to recover the quarantined guest"))
                if (response["success"] == false) {
                    val error = objectField(response["error"])
                    val code = error?.get("code") as? String
                    val endReason = objectField(error?.get("details"))?.get("endReason") as? String
                    if (code != null && isDeadRefreshError(code)) {
                        if (endReason != null && endReason in AuthMachineSets.RELEASE_HELD_ON_END_REASONS) {
                            commit(AuthTx.QuarantineRelease(index, q.userId, GuestReleasedReason.DEAD, endReason, quarantinedAt = q.quarantinedAt))
                            return@identityAttempt Result.failure(SendoraCloudAuthError.HeldGuestGone("The quarantined guest is no longer available ($endReason)", endReason))
                        }
                        return@identityAttempt Result.failure(SendoraCloudAuthError.Unknown(
                            "The server still refuses this guest's token; it stays quarantined",
                            code = "QUARANTINE_UNRECOVERABLE", kind = SendoraCloudAuthErrorKind.SERVER,
                        ))
                    }
                    return@identityAttempt Result.failure(parseError(response) ?: SendoraCloudAuthError.Unknown("Refresh failed"))
                }
                @Suppress("UNCHECKED_CAST")
                val data = response["data"] as? Map<String, Any?>
                    ?: return@identityAttempt Result.failure(SendoraCloudAuthError.Unknown("Malformed refresh response"))
                @Suppress("UNCHECKED_CAST")
                val trio = readTokenTrio((data["tokens"] as? Map<String, Any?>) ?: data)
                    ?: return@identityAttempt Result.failure(SendoraCloudAuthError.Unknown("Malformed refresh response"))
                // (step-2, Gemini LOW-2 / parity F13) A response with no `user` falls back to the token's claims — the
                // server has already rotated, so failing here would leave the spent token in the slot.
                @Suppress("UNCHECKED_CAST")
                val user = (data["user"] as? Map<String, Any?>)?.let(AuthCodecs::userFromMap)
                    ?: userFromClaims(trio.first, q.userId)
                if (user.id != q.userId) {
                    return@identityAttempt Result.failure(SendoraCloudAuthError.Unknown(
                        "The quarantined guest's refresh was answered for a different account; nothing was changed",
                        code = "HELD_GUEST_IDENTITY_MISMATCH",
                    ))
                }
                // Persist the rotation into the slot FIRST (the presented token is now spent server-side) — and CONFIRM it
                // (step-2 T8): not on disk ⇒ the slot keeps R2 in memory (re-written on the next tick) and nothing is installed.
                // (s58.415, L2) the write already ran inside the non-cancellable section above; this reads its outcome.
                if (rotation == SlotWrite.PENDING) {
                    return@identityAttempt Result.failure(storageUnavailableError())
                }
                val record = AuthRecord(user, trio.first, trio.second, clock() + trio.third * 1000L)
                if (verdictFor(record) == ProjectVerdict.MISMATCH) {
                    return@identityAttempt Result.failure(SendoraCloudAuthError.HeldGuestProjectMismatch(
                        "The quarantined guest belongs to project ${record.projectClaim}, not ${machine.expectedProjectId}",
                        record.projectClaim, machine.expectedProjectId,
                    ))
                }
                val outcome = commitIdentity(AuthTx.Install(
                    record = record, reason = InstallReason.RESTORE, expectIdentity = expect,
                    holdPreviousGuest = true, revokePreviousIdentified = true,
                    emit = Emit.SignedIn(AuthSignedInCause.RESTORE),
                ))
                if (outcome !is CommitOutcome.Applied) return@identityAttempt Result.failure(outcome.asError(record))
                // Install first, THEN release the slot (never a window with zero handles) — (step-2 T7) and only once the
                // installed session is CONFIRMED on disk: a pending commit keeps the slot (its rotated token is the only
                // durable copy); hydrate drops it later as a duplicate of the current user.
                if (!pendingCommit) commit(AuthTx.QuarantineRelease(index, q.userId, GuestReleasedReason.RESTORED, endReason = null, quarantinedAt = q.quarantinedAt))
                Result.success(record.user)
            }
        }
    }

    /**
     * Erase a quarantined guest for good (`POST /guest/discard` with its own
     * token). A 2xx or a 404 (the token is already dead) releases the slot
     * (`GuestReleased(DISCARDED)`); anything else keeps it. Rejects
     * `SESSION_WITHHELD`.
     */
    suspend fun discardQuarantinedGuest(userId: String): Result<Unit> = serialize {
        rejectIfWithheld()?.let { return@serialize Result.failure(it) }
        if (userId == currentUser?.id) return@serialize Result.failure(slotIsCurrentError())
        val index = quarantineSlots.indexOfFirst { it?.parsed?.let { q -> q.userId == userId && originMatches(q.origin) } == true }
        if (index < 0) return@serialize Result.failure(quarantineNotFound(userId))
        val q = quarantineSlots[index]!!.parsed!!
        val response = client.post("/auth-service/guest/discard", mapOf("refreshToken" to q.refreshToken))
            ?: return@serialize Result.failure(SendoraCloudAuthError.Network("discardQuarantinedGuest failed (network error)"))
        val err = parseError(response)
        if (err != null && err.status != 404) return@serialize Result.failure(err)
        commit(AuthTx.QuarantineRelease(index, q.userId, GuestReleasedReason.DISCARDED, endReason = null, quarantinedAt = q.quarantinedAt))
        Result.success(Unit)
    }

    private fun quarantineNotFound(userId: String) =
        SendoraCloudAuthError.Unknown("No quarantined guest with userId $userId", code = "QUARANTINED_GUEST_NOT_FOUND")

    /** (s58.415, G5) A slot verb named the CURRENT user: refused, nothing sent (acting on it would erase / replace the live session). */
    private fun slotIsCurrentError() = SendoraCloudAuthError.Unknown(
        "That guest is the current session, not a held or quarantined one; nothing was done",
        code = "SLOT_IS_CURRENT", kind = SendoraCloudAuthErrorKind.CONFIG,
    )

    private fun storageUnavailableError() = SendoraCloudAuthError.Unknown(
        "The device's secure storage cannot be read or written right now (e.g. the phone is locked or the disk is full); the stored session is kept — retry once it is available",
        code = "STORAGE_UNAVAILABLE", kind = SendoraCloudAuthErrorKind.NETWORK,
    )

    // ═══════════════════════════════════════════════════════════════════════
    // SESSION VERBS (not transitions; reject in WITHHELD)
    // ═══════════════════════════════════════════════════════════════════════

    // --- Password reset + email verification ---

    /** Trigger a password-reset email. Backend always succeeds even when address is unknown (anti-enumeration). */
    suspend fun requestPasswordReset(email: String): Result<Unit> = guardedResult {
        val response = client.post("/auth-service/password/forgot", mapOf("email" to email))
        parseError(response)?.let { Result.failure(it) } ?: Result.success(Unit)
    }

    /** Pair the reset-email token with the user's new password. */
    suspend fun resetPassword(token: String, newPassword: String): Result<Unit> = guardedResult {
        val response = client.post(
            "/auth-service/password/reset",
            mapOf("token" to token, "password" to newPassword),
        )
        parseError(response)?.let { Result.failure(it) } ?: Result.success(Unit)
    }

    /** Verify the email-address token from the link Sendora sent on signup. */
    suspend fun verifyEmail(token: String): Result<Unit> = guardedResult {
        val response = client.post("/auth-service/email/verify", mapOf("token" to token))
        parseError(response)?.let { Result.failure(it) } ?: Result.success(Unit)
    }

    /** Re-send the email-verification email for the currently-signed-in user. No-op when already verified. */
    suspend fun sendVerificationEmail(): Result<Unit> = guardedResult {
        rejectIfWithheld()?.let { return@guardedResult Result.failure(it) }
        val headers = bearerHeaders()
            ?: return@guardedResult Result.failure(SendoraCloudAuthError.Unauthorized("Not signed in"))
        val response = client.post("/auth-service/email/verify/resend", emptyMap(), headers)
        parseError(response)?.let { Result.failure(it) } ?: Result.success(Unit)
    }

    // --- MFA enrollment management (Bearer-authenticated) ---

    data class MfaEnrollment(val secret: String, val otpauthUrl: String, val recoveryCodes: List<String>)

    suspend fun enrollMfa(): Result<MfaEnrollment> = guardedResult {
        rejectIfWithheld()?.let { return@guardedResult Result.failure(it) }
        val headers = bearerHeaders()
            ?: return@guardedResult Result.failure(SendoraCloudAuthError.Unauthorized("Not signed in"))
        val response = client.post("/auth-service/mfa/enroll/start", emptyMap(), headers)
        @Suppress("UNCHECKED_CAST")
        val data = response?.get("data") as? Map<String, Any?>
            ?: return@guardedResult Result.failure(SendoraCloudAuthError.Unknown("Malformed enrollment response"))
        val secret = data["secret"] as? String
        val url = data["otpauthUrl"] as? String
        @Suppress("UNCHECKED_CAST")
        val codes = (data["recoveryCodes"] as? List<String>) ?: emptyList()
        if (secret.isNullOrEmpty() || url.isNullOrEmpty()) {
            return@guardedResult Result.failure(SendoraCloudAuthError.Unknown("Malformed enrollment response"))
        }
        Result.success(MfaEnrollment(secret, url, codes))
    }

    suspend fun confirmMfa(code: String): Result<Boolean> = guardedResult {
        rejectIfWithheld()?.let { return@guardedResult Result.failure(it) }
        val headers = bearerHeaders()
            ?: return@guardedResult Result.failure(SendoraCloudAuthError.Unauthorized("Not signed in"))
        val response = client.post("/auth-service/mfa/enroll/confirm", mapOf("code" to code), headers)
        @Suppress("UNCHECKED_CAST")
        val confirmed = (response?.get("data") as? Map<String, Any?>)?.get("confirmed") as? Boolean ?: false
        Result.success(confirmed)
    }

    /**
     * Disable MFA.
     *
     * ⚠ STEP-UP gated (s58.319): a token whose `auth_time` is stale is refused
     * with 403 `RECENT_AUTH_REQUIRED` ([SendoraCloudAuthErrorKind.RECENT_AUTH_REQUIRED]).
     *
     * ⚠ The response used to be DISCARDED, and `ApiClient` is documented "never
     * throws — errors log and the call returns null", so that refusal, a
     * timeout, and an open circuit breaker all reported MFA as off while TOTP
     * stayed enrolled server-side.
     */
    suspend fun disableMfa(): Result<Unit> = guardedResult {
        rejectIfWithheld()?.let { return@guardedResult Result.failure(it) }
        val headers = bearerHeaders()
            ?: return@guardedResult Result.failure(SendoraCloudAuthError.Unauthorized("Not signed in"))
        val response = client.post("/auth-service/mfa/disable", emptyMap(), headers)
        parseError(response)?.let { return@guardedResult Result.failure(it) }
        Result.success(Unit)
    }

    // --- Device sessions self-service ---

    data class DeviceSession(
        val id: String,
        val deviceInfo: String?,
        val lastUsedAt: String?,
        val createdAt: String,
    )

    suspend fun listMySessions(): List<DeviceSession> = guardedValue {
        rejectIfWithheld()?.let { throw it }
        val headers = bearerHeaders() ?: return@guardedValue emptyList()
        val response = client.get("/auth-service/sessions/me", headers)
        @Suppress("UNCHECKED_CAST")
        val arr = response?.get("data") as? List<Map<String, Any?>> ?: return@guardedValue emptyList()
        arr.mapNotNull { row ->
            val id = row["id"] as? String ?: return@mapNotNull null
            val createdAt = row["createdAt"] as? String ?: return@mapNotNull null
            DeviceSession(
                id = id,
                deviceInfo = row["deviceInfo"] as? String,
                lastUsedAt = row["lastUsedAt"] as? String,
                createdAt = createdAt,
            )
        }
    }

    /**
     * Revoke one of the caller's own sessions ("sign out that device").
     *
     * ⚠ Widened `Unit` -> `Result<Unit>` in 4.21.0 (source-compatible). It
     * previously discarded the response entirely: a "sign out this device"
     * button that reports success on a failure is the one place a user acts
     * on the claim and then stops worrying about a device they no longer control.
     */
    suspend fun revokeSession(sessionId: String): Result<Unit> = guardedResult {
        rejectIfWithheld()?.let { return@guardedResult Result.failure(it) }
        val headers = bearerHeaders()
            ?: return@guardedResult Result.failure(SendoraCloudAuthError.Unauthorized("Not signed in"))
        val response = client.delete("/auth-service/sessions/me/$sessionId", headers)
        parseError(response)?.let { return@guardedResult Result.failure(it) }
        Result.success(Unit)
    }

    /** Revoke every session for the caller. Same 4.21.0 change as [revokeSession]. */
    suspend fun revokeAllSessions(): Result<Unit> = guardedResult {
        rejectIfWithheld()?.let { return@guardedResult Result.failure(it) }
        val headers = bearerHeaders()
            ?: return@guardedResult Result.failure(SendoraCloudAuthError.Unauthorized("Not signed in"))
        val response = client.delete("/auth-service/sessions/me", headers)
        parseError(response)?.let { return@guardedResult Result.failure(it) }
        Result.success(Unit)
    }

    /** One credential linked to an account (ADR-030 read side, s58.270). */
    data class LinkedIdentity(
        val provider: String,
        val email: String?,
        val linkedAt: String,
    )

    /** Result of [listLinkedIdentities] — the full connected-account set. */
    data class LinkedIdentitiesResult(
        val identities: List<LinkedIdentity>,
        val hasPassword: Boolean,
    )

    /**
     * List the auth methods/identities linked to the current account (ADR-030
     * read side, s58.270): every social/gaming identity plus a [hasPassword]
     * flag — the cross-device / reinstall-durable source of truth for a
     * "Connected: Play Games · Google" UI. Bearer-authenticated network read
     * that resolves a fresh access token first.
     */
    suspend fun listLinkedIdentities(): Result<LinkedIdentitiesResult> = serialize {
        rejectIfWithheld()?.let { return@serialize Result.failure(it) }
        val token = getAccessToken()
            ?: return@serialize Result.failure(SendoraCloudAuthError.Unauthorized("Sign in before listing linked identities"))
        val headers = mapOf("Authorization" to "Bearer $token")
        val response = client.get("/auth-service/me/identities", headers)
            ?: return@serialize Result.failure(SendoraCloudAuthError.Network("listLinkedIdentities failed (network error)"))
        val err = parseError(response)
        if (err != null) return@serialize Result.failure(err)
        @Suppress("UNCHECKED_CAST")
        val data = response["data"] as? Map<String, Any?>
            ?: return@serialize Result.failure(SendoraCloudAuthError.Unknown("Malformed identities response"))
        @Suppress("UNCHECKED_CAST")
        val rows = data["identities"] as? List<Map<String, Any?>> ?: emptyList()
        val identities = rows.mapNotNull { row ->
            val provider = row["provider"] as? String ?: return@mapNotNull null
            if (provider.isEmpty()) return@mapNotNull null
            val linkedAt = row["linkedAt"] as? String ?: return@mapNotNull null
            LinkedIdentity(provider = provider, email = row["email"] as? String, linkedAt = linkedAt)
        }
        val hasPassword = data["hasPassword"] as? Boolean ?: false
        Result.success(LinkedIdentitiesResult(identities = identities, hasPassword = hasPassword))
    }

    /**
     * Remove one linked provider from the signed-in account — what a
     * "Disconnect" button beside each entry on a Connected Accounts screen
     * calls. ⚠ The server REFUSES to remove the last way into the account
     * (`LAST_CREDENTIAL`); prefer disabling the tap when
     * `identities.size + (if (hasPassword) 1 else 0) <= 1`. An absent provider
     * is NOT reported as a successful removal. Emits `UserUpdated(UNLINK)` when
     * the server returned the updated user.
     */
    suspend fun unlink(provider: String): Result<UnlinkResult> = serialize {
        rejectIfWithheld()?.let { return@serialize Result.failure(it) }
        val token = getAccessToken()
            ?: return@serialize Result.failure(SendoraCloudAuthError.Unauthorized("Sign in before unlinking an identity"))
        val headers = mapOf("Authorization" to "Bearer $token")
        val escaped = URLEncoder.encode(provider, "UTF-8")
        val response = client.delete("/auth-service/me/identities/$escaped", headers)
            ?: return@serialize Result.failure(SendoraCloudAuthError.Network("unlink failed (network error)"))
        val err = parseError(response)
        if (err != null) return@serialize Result.failure(err)
        @Suppress("UNCHECKED_CAST")
        val data = response["data"] as? Map<String, Any?>
            ?: return@serialize Result.failure(SendoraCloudAuthError.Unknown("Malformed unlink response"))
        Result.success(
            UnlinkResult(
                provider = data["provider"] as? String ?: provider,
                removed = (data["removed"] as? Number)?.toInt() ?: 0,
                remaining = (data["remaining"] as? Number)?.toInt() ?: 0,
            ),
        )
    }

    private fun bearerHeaders(): Map<String, String>? {
        val token = accessToken ?: return null
        return mapOf("Authorization" to "Bearer $token")
    }

    internal val passkeys: SendoraCloudPasskeys by lazy {
        SendoraCloudPasskeys(
            client = client,
            secureAvailable = { storage.isSecureAvailable },
            bearerProvider = { if (slot is AuthSlot.Withheld) null else getAccessToken() },
            // (step-2, review M3) the INV-17 gate, before the system sheet: never a passkey session over an unreadable one.
            storageGate = { awaitSettledIfUnknown() },
            installSession = { payload -> withContext(io) {
                mutex.withLock {
                    // A passkey sign-in is a SWITCH through the commit funnel: the
                    // minted session is validated, a current guest is HELD, and
                    // only then is the new session installed.
                    if (storageUnavailable) {
                        // Unreadable again (a re-read failed): install NOTHING over it; the minted session is revoked.
                        (payload["tokens"] as? Map<*, *>)?.get("refreshToken")?.let { rt -> background { client.post("/auth-service/token/revoke", mapOf("refreshToken" to rt)) } }
                        throw storageUnavailableError()
                    }
                    if (!storage.isSecureAvailable || slot is AuthSlot.Withheld) null
                    else identityAttempt { expect ->
                        val response = mapOf("data" to payload)
                        val record = parseRecord(response, clock()) ?: return@identityAttempt null
                        val outcome = commitIdentity(AuthTx.Install(
                            record = record, reason = InstallReason.SIGN_IN, expectIdentity = expect,
                            holdPreviousGuest = true, revokePreviousIdentified = true,
                            emit = Emit.SignedIn(AuthSignedInCause.SIGN_IN),
                        ))
                        if (outcome is CommitOutcome.Applied) {
                            recordLegacyResponseSignals(payload, record.user)
                            record.user
                        } else if (outcome is CommitOutcome.StorageFailed || outcome is CommitOutcome.HeldLimit) {
                            throw outcome.asError(record)
                        } else null
                    }
                }
            } },
        )
    }

    // ═══════════════════════════════════════════════════════════════════════
    // Internals — attempts, queueing, held-slot helpers, the refresh paths
    // ═══════════════════════════════════════════════════════════════════════

    /**
     * Coercion boundary for a public auth op that answers with a [Result]:
     * anything thrown inside becomes a typed [SendoraCloudAuthError] failure
     * (see [asAuthError]) instead of escaping raw with no `kind` to branch on.
     *
     * [CancellationException] is rethrown BEFORE the catch-all, and that
     * ordering is load-bearing — reporting a cancelled coroutine as a failure
     * would hide the cancellation from the caller's scope.
     */
    private suspend fun <T> guardedResult(block: suspend () -> Result<T>): Result<T> =
        try {
            withContext(io) { block() }
        } catch (e: CancellationException) {
            throw e
        } catch (t: Throwable) {
            Result.failure(asAuthError(t))
        }

    /**
     * [guardedResult] for an op that answers with a plain value: the failure can
     * only be reported by throwing, so it is thrown typed.
     */
    private suspend fun <T> guardedValue(block: suspend () -> T): T =
        try {
            withContext(io) { block() }
        } catch (e: CancellationException) {
            throw e
        } catch (t: Throwable) {
            throw asAuthError(t)
        }

    /**
     * The single choke point every mutating public auth op passes through: the
     * serialization `mutex` — so a UI double-submit can't mint two anonymous
     * users or interleave a signIn + signOut — plus [guardedResult]'s coercion.
     * Keeping both here is what makes the coercion impossible to forget when a
     * new op is added.
     */
    private suspend fun <T> serialize(block: suspend () -> Result<T>): Result<T> =
        mutex.withLock { guardedResult(block) }

    /** The `withheld | <verb>` row: a typed refusal, no network, no write. */
    private fun rejectIfWithheld(): SendoraCloudAuthError? =
        if (slot is AuthSlot.Withheld) SendoraCloudAuthError.SessionWithheld(
            "The stored session belongs to another project and is withheld; call discardWithheld() or relaunch with the matching expectedProjectId",
        ) else null

    /**
     * INV-5: a session-installing verb in `UNKNOWN` is QUEUED until the single
     * gap-fill refresh settles the status — it never executes its network call
     * over an unsettled record. Runs OUTSIDE `mutex` so a waiting verb never
     * blocks `signOut()`. Offline, the proactive cron keeps retrying the
     * refresh and completes the waiters when it lands.
     */
    private suspend fun awaitSettledIfUnknown(): SendoraCloudAuthError? = withContext(io) { awaitSettledIfUnknownOnIo() }

    /** (step-2 T16) [awaitSettledIfUnknown]'s body — it re-reads (hydrate) and refreshes (marker commit): never on Main. */
    private suspend fun awaitSettledIfUnknownOnIo(): SendoraCloudAuthError? {
        // (s58.415, H9) The secure tier could not even be OPENED (a Keystore error at launch): one re-open, else the typed
        // refusal at once — the 4.x `SecureStorageUnavailable` contract, but the status stays UNKNOWN, never SIGNED_OUT.
        if (storageUnavailable && !storage.isSecureAvailable && !recoverStorage()) {
            return SendoraCloudAuthError.SecureStorageUnavailable("EncryptedSharedPreferences could not be opened — the stored session is kept; retry")
        }
        // rev 3, INV-17: an unreadable store is waited on (re-read every second), then refused — NEVER minted over.
        if (storageUnavailable) awaitStorageReadable()?.let { return it }
        // (s58.415, Batch C2) keys given up as unreadable: re-read; still failing → refused with nothing sent.
        guardGivenUpKeys()?.let { return it }
        while (hydrated && slot is AuthSlot.Limbo) {
            refreshAccessToken(staleToken = STALE_NONE)
            if (slot !is AuthSlot.Limbo) return null
            val waiter = CompletableDeferred<Unit>()
            synchronized(settleWaiters) {
                if (slot !is AuthSlot.Limbo) return null
                settleWaiters += waiter
            }
            waiter.await()
        }
        return null
    }

    /**
     * (rev 3, INV-17) A session-installing verb while a storage READ is failing: re-read every second for up to
     * `STORAGE_UNAVAILABLE_QUEUE_MS`, then `STORAGE_UNAVAILABLE` (kind NETWORK, retryable). Never a mint over a
     * session we cannot read — once the device unlocks, the next write would overwrite the real account (FS3).
     */
    private suspend fun awaitStorageReadable(): SendoraCloudAuthError? {
        val deadline = clock() + AuthMachineSets.STORAGE_UNAVAILABLE_QUEUE_MS
        var unlockedThroughout = deviceUnlocked()
        while (true) {
            if (recoverStorage()) return null
            unlockedThroughout = unlockedThroughout && deviceUnlocked()
            val left = deadline - clock()
            if (left <= 0L && unlockedThroughout) {
                // (step-2 T2, review M2) It kept failing for the WHOLE window with the user unlocked: on Android a
                // per-value EncryptedSharedPreferences decrypt failure is DETERMINISTIC (same bytes, same in-memory
                // keyset — no Keystore call per value), so it will never succeed. Holding forever would lock the player
                // out of every verb for good. Proceed as if absent; nothing is deleted.
                acceptPermanentReadFailure()
                return null
            }
            if (left <= 0L) return storageUnavailableError()
            sleep(minOf(1_000L, left))
        }
    }

    /** (step-2 T2) Give up on the reads that failed for good: hydrate what IS readable, delete nothing. */
    private fun acceptPermanentReadFailure() = synchronized(hydrateLock) {
        if (!storageUnavailable) return@synchronized
        permanentlyUnreadable += sessionReadErrors
        overwriteGuard += sessionReadErrors
        SendoraCloudLogger.error("Stored session keys ${sessionReadErrors.sorted()} cannot be read on an unlocked device — continuing without them (their bytes are kept)")
        hydrate()
        // (Batch C2) A coherent `auth_session` made the session out of what IS readable: the unreadable keys are that same
        // session's own copies — nothing else's credential to protect.
        if (slot is AuthSlot.Session) overwriteGuard.clear()
        if (storageUnavailable) return@synchronized
        notifySettledIfNeeded()
        runDeferredSignOut()
    }

    /**
     * (rev 3, INV-17) Re-read the store; on success the normal hydrate runs and a recovered session is announced
     * (`SignedIn`, no cause — the RN `recover` parity). `true` when the store is readable now. Called by every
     * queued verb, and by the parent SDK on `ACTION_USER_UNLOCKED` and on app foreground.
     */
    internal fun recoverStorage(): Boolean = synchronized(hydrateLock) {
        if (!storageUnavailable) return@synchronized true
        // (s58.415, H9) a store that failed to OPEN is opened again first.
        if (!storage.isSecureAvailable && !storage.reopenSecure()) return@synchronized false
        hydrate()
        if (storageUnavailable) return@synchronized false
        // (step-2 T9) A sign-out requested meanwhile runs now — and the recovered session is not announced first.
        if (!deferredSignOut) currentUser?.let { emitAuthState(AuthStateChange.SignedIn(it)) }
        notifySettledIfNeeded()
        runDeferredSignOut()
        true
    }

    private fun notifySettledIfNeeded() {
        if (slot is AuthSlot.Limbo) return
        val waiters = synchronized(settleWaiters) { settleWaiters.toList().also { settleWaiters.clear() } }
        waiters.forEach { it.complete(Unit) }
    }

    /** The identity CAS key (INV-2): the `sid` family when the token carries one, else the refresh token itself. */
    private fun identityKey(): String? = when (val s = slot) {
        is AuthSlot.Session -> s.record.sid ?: s.record.refreshToken
        is AuthSlot.Limbo -> s.refreshToken
        is AuthSlot.Withheld -> "withheld:" + s.refreshToken
        AuthSlot.Empty -> null
    }

    /**
     * An identity-changing attempt (§3.3 scheduling rules): awaits any in-flight
     * refresh at START (so the request is built against the post-rotation
     * session), pauses the proactive cron for its duration, and hands the block
     * the identity snapshot its result will be CAS'd against at commit.
     */
    private suspend fun <T> identityAttempt(block: suspend (expect: String?) -> T): T {
        // rev 3, INV-16: a rotated pair still pending its write lands BEFORE an identity verb builds on it.
        refreshMutex.withLock { if (anyPendingWrite()) commit(AuthTx.RetryPendingCommit) }
        // (s58.415, D3) a Block Store backup not yet read in this process is imported before any identity change (a
        // sign-in on a fresh install must not overwrite the backup's guest before it is held on this device).
        reconcileBackupIfPending()
        identityAttemptPending = true
        try {
            return block(identityKey())
        } finally {
            identityAttemptPending = false
        }
    }

    /**
     * An identity commit awaits any refresh in flight at COMMIT time too, and excludes one while it runs.
     *
     * (step-2 T5, review M5) Before it HOLDS the current guest: when that guest's last refresh outcome is UNKNOWN (a
     * grace retry is pending for its token — the server may already have rotated it), run that ONE refresh now, so the
     * hold carries the live successor and not a possibly-spent token (restoring a spent token past the grace is
     * `reuse` → kept forever). Offline it stays as is (a restore inside the grace replays).
     */
    private suspend fun commitIdentity(tx: AuthTx.Install): CommitOutcome {
        if (tx.holdPreviousGuest) {
            val current = (slot as? AuthSlot.Session)?.record
            if (current != null && current.user.isAnonymous && current.user.id != tx.record.user.id && graceRetry?.sent == current.refreshToken) {
                refreshAccessToken(staleToken = current.accessToken, graceAttempt = true)
            }
        }
        return refreshMutex.withLock { commit(tx) }
    }

    private suspend fun commitIdentityUser(tx: AuthTx.UpdateUser): Boolean = refreshMutex.withLock { commit(tx) }

    private fun heldCount(): Int = heldSlots.count { it != null }

    /** ADR-033 §3.2's T = |held| + (current anonymous ? 1 : 0) — the quantity bounded by K at MINT. */
    private fun totalGuests(): Int = heldCount() + if (currentUser?.isAnonymous == true) 1 else 0

    private fun heldLimitError() = SendoraCloudAuthError.HeldGuestLimit(
        "All $HELD_CAPACITY held-guest slots are occupied (or none is eligible) — restoreHeldGuest(id) or discardHeldGuest(id) first",
    )

    /** `id` may be omitted ONLY when exactly one guest is held (§3.5 — the dialog-to-tap TOCTOU). */
    private fun resolveHeldIndex(id: String?): Result<Int> {
        // (s58.415, G5) the CURRENT user's slot is refused by name, never picked; (G3) another origin's slot is reserved.
        if (id != null && id == currentUser?.id) return Result.failure(slotIsCurrentError())
        val occupied = heldSlots.indices.filter { i -> heldSlots[i]?.parsed?.let { it.userId != currentUser?.id && originMatches(it.origin) } == true }
        if (id == null) {
            return when (occupied.size) {
                0 -> Result.failure(SendoraCloudAuthError.Unknown("No held guest on this device", code = "HELD_GUEST_NOT_FOUND"))
                1 -> Result.success(occupied.single())
                else -> Result.failure(SendoraCloudAuthError.AmbiguousHeldGuest(
                    "${occupied.size} guests are held on this device — pass the userId of the one you mean",
                ))
            }
        }
        val index = occupied.firstOrNull { heldSlots[it]?.parsed?.userId == id }
            ?: return Result.failure(SendoraCloudAuthError.Unknown("No held guest with id $id", code = "HELD_GUEST_NOT_FOUND"))
        return Result.success(index)
    }

    /** Auto-restore eligibility (§3.3): `autoRestore` set and the slot's project not mismatching this build's. */
    private fun eligibleHeldIndicesNewestFirst(): List<Int> {
        val expected = machine.expectedProjectId ?: machine.projectId
        return heldSlots.indices
            .filter { i ->
                val g = heldSlots[i]?.parsed ?: return@filter false
                g.autoRestore && originMatches(g.origin) && g.userId != currentUser?.id && (g.project == null || expected == null || g.project == expected)
            }
            .sortedByDescending { heldSlots[it]!!.parsed!!.heldAt }
    }

    private sealed class RestoreOutcome {
        data class Restored(val user: SendoraCloudAuthUser) : RestoreOutcome()
        data class Dead(val endReason: String?) : RestoreOutcome()
        data class Kept(val endReason: String?) : RestoreOutcome()
        data class Mismatch(val slotProject: String?, val expected: String?) : RestoreOutcome()
        data class Failed(val error: SendoraCloudAuthError) : RestoreOutcome()
    }

    /**
     * The RESTORE rows (30–31). Project check FIRST (client-side, no network);
     * `refreshHeld()` → ProjectGuard on the RESPONSE; install the held record as
     * current (holding a current guest / revoking a current identified account)
     * BEFORE removing the slot — never a window with zero handles to a guest.
     * Both paths (explicit restore and the MINT auto-restore) emit
     * `SignedIn(RESTORE)` then `GuestReleased(RESTORED)` — install, then release.
     */
    private suspend fun restoreSlot(index: Int): RestoreOutcome {
        val guest = heldSlots[index]?.parsed
            ?: return RestoreOutcome.Failed(SendoraCloudAuthError.Unknown("Held guest not found", code = "HELD_GUEST_NOT_FOUND"))
        val expected = machine.expectedProjectId ?: machine.projectId
        if (guest.project != null && expected != null && guest.project != expected) {
            return RestoreOutcome.Mismatch(guest.project, expected)
        }
        return identityAttempt { expect ->
            when (val r = refreshHeld(index)) {
                is HeldRefresh.Dead -> RestoreOutcome.Dead(r.endReason)
                is HeldRefresh.Kept -> RestoreOutcome.Kept(r.endReason)
                is HeldRefresh.Failed -> RestoreOutcome.Failed(r.error)
                is HeldRefresh.Rotated -> {
                    val record = r.record
                    if (verdictFor(record) == ProjectVerdict.MISMATCH) {
                        // Record the claim the response just revealed (the slot had
                        // `null`); the rotation is already persisted. Install nothing.
                        commit(AuthTx.RotateHeld(index, sent = record.refreshToken, newRefresh = record.refreshToken, project = record.projectClaim, recordProject = true))
                        return@identityAttempt RestoreOutcome.Mismatch(record.projectClaim, machine.expectedProjectId)
                    }
                    if (slot is AuthSlot.Session && (slot as AuthSlot.Session).record.user.isAnonymous && freeHeldIndex(excluding = index) == null) {
                        return@identityAttempt RestoreOutcome.Failed(heldLimitError())
                    }
                    val outcome = commitIdentity(AuthTx.Install(
                        record = record, reason = InstallReason.RESTORE, expectIdentity = expect,
                        holdPreviousGuest = true, revokePreviousIdentified = true,
                        emit = Emit.SignedIn(AuthSignedInCause.RESTORE),
                    ))
                    if (outcome !is CommitOutcome.Applied) return@identityAttempt RestoreOutcome.Failed(outcome.asError(record))
                    // Install first, THEN release the slot — on both paths (explicit
                    // restore and the MINT auto-restore), so the events read
                    // `SignedIn(RESTORE)` then `GuestReleased(RESTORED)` (fixture rows
                    // `restore.held_guest` + `mint.auto_restore`).
                    // (step-2 T7) …and only once the installed session is CONFIRMED on disk. A pending commit keeps the slot
                    // (rotated in place by refreshHeld — the guest's only durable copy); hydrate's INV-9 dedupe drops it later.
                    if (!pendingCommit) commit(AuthTx.Release(index, guest.userId, GuestReleasedReason.RESTORED, endReason = null, heldAt = guest.heldAt))
                    RestoreOutcome.Restored(record.user)
                }
            }
        }
    }

    /** The CLAIM row (29): refreshHeld → persist into the slot → `POST /merge` → install the target pair → release. */
    private suspend fun claimSlot(index: Int): Result<ClaimResult> = identityAttempt { expect ->
        val guestId = heldSlots[index]?.parsed?.userId
        when (val r = refreshHeld(index)) {
            is HeldRefresh.Dead -> Result.failure(SendoraCloudAuthError.HeldGuestGone("The held guest is no longer available (${r.endReason})", r.endReason))
            is HeldRefresh.Kept -> Result.failure(SendoraCloudAuthError.RestoreFailed("The held guest's token was refused without proof it is gone; the slot is kept — retry later", r.endReason))
            is HeldRefresh.Failed -> Result.failure(r.error)
            is HeldRefresh.Rotated -> mergeRaw(r.record.refreshToken, expect, release = guestId?.let { Triple(index, it, heldSlots[index]?.parsed?.heldAt) })
        }
    }

    /**
     * `POST /merge { anonymousRefreshToken, targetRefreshToken }` → install the rotated TARGET pair (same user),
     * `UserUpdated(MERGE)`. ⚠ 4.28.1 (found by the first Android live run): the body said `{ anonRefreshToken,
     * refreshToken }`, which `authMergeSchema` refuses (400 VALIDATION_ERROR) — `claimHeldGuest()` and `merge()`
     * had never worked against a real server; the unit suites asserted the wrong names. Pinned to the shared
     * schema's keys by `WireSchemaContractTest`.
     */
    private suspend fun mergeRaw(anonRefreshToken: String, expect: String?, release: Triple<Int, String, Long?>? = null): Result<ClaimResult> {
        val current = slot as? AuthSlot.Session
            ?: return Result.failure(SendoraCloudAuthError.Unauthorized("merge requires an identified session"))
        val response = client.post("/auth-service/merge", mapOf("anonymousRefreshToken" to anonRefreshToken, "targetRefreshToken" to current.record.refreshToken))
        parseError(response)?.let { return Result.failure(it) }
        @Suppress("UNCHECKED_CAST")
        val data = response?.get("data") as? Map<String, Any?>
            ?: return Result.failure(SendoraCloudAuthError.Unknown("Malformed merge response"))
        @Suppress("UNCHECKED_CAST")
        val tokens = data["tokens"] as? Map<String, Any?>
            ?: return Result.failure(SendoraCloudAuthError.Unknown("Malformed merge response"))
        val trio = readTokenTrio(tokens) ?: return Result.failure(SendoraCloudAuthError.Unknown("Malformed merge response"))
        val record = AuthRecord(current.record.user, trio.first, trio.second, clock() + trio.third * 1000L)
        val outcome = commitIdentity(AuthTx.Install(
            record = record, reason = InstallReason.CLAIM, expectIdentity = expect,
            holdPreviousGuest = false, revokePreviousIdentified = false,
            emit = Emit.UserUpdated(AuthUserUpdatedCause.MERGE),
        ))
        if (outcome !is CommitOutcome.Applied) return Result.failure(outcome.asError(record))
        release?.let { (i, userId, heldAt) -> commit(AuthTx.Release(i, userId, GuestReleasedReason.CLAIMED, endReason = null, heldAt = heldAt)) }
        fun n(k: String) = (data[k] as? Number)?.toInt() ?: 0
        return Result.success(ClaimResult(record.user, MergeStats(
            mergedUserId = data["mergedUserId"] as? String ?: record.user.id,
            deletedAnonymousId = data["deletedAnonymousId"] as? String ?: "",
            eventsReassigned = n("eventsReassigned"), profilesReassigned = n("profilesReassigned"),
            profilesDropped = n("profilesDropped"), entitiesReassigned = n("entitiesReassigned"),
            entitiesDropped = n("entitiesDropped"), pushTokensReassigned = n("pushTokensReassigned"),
        )))
    }

    private sealed class HeldRefresh {
        data class Rotated(val record: AuthRecord) : HeldRefresh()
        data class Dead(val endReason: String?) : HeldRefresh()
        data class Kept(val endReason: String?) : HeldRefresh()
        data class Failed(val error: SendoraCloudAuthError) : HeldRefresh()
    }

    /**
     * Present a HELD token to `/token/refresh` (the only time a held token is
     * ever presented — the proactive cron never refreshes a held guest). A
     * rotation is persisted INTO ITS SLOT by sent-token CAS before anything
     * else happens (row 22).
     *
     * (s58.415, zero guest-loss G1) A dead verdict releases the slot ONLY on a server-confirmed `deleted` (the slot's last
     * access token rides as `accessTokenHint`). Any other dead verdict MOVES the token to a free quarantine slot
     * (confirmed) and then releases the held slot by occupant; with no free quarantine slot the held slot is KEPT with
     * `autoRestore = false` (confirmed), so neither auto-restore nor `ensureSession()` presents it again. Both surface a
     * retryable `restore_failed` ([HeldRefresh.Kept]). (L2) The POST and the slot write run non-cancellably.
     */
    private suspend fun refreshHeld(index: Int): HeldRefresh {
        // ⚠ (s58.415, Batch C1 — Codex #1) A rotation of this slot that never reached the disk is re-written and CONFIRMED
        // before the slot is presented again: re-rotating an undurable R2 → R3 strands R1 (ADR-036 recovers only a DIRECT
        // successor never presented). Still not durable → STORAGE_UNAVAILABLE, nothing sent.
        if (index in pendingHeldWrites) {
            val pending = heldSlots[index]?.parsed
            if (pending == null || settleSlotWrite(pendingHeldWrites, index, writeHeld(index, pending)) != SlotWrite.OK) {
                return HeldRefresh.Failed(storageUnavailableError())
            }
        }
        val guest = heldSlots[index]?.parsed
            ?: return HeldRefresh.Failed(SendoraCloudAuthError.Unknown("Held guest not found", code = "HELD_GUEST_NOT_FOUND"))
        if (!originMatches(guest.origin)) return HeldRefresh.Failed(SendoraCloudAuthError.Unknown("Held guest not found", code = "HELD_GUEST_NOT_FOUND"))
        return withContext(NonCancellable) { refreshHeldLocked(index, guest) }
    }

    private suspend fun refreshHeldLocked(index: Int, guest: HeldGuest): HeldRefresh {
        val sent = guest.refreshToken
        val response = client.post("/auth-service/token/refresh", refreshBody(sent, guest.accessToken))
            ?: return HeldRefresh.Failed(SendoraCloudAuthError.Network("Could not reach the server to refresh the held guest"))
        if (response["success"] == false) {
            val error = objectField(response["error"])
            val code = error?.get("code") as? String
            val endReason = objectField(error?.get("details"))?.get("endReason") as? String
            if (code != null && isDeadRefreshError(code)) {
                if (endReason != null && endReason in AuthMachineSets.RELEASE_HELD_ON_END_REASONS) {
                    commit(AuthTx.Release(index, guest.userId, GuestReleasedReason.DEAD, endReason, heldAt = guest.heldAt))
                    return HeldRefresh.Dead(endReason)
                }
                commit(AuthTx.QuarantineHeld(index, guest, endReason))
                return HeldRefresh.Kept(endReason)
            }
            return HeldRefresh.Failed(parseError(response) ?: SendoraCloudAuthError.Unknown("Refresh failed"))
        }
        @Suppress("UNCHECKED_CAST")
        val data = response["data"] as? Map<String, Any?>
            ?: return HeldRefresh.Failed(SendoraCloudAuthError.Unknown("Malformed refresh response"))
        @Suppress("UNCHECKED_CAST")
        val tokenFields = (data["tokens"] as? Map<String, Any?>) ?: data // nested since s58.76 (see refreshAccessToken)
        val trio = readTokenTrio(tokenFields) ?: return HeldRefresh.Failed(SendoraCloudAuthError.Unknown("Malformed refresh response"))
        // (step-2, parity F13) no `user` on the answer → the token's claims (the server has already rotated).
        @Suppress("UNCHECKED_CAST")
        val user = (data["user"] as? Map<String, Any?>)?.let(AuthCodecs::userFromMap)
            ?: userFromClaims(trio.first, guest.userId)
        // ⚠ IDENTITY TRIPWIRE (s58.360, parity RN 1.41.2 / web 3.24.2 / iOS 5.4.2). The
        // refresh must come back for the held GUEST. Before the server fix
        // `/token/refresh` preferred the `sd_rt` cookie over the body; wherever a cookie
        // jar replayed the signed-in ACCOUNT's cookie the 200 was the account's, and
        // committing it overwrote the guest's only token. (This SDK's HttpURLConnection
        // sends cookies only if the host app installed a default CookieHandler.)
        // Refuse BEFORE the slot write: nothing written, nothing installed, slot kept.
        if (user.id.isNotEmpty() && user.id != guest.userId) {
            return HeldRefresh.Failed(
                SendoraCloudAuthError.Unknown(
                    "The held guest's refresh was answered for a different account; nothing was changed",
                    code = "HELD_GUEST_IDENTITY_MISMATCH",
                ),
            )
        }
        val record = AuthRecord(user, trio.first, trio.second, clock() + trio.third * 1000L)
        when (commit(AuthTx.RotateHeld(index, sent = sent, newRefresh = trio.second, project = null, recordProject = false, newAccess = trio.first))) {
            SlotWrite.CAS -> return HeldRefresh.Failed(SendoraCloudAuthError.Superseded("The held slot changed while its token was being refreshed"))
            // (step-2 T8) The rotated token is NOT on disk (the old one is spent server-side): it stays in the in-memory
            // slot (re-written on the next tick; a retry presents it) and this attempt stops — kept, retryable.
            SlotWrite.PENDING -> return HeldRefresh.Kept(null)
            SlotWrite.OK -> Unit
        }
        return HeldRefresh.Rotated(record)
    }

    /**
     * (s58.415, L2) The rotation a quarantine recovery's refresh produced, persisted into its slot INSIDE the
     * non-cancellable section (identity tripwire first: an answer for another account writes nothing). `null` = nothing
     * to persist (a refusal, an unreadable answer, a mismatching account).
     */
    private fun persistQuarantineRotation(index: Int, q: QuarantinedGuest, response: Map<String, Any?>): SlotWrite? {
        if (response["success"] == false) return null
        @Suppress("UNCHECKED_CAST")
        val data = response["data"] as? Map<String, Any?> ?: return null
        @Suppress("UNCHECKED_CAST")
        val trio = readTokenTrio((data["tokens"] as? Map<String, Any?>) ?: data) ?: return null
        @Suppress("UNCHECKED_CAST")
        val user = (data["user"] as? Map<String, Any?>)?.let(AuthCodecs::userFromMap) ?: userFromClaims(trio.first, q.userId)
        if (user.id != q.userId) return null
        return commit(AuthTx.QuarantineTokens(index, sent = q.refreshToken, newRefresh = trio.second, newAccess = trio.first))
    }

    /**
     * (s58.415, G2) The `/token/refresh` body: the refresh token, plus the session's last access token as
     * `accessTokenHint` when one is known (≤ 8 KB) — so a token the server has no row for is answered `deleted` only when
     * it is this workspace's and its account is gone, `unknown` otherwise.
     */
    private fun refreshBody(refreshToken: String, accessToken: String?): Map<String, Any?> {
        val body = mutableMapOf<String, Any?>("refreshToken" to refreshToken)
        accessToken?.takeIf { it.isNotEmpty() && it.length <= AuthMachineSets.ACCESS_TOKEN_HINT_MAX }?.let { body["accessTokenHint"] = it }
        return body
    }

    /** (s58.415, G3) A slot / record origin that may be presented to the configured API: absent (older record) or equal. */
    private fun originMatches(origin: String?): Boolean = origin == null || machine.origin == null || origin == machine.origin

    /**
     * Hot-path token refresh for the CURRENT session, single-flight under
     * `refreshMutex`. The ONE background path that can end a session, and only
     * on the per-user verdict `INVALID_REFRESH_TOKEN` (INV-6) — a 429, 5xx,
     * timeout or generic 401 (what the API-key middleware returns for a rotated
     * `pk_` key) never clears anything. The rotation is applied by sent-token
     * CAS (row 20) and judged by the ProjectGuard before install (row 21);
     * from `UNKNOWN` this is the gap-fill that settles the status.
     */
    private suspend fun refreshAccessToken(staleToken: String? = null, graceAttempt: Boolean = false): String? =
        // ⚠ (s58.415, zero guest-loss L2) The marker → POST → commit section is NON-CANCELLABLE. An app calling
        // `getAccessToken()` from `viewModelScope` / `lifecycleScope` is cancelled when its screen closes; before this the
        // cancellation surfaced out of `client.post` AFTER the server had rotated, the rotated pair was dropped, and no
        // grace retry was armed — the next refresh presented a spent token (`reuse`). The caller still sees its
        // cancellation (thrown when this returns); the rotation lands and the retry is armed regardless.
        // (The body stays IN this function: `sdk-contract-golden.test.ts` pins its `data["tokens"]` read here.)
        withContext(NonCancellable) {
        var retry: Pair<String, Long>? = null
        val result = refreshMutex.withLock {
            val nowMs = clock()
            val (cached, expiresAt) = currentTokenAndDeadline()
            val refresh = when (val s = slot) {
                is AuthSlot.Session -> s.record.refreshToken
                is AuthSlot.Limbo -> s.refreshToken
                else -> return@withLock null
            }
            // Re-check after acquiring the lock; another caller may have already
            // refreshed. Same combined guard as the fast path — but never for an
            // UNKNOWN record (its token is not servable until the gap-fill settles
            // it) and never the very token the caller asked to replace
            // ([staleToken]: a forced refresh or the proactive anticipation, both of
            // which hold a token that still passes the guard).
            if (slot is AuthSlot.Session && canServeToken(cached, expiresAt, nowMs) && (staleToken == null || cached != staleToken)) {
                return@withLock cached
            }
            // (step-2, review M7) The refresh is exempt from the transport breaker (so an unrelated `/events` 5xx can never
            // skip a grace retry), so it keeps its OWN back-off: an app-triggered refresh inside it sends nothing — every
            // `getAccessToken()` of every API call in an outage would otherwise be a `/token/refresh`. The scheduled
            // grace retries are the schedule and pass.
            if (!graceAttempt && nowMs < refreshCooldownUntil) return@withLock null
            // (step-2 T12) A rotated pair still unconfirmed on disk blocks the next rotation: re-write it first; still not
            // on disk ⇒ do not rotate again (a second rotation would leave disk two tokens behind).
            if (pendingCommit) {
                commit(AuthTx.RetryPendingCommit)
                if (pendingCommit) return@withLock null
            }
            // (step-2 T1) Every attempt that is not itself a scheduled grace retry starts a NEW schedule (2/5/15/35 s from
            // THIS attempt): anchoring it to the token's first-ever attempt left a later lost answer with no retry at all.
            if (!graceAttempt || graceRetry?.sent != refresh) graceRetry = GraceRetry(refresh, nowMs)
            // rev 3, INV-16: the marker lands — CONFIRMED — BEFORE the request, so a lost answer or a write that never
            // reaches disk is known at the next launch (which refreshes at once, inside the server's 60 s grace). A
            // marker we cannot write ABORTS the refresh: the token on disk is still good; never send without it.
            if (!commit(AuthTx.Marker((slot as? AuthSlot.Session)?.record?.sid, nowMs))) return@withLock null
            // (s58.415, G2) the stored access token rides as `accessTokenHint`.
            val response = client.post("/auth-service/token/refresh", refreshBody(refresh, cached))
            if (response == null) {
                // REFRESH_OUTCOME_UNKNOWN (timeout — ApiClient's withTimeoutOrNull discards a late answer — or a
                // dropped connection): the server may already have rotated. NOT a failure: keep the marker and retry
                // the SAME token on the grace schedule (an app-triggered refresh backs off meanwhile, M7).
                noteRefreshFailure(0L)
                retry = refresh to 0L
                return@withLock null
            }
            if (response["success"] == false) {
                val error = objectField(response["error"])
                val code = error?.get("code") as? String
                if (code != null && isDeadRefreshError(code)) {
                    graceRetry = null
                    refreshFailureCount = 0
                    refreshCooldownUntil = 0L
                    // ADR-033 B11: the server's own end reason rides in `SignedOut.endReason`;
                    // `reason` is ALWAYS SESSION_EXPIRED (4.26.1 — see AuthSignedOutReason).
                    // The Clear CAS'es on the token the server rejected — a sign-in or
                    // signOut that landed meanwhile is not the session declared dead.
                    val endReason = objectField(error?.get("details"))?.get("endReason") as? String
                    if (!currentOwnerIdentified() && endReason != "deleted") {
                        // ⚠⚠ (s58.415, zero guest-loss G1) A GUEST's token — or one whose owner cannot be determined — is
                        // thrown away ONLY on a server-confirmed `deleted` (the refresh carried `accessTokenHint`). Every
                        // other dead verdict (`reuse`, `revoked`, `expired`, `unknown`, absent) QUARANTINES it first (the
                        // device's only handle on that account; ADR-036 / support can still bring it back), then clears.
                        // (step-2 T6) No handle could be made (no FREE readable slot — a full quarantine is never
                        // overwritten — or the write did not confirm): the session is KEPT and the refresh backs off.
                        if (!commit(AuthTx.Quarantine(sent = refresh, endReason = endReason)) && getRefreshToken() == refresh) {
                            refreshCooldownUntil = clock() + QUARANTINE_HOLD_BACKOFF_MS
                        }
                    } else {
                        commit(AuthTx.Clear(
                            reason = AuthSignedOutReason.SESSION_EXPIRED, expectRefresh = refresh, revokeToken = null,
                            endReason = endReason,
                            effects = AuthWipeEffects(rotateDeviceId = false, clearQueue = false, clearUserId = true),
                            stampHeldNoAutoRestore = false,
                        ))
                    }
                } else {
                    // REFRESH_TRANSIENT (429 / 5xx / generic 401): no identity change; the CURRENT session's first
                    // retries follow the grace schedule with the same token (the server's own wait wins when longer).
                    val hinted = (objectField(error?.get("details"))?.get("retryAfterSeconds") as? Number)?.toLong() ?: 0L
                    val serverMs = minOf(maxOf(hinted, 0L), 300L) * 1000L
                    noteRefreshFailure(serverMs)
                    retry = refresh to serverMs
                }
                return@withLock null
            }
            @Suppress("UNCHECKED_CAST")
            val data = response["data"] as? Map<String, Any?>
            // The rotated trio lives under `data.tokens` (alongside `data.user`),
            // matching every other auth response. It was FLAT before s58.76, and
            // reading the wrong level does not fail loudly — it just never
            // refreshes, so the session dies at access-token expiry. Accept both.
            @Suppress("UNCHECKED_CAST")
            val tokenFields = if (data == null) null else (data["tokens"] as? Map<String, Any?>) ?: data
            val trio = tokenFields?.let { readTokenTrio(it) }
            if (trio == null) {
                // A 2xx we cannot read: the server may have rotated — outcome unknown, same as a lost answer.
                noteRefreshFailure(0L)
                retry = refresh to 0L
                return@withLock null
            }
            graceRetry = null
            refreshFailureCount = 0
            refreshCooldownUntil = 0L
            @Suppress("UNCHECKED_CAST")
            val user = (data?.get("user") as? Map<String, Any?>)?.let(AuthCodecs::userFromMap)
            val outcome = commit(AuthTx.Rotate(sent = refresh, accessToken = trio.first, refreshToken = trio.second, expiresAt = nowMs + trio.third * 1000L, user = user))
            if (outcome == RotateOutcome.APPLIED) trio.first else null
        }
        // Outside `refreshMutex`: the retry is a new refresh and takes the lock itself. (s58.415, L2) Still inside the
        // non-cancellable section — a cancelled caller never leaves a lost answer without its retry armed.
        retry?.let { (sent, serverMs) -> scheduleGraceRetry(sent, serverMs) }
        result
        }

    /**
     * (s58.415, G1) Is the CURRENT session's owner KNOWN to be an identified account? A guest — or an owner that cannot be
     * determined (no user, no readable `is_anonymous` claim) — is not: its token is only dropped on a confirmed `deleted`.
     */
    private fun currentOwnerIdentified(): Boolean = when (val s = slot) {
        is AuthSlot.Session -> !s.record.user.isAnonymous
        is AuthSlot.Limbo -> s.user?.let { !it.isAnonymous } ?: claimsSayIdentified(s.accessToken)
        else -> false
    }

    /** `true` only when the access token READABLY says `is_anonymous: false`. */
    private fun claimsSayIdentified(accessToken: String?): Boolean {
        val c = decodeJwtPayload(accessToken) ?: return false
        return c.has("is_anonymous") && !c.optBoolean("is_anonymous", true)
    }

    /**
     * (rev 3, INV-16 C) Arm the next grace retry of [sent]: the next offset of `REFRESH_RETRY_OFFSETS_MS` measured
     * from the start of this refresh ATTEMPT (step-2 T1 — not the token's first-ever attempt), one attempt per offset, inside `REFRESH_RETRY_DEADLINE_MS`
     * (the server's own wait wins when it is later). Past the deadline the cron takes over. Same token every time —
     * inside the server's 60 s grace a replay hands back the pair whose answer was lost.
     */
    private fun scheduleGraceRetry(sent: String, serverMs: Long) {
        val g = graceRetry ?: return
        if (g.sent != sent || g.armed) return
        val now = clock()
        val offset = AuthMachineSets.REFRESH_RETRY_OFFSETS_MS.firstOrNull { it > now - g.firstAt } ?: return
        val at = maxOf(g.firstAt + offset, now + serverMs)
        if (at - g.firstAt > AuthMachineSets.REFRESH_RETRY_DEADLINE_MS) return
        g.armed = true
        schedule(maxOf(0L, at - now)) {
            g.armed = false
            if (graceRetry === g && getRefreshToken() == sent) refreshAccessToken(staleToken = accessToken ?: STALE_NONE, graceAttempt = true)
        }
    }

    /** (review M7) One more transient refresh failure: back off 1, 2, 4 … 30 s, never shorter than the server's wait. */
    private fun noteRefreshFailure(serverMs: Long) {
        refreshFailureCount += 1
        val backoff = minOf(REFRESH_BACKOFF_CAP_MS, 1_000L shl minOf(refreshFailureCount - 1, 15))
        refreshCooldownUntil = clock() + maxOf(backoff, serverMs)
    }

    /**
     * The proactive tick (every 60 s, and on every foreground transition): re-present, repair / gap-fill, or anticipate.
     * Paused during an identity attempt.
     *
     * INV-18 (4.34.0) — everything below the gate is a refresh the SDK starts on its OWN (nobody asked for a token), so
     * it starts only while the app is in the foreground: a tick that fires as the process is being frozen used to rotate
     * the token and lose the answer. In the background a `getAccessToken()` still refreshes on demand, and the grace
     * retries of an attempt already made still run (same token, inside the server's replay window).
     */
    private suspend fun tickProactive(knownForeground: Boolean = false) {
        if (identityAttemptPending) return
        // rev 3, INV-16: re-write a rotated pair whose write did not confirm — never re-rotate to repair it.
        if (anyPendingWrite()) refreshMutex.withLock { commit(AuthTx.RetryPendingCommit) }
        if (!knownForeground && !foreground()) return
        // (s58.415, L2) A refresh of the CURRENT token whose outcome is unknown and whose grace retry is NOT armed (its
        // caller was cancelled before the retry could be scheduled — or the schedule ran out): refresh it NOW, inside the
        // server's grace if we still can, instead of waiting for the access token's anticipation threshold.
        graceRetry?.let { g ->
            if (!g.armed && g.sent == getRefreshToken()) {
                refreshAccessToken(staleToken = accessToken ?: STALE_NONE, graceAttempt = true)
                return
            }
        }
        val nowMs = clock()
        when (val s = slot) {
            is AuthSlot.Limbo -> { refreshAndReconcile(nowMs); return }
            is AuthSlot.Session -> {
                val expMs = s.record.expiresAt
                if (expMs <= 0L) return
                // Repair, not just anticipate: a tracked deadline left stale by a
                // backwards clock step reads as "an hour of life left" and the
                // anticipation below never fires. The combined guard sees it.
                if (!canServeToken(s.record.accessToken, expMs, nowMs)) {
                    refreshAndReconcile(nowMs)
                    return
                }
                // The threshold: a fifth of the token's own lifetime left (it was the last 30–90 s).
                val due = RefreshSchedule.scheduledRefreshDue(
                    ttlMs = RefreshSchedule.accessTokenTtlMs(decodeJwtPayload(s.record.accessToken)),
                    remainingMs = expMs - nowMs,
                    foreground = true,
                )
                if (due) refreshAccessToken(staleToken = s.record.accessToken)
            }
            else -> return
        }
    }

    /**
     * (4.34.0, INV-18) The app came to the foreground (`ProcessLifecycleOwner.onStart`, called by `SendoraCloud`): one
     * pass of the tick at once — an attempt that ended without an answer is presented again with the same token, a
     * token that ran down while the app was away is refreshed before the first API call. The back-off of a failure made
     * in the background is cleared first so it cannot swallow this pass.
     */
    internal suspend fun onAppForeground() {
        if (!cron.isArmed) return
        refreshFailureCount = 0
        refreshCooldownUntil = 0L
        runCatching { tickProactive(knownForeground = true) }
    }

    // ─── s58.415 (D3) — the Google Block Store backup of the guests ─────────

    /**
     * Something a backup reflects changed (a confirmed install / rotation, a hold, a release, a clear): sync once, soon,
     * off the auth path. Coalesced; a no-op without a backup seam.
     */
    private fun backupDirty() {
        if (backup == null) return
        if (backupScheduled.getAndSet(true)) return
        schedule(0L) {
            backupScheduled.set(false)
            syncBackup()
        }
    }

    private fun clearBackupClearPending() {
        if (storage.plainGet(AuthKeys.BACKUP_CLEAR_PENDING) != null) storage.plainCommit(AuthKeys.BACKUP_CLEAR_PENDING, null)
    }

    /** An explicit sign-out / discard / account deletion: the backup's CURRENT entry must go (confirmed before it is forgotten). */
    private fun markBackupClearPending() {
        if (backup == null) return
        storage.plainCommit(AuthKeys.BACKUP_CLEAR_PENDING, "1")
    }

    /**
     * Write the backup from the SETTLED in-memory state: the current GUEST (refresh + access token + user id + origin;
     * never an identified account) and every held / quarantined guest. Never while the backup has not been read yet in
     * this process ([backupRestorePending] — it may hold a guest this device does not have), never from UNKNOWN /
     * WITHHELD / an unreadable store, never a session whose write is not confirmed. Best effort; failures are logged.
     */
    internal suspend fun syncBackup() {
        val b = backup ?: return
        backupMutex.withLock {
            if (backupRestorePending || storageUnavailable || !hydrated) return
            val s = slot
            if (s is AuthSlot.Limbo || s is AuthSlot.Withheld) return
            if (pendingCommit) return
            val current = (s as? AuthSlot.Session)?.record?.takeIf { it.user.isAnonymous }
            if (current != null) {
                val json = JSONObject().apply {
                    put("v", 1); put("userId", current.user.id); put("refreshToken", current.refreshToken)
                    put("accessToken", current.accessToken); put("sid", current.sid ?: JSONObject.NULL)
                    put("project", current.projectClaim ?: current.user.project ?: JSONObject.NULL)
                    machine.origin?.let { put("origin", it) }
                    put("savedAt", clock())
                }.toString().toByteArray(Charsets.UTF_8)
                // A NEW guest replaced the entry an explicit sign-out wanted gone: nothing left to protect.
                if (b.write(AuthKeys.BACKUP_CURRENT_KEY, json)) clearBackupClearPending()
            } else if (b.delete(listOf(AuthKeys.BACKUP_CURRENT_KEY))) {
                clearBackupClearPending()
            }
            val held = heldSlots.mapNotNull { it?.parsed }.sortedByDescending { it.heldAt }
            val quarantined = quarantineSlots.mapNotNull { it?.parsed }.sortedByDescending { it.quarantinedAt }
            if (held.isEmpty() && quarantined.isEmpty()) b.delete(listOf(AuthKeys.BACKUP_SLOTS_KEY))
            else b.write(AuthKeys.BACKUP_SLOTS_KEY, slotsBackupBytes(held, quarantined))
        }
    }

    /**
     * The slots entry, inside Block Store's 4 KB per entry: with every access token if it fits, else the access tokens
     * are dropped oldest first (they are only `accessTokenHint`s), then the oldest quarantined guests.
     */
    private fun slotsBackupBytes(held: List<HeldGuest>, quarantined: List<QuarantinedGuest>): ByteArray {
        val h = held.toMutableList()
        val q = quarantined.toMutableList()
        fun encode() = JSONObject().apply {
            put("v", 1)
            put("held", org.json.JSONArray().apply { h.forEach { put(it.toJsonObject()) } })
            put("quarantine", org.json.JSONArray().apply { q.forEach { put(it.toJsonObject()) } })
        }.toString().toByteArray(Charsets.UTF_8)
        var bytes = encode()
        while (bytes.size > BACKUP_ENTRY_MAX_BYTES) {
            val qi = q.indexOfLast { it.accessToken != null }
            val hi = h.indexOfLast { it.accessToken != null }
            when {
                qi >= 0 -> q[qi] = q[qi].copy(accessToken = null)
                hi >= 0 -> h[hi] = h[hi].copy(accessToken = null)
                q.isNotEmpty() -> q.removeAt(q.lastIndex)
                h.isNotEmpty() -> h.removeAt(h.lastIndex)
                else -> break
            }
            bytes = encode()
        }
        return bytes
    }

    /**
     * (D3) The first identity change of a process whose hydrate found NO local session reads the Block Store backup
     * first (bounded; a failed read leaves it pending — retried on the next verb — and never blocks the verb). Every guest
     * found there that this device does not hold lands in a FREE slot: the backed-up CURRENT guest as the NEWEST held
     * guest (`autoRestore`, so `ensureSession()` restores it — refresh first: a cloned token answered `reuse` is
     * quarantined, never destroyed), the held guests as held, the quarantined as quarantined. A guest of another API
     * origin lands reserved (never presented). Until every guest is placed nothing is written to the backup.
     * ⚠ The CURRENT entry is skipped while an explicit sign-out's removal is unconfirmed (it would resurrect it).
     */
    private suspend fun reconcileBackupIfPending() {
        val b = backup ?: return
        if (!backupRestorePending || storageUnavailable || slot is AuthSlot.Withheld) return
        val data = b.read(listOf(AuthKeys.BACKUP_CURRENT_KEY, AuthKeys.BACKUP_SLOTS_KEY)) ?: run {
            SendoraCloudLogger.error("The guest backup could not be read — continuing without it (retried on the next sign-in)")
            return
        }
        val held = mutableListOf<HeldGuest>()
        val quarantined = mutableListOf<QuarantinedGuest>()
        data[AuthKeys.BACKUP_SLOTS_KEY]?.let { bytes ->
            runCatching {
                val o = JSONObject(String(bytes, Charsets.UTF_8))
                o.optJSONArray("held")?.let { a -> for (i in 0 until a.length()) a.optJSONObject(i)?.let { HeldGuest.fromJsonObject(it) }?.let { held += it } }
                o.optJSONArray("quarantine")?.let { a -> for (i in 0 until a.length()) a.optJSONObject(i)?.let { QuarantinedGuest.fromJsonObject(it) }?.let { quarantined += it } }
            }.onFailure { SendoraCloudLogger.error("Unreadable guest backup (slots) — ignored", it) }
        }
        var currentGuest: HeldGuest? = null
        if (storage.plainGet(AuthKeys.BACKUP_CLEAR_PENDING) == null) data[AuthKeys.BACKUP_CURRENT_KEY]?.let { bytes ->
            runCatching {
                val o = JSONObject(String(bytes, Charsets.UTF_8))
                val userId = o.optString("userId", ""); val refresh = o.optString("refreshToken", "")
                if (o.optInt("v", -1) == 1 && userId.isNotEmpty() && refresh.isNotEmpty()) {
                    currentGuest = HeldGuest(
                        userId = userId, sid = o.optString("sid", "").takeIf { it.isNotEmpty() && it != "null" },
                        refreshToken = refresh, tokenAtHold = refresh, heldAt = 0L,
                        project = if (o.isNull("project")) null else o.optString("project", "").takeIf { it.isNotEmpty() },
                        autoRestore = true,
                        accessToken = o.optString("accessToken", "").takeIf { it.isNotEmpty() },
                        origin = o.optString("origin", "").takeIf { it.isNotEmpty() },
                    )
                }
            }.onFailure { SendoraCloudLogger.error("Unreadable guest backup (current) — ignored", it) }
        }
        var complete = true
        for (g in held + listOfNotNull(currentGuest)) {
            if (g.refreshToken in knownRefreshTokens() || g.userId == currentUser?.id) continue
            val i = freeHeldIndex()
            // The backed-up CURRENT guest is placed LAST, as the newest: the auto-restore picks it first.
            val toWrite = if (g === currentGuest) g.copy(heldAt = nextHeldAt()) else g
            if (i != null && writeHeld(i, toWrite)) continue
            if (i != null) { heldSlots[i] = null; storage.secureCommit(listOf(AuthKeys.HELD_SLOT_KEYS[i] to null)) }
            quarantined += QuarantinedGuest(g.userId, g.sid, g.refreshToken, clock(), g.project, g.accessToken, g.origin)
        }
        for (q in quarantined) {
            if (q.refreshToken in knownRefreshTokens() || q.userId == currentUser?.id) continue
            val i = freeQuarantineIndex()
            if (i != null && writeQuarantine(i, q)) continue
            if (i != null) { quarantineSlots[i] = null; storage.secureCommit(listOf(AuthKeys.QUARANTINE_SLOT_KEYS[i] to null)) }
            complete = false
        }
        if (!complete) {
            SendoraCloudLogger.error("Not every backed-up guest found a free slot on this device — the backup is left untouched")
            return
        }
        backupRestorePending = false
        backupReconciled = true
        backupDirty()
    }

    // ─── parsing ───────────────────────────────────────────────────────────

    /** `(accessToken, refreshToken, expiresIn seconds)` or `null` when any is missing/empty. */
    private fun readTokenTrio(tokens: Map<String, Any?>): Triple<String, String, Long>? {
        val accessToken = tokens["accessToken"] as? String
        val refreshToken = tokens["refreshToken"] as? String
        val expiresIn = (tokens["expiresIn"] as? Number)?.toLong()
        if (accessToken.isNullOrEmpty() || refreshToken.isNullOrEmpty() || expiresIn == null || expiresIn <= 0) return null
        return Triple(accessToken, refreshToken, expiresIn)
    }

    /** A full session record off a `{ data: { user, tokens } }` envelope — validated non-empty before anything is installed. */
    @Suppress("UNCHECKED_CAST")
    private fun parseRecord(response: Map<String, Any?>?, nowMs: Long): AuthRecord? {
        val data = response?.get("data") as? Map<String, Any?> ?: return null
        val userMap = data["user"] as? Map<String, Any?> ?: return null
        val tokensMap = data["tokens"] as? Map<String, Any?> ?: return null
        val user = AuthCodecs.userFromMap(userMap) ?: return null
        val trio = readTokenTrio(tokensMap) ?: return null
        return AuthRecord(user, trio.first, trio.second, nowMs + trio.third * 1000L)
    }

    /** The legacy response signals a 4.26.0 request never causes but a listener may still be registered for. */
    private fun recordLegacyResponseSignals(data: Map<String, Any?>, user: SendoraCloudAuthUser) {
        val retiredAnonUserId = data["retiredAnonUserId"] as? String
        if (!retiredAnonUserId.isNullOrEmpty()) {
            fireDeviceTakeover(retiredAnonUserId, user.id)
            emitAuthState(AuthStateChange.DeviceTakeover(user, retiredAnonUserId))
        }
        // s58.278 — record the guest-account outcome ONLY when the server states
        // it; an older backend leaves the previous value untouched rather than
        // asserting "nothing was retired".
        AnonRetirementOutcome.fromWire(data["anonRetirement"] as? String)
            ?.let { lastAnonRetirement = it }
        if (data["reactivatedFromDeletion"] as? Boolean == true) {
            fireDeletionCancelled(user.id)
            emitAuthState(AuthStateChange.DeletionCancelled(user))
        }
    }

    /** Canonical UUID validator (a tampered `retiredAnonUserId` must not reach a path-interpolating listener). */
    private fun isCanonicalUuid(s: String): Boolean {
        return try {
            java.util.UUID.fromString(s).toString().equals(s, ignoreCase = true)
        } catch (_: IllegalArgumentException) {
            false
        }
    }

    /**
     * ONLY the specific code (`DEAD_CODES` in packages/shared). `UNAUTHORIZED` /
     * `HTTP_401` used to be accepted as a catch-all, but a 401 on this route is
     * NOT proof the refresh token is dead: the API-key middleware returns the
     * same generic 401 for a rotated publishable key. Rotating a `pk_` key would
     * therefore have wiped every install's guest at once.
     */
    private fun isDeadRefreshError(code: String): Boolean {
        return code in AuthMachineSets.DEAD_CODES
    }

    /** Read a nested object off a response envelope (either a Map or an `org.json` object). */
    private fun objectField(value: Any?): Map<String, Any?>? = when (value) {
        is Map<*, *> -> {
            @Suppress("UNCHECKED_CAST")
            (value as Map<String, Any?>)
        }
        is JSONObject -> value.keys().asSequence().associateWith { key ->
            value.opt(key)?.takeIf { it != JSONObject.NULL }
        }
        else -> null
    }

    private fun readRetryAfterSeconds(error: Map<String, Any?>?): Int? {
        val seconds = (objectField(error?.get("details"))?.get("retryAfterSeconds") as? Number)?.toInt()
        return seconds?.takeIf { it > 0 }
    }

    private fun parseError(response: Map<String, Any?>?): SendoraCloudAuthError? {
        if (response == null) return SendoraCloudAuthError.Network("Network request failed")
        val success = response["success"] as? Boolean ?: false
        if (success) return null
        val error = objectField(response["error"])
        val code = error?.get("code") as? String ?: ""
        val message = error?.get("message") as? String ?: "Auth request failed"
        // HTTP status stamped onto the error envelope by ApiClient — lets a
        // response the backend gave no `code` for still classify.
        val status = (error?.get("status") as? Number)?.toInt()
        val details = objectField(error?.get("details"))
        return when (code) {
            "NOT_ANONYMOUS" -> SendoraCloudAuthError.AlreadyIdentified(message, code, status)
            "CREDENTIAL_IN_USE" -> SendoraCloudAuthError.CredentialInUse(
                message, code, status, details?.get("provider") as? String, LinkCollision.fromWire(details?.get("collision") as? String),
            )
            "CONFLICT", "EMAIL_ALREADY_TAKEN" -> SendoraCloudAuthError.EmailAlreadyTaken(message, code, status)
            "UNAUTHORIZED" -> SendoraCloudAuthError.Unauthorized(message, code, status)
            // Message format kept verbatim — apps string-match it.
            else -> SendoraCloudAuthError.Unknown(
                "$code: $message",
                code = code.ifEmpty { null },
                status = status,
                retryAfterSeconds = readRetryAfterSeconds(error),
            )
        }
    }

    private fun newMintKey(): String {
        val bytes = ByteArray(24)
        SecureRandom().nextBytes(bytes)
        return java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)
    }

    /**
     * The verdict for a record about to be installed (INV-15): the JWT claim,
     * falling back to the B17 `user.project` field when the token says nothing.
     */
    private fun verdictFor(record: AuthRecord): ProjectVerdict {
        val expected = machine.expectedProjectId ?: return ProjectVerdict.MATCH
        val fromToken = projectVerdict(expected, record.accessToken)
        if (fromToken != ProjectVerdict.UNKNOWN) return fromToken
        if (!record.user.projectKnown) return ProjectVerdict.UNKNOWN
        val p = record.user.project ?: return ProjectVerdict.MISMATCH
        return if (p == expected) ProjectVerdict.MATCH else ProjectVerdict.MISMATCH
    }

    /** (step-2 T10 / parity F14) Is a LIMBO record a guest? Its disk user when readable, else the access token's claim. */
    private fun limboIsGuest(s: AuthSlot.Limbo): Boolean =
        s.user?.isAnonymous ?: (decodeJwtPayload(s.accessToken)?.optBoolean("is_anonymous", false) == true)

    /**
     * (step-2, Gemini LOW-2) The user a refresh answer implies when it carries none: the access token's claims, pinned
     * to [userId] (the slot's guest — the identity tripwire compares against it). Never persisted beyond the record.
     */
    private fun userFromClaims(accessToken: String, userId: String): SendoraCloudAuthUser {
        val c = decodeJwtPayload(accessToken)
        val projectKnown = c?.has(PROJECT_CLAIM) == true
        return SendoraCloudAuthUser(
            id = c?.optString("sub", "")?.takeIf { it.isNotEmpty() } ?: userId,
            email = null, emailVerified = false, name = null,
            isAnonymous = c?.optBoolean("is_anonymous", true) ?: true,
            project = if (projectKnown && !c!!.isNull(PROJECT_CLAIM)) c.opt(PROJECT_CLAIM) as? String else null,
            projectKnown = projectKnown,
        )
    }

    private fun actualProjectOf(record: AuthRecord): String? =
        record.projectClaim ?: if (record.projectClaimPresent) null else record.user.project

    /**
     * A new hold's `heldAt`: strictly greater than every held slot's
     * (`max(now, newest + 1)`). Two holds in the same millisecond (or a clock
     * stepped backwards) would otherwise tie, and "newest" — the `heldGuests()`
     * order and the auto-restore pick — would be undefined (web hit it as a
     * 1-in-4 flake). Lockstep rule, all four SDKs.
     */
    private fun nextHeldAt(): Long {
        val newest = heldSlots.mapNotNull { it?.parsed?.heldAt }.maxOrNull()
        return if (newest == null) clock() else maxOf(clock(), newest + 1)
    }

    private fun freeHeldIndex(excluding: Int? = null): Int? =
        heldSlots.indices.firstOrNull { heldSlots[it] == null && it != excluding }

    // ═══════════════════════════════════════════════════════════════════════
    // HYDRATE (§3.3 rows 1–4, 13; INV-9) — zero network, runs in the constructor
    // ═══════════════════════════════════════════════════════════════════════

    private fun hydrate() {
        // (s58.415, H9) The secure tier could not be OPENED (a Keystore error at launch — not unreadable content): that is
        // "storage unavailable", never "signed out". Status UNKNOWN, nothing written, nothing removed — the INV-16 marker
        // included (it is what tells the next good launch to refresh at once). Re-opened by [recoverStorage].
        if (!storage.isSecureAvailable) {
            storageUnavailable = true
            sessionReadErrors = emptySet()
            slot = AuthSlot.Empty
            heldReportPending = emptyList()
            hydrated = true
            return
        }
        // rev 3, INV-17: every hydrate read goes through the CHECKED read. A read that ERRORS (a value the encrypted
        // store cannot decrypt right now) is recorded and NEVER read as absent; the key is never deleted.
        val readErrors = mutableSetOf<String>()
        // (step-2 T2) A key given up as PERMANENTLY unreadable reads as absent (its bytes stay on disk, untouched).
        fun read(key: String): String? = try { storage.secureRead(key) } catch (_: StorageReadException) { if (key !in permanentlyUnreadable) readErrors += key; null }
        fun readLong(key: String): Long = try { storage.secureReadLong(key) } catch (_: StorageReadException) { if (key !in permanentlyUnreadable) readErrors += key; 0L }
        // Held slots first: fixed keys, each KEPT when unparseable (P11) — and RESERVED when unreadable (rev 3).
        for (i in heldSlots.indices) {
            val key = AuthKeys.HELD_SLOT_KEYS[i]
            val raw = read(key)
            heldSlots[i] = if (key in readErrors) HeldSlot("", null, unreadable = true) else raw?.let { HeldSlot(it, HeldGuest.fromJson(it)) }
        }
        // rev 3: the quarantine slots — an unreadable / unparseable one is RESERVED (never free, never overwritten).
        for (i in quarantineSlots.indices) {
            val key = AuthKeys.QUARANTINE_SLOT_KEYS[i]
            val raw = read(key)
            quarantineSlots[i] = if (key in readErrors) QuarantineSlot("", null, unreadable = true) else raw?.let { QuarantineSlot(it, QuarantinedGuest.fromJson(it)) }
        }
        val frozenRefresh = read(AuthKeys.REFRESH)
        val sessionRaw = read(AuthKeys.SESSION)
        val legacyUserRawRead = read(AuthKeys.USER)
        val legacyAccessRead = read(AuthKeys.ACCESS)
        val legacyExpiresRead = readLong(AuthKeys.EXPIRES)
        sessionReadErrors = readErrors.filter { it in AuthKeys.SLOT_KEYS }.toSet()
        if (readErrors.any { it in AuthKeys.SLOT_KEYS }) {
            // `hydrate.read_error`: stay UNKNOWN{storageUnavailable}. Write NOTHING, remove NOTHING (no stale-blob
            // clear, no write-forward, no leftover drop, no dedupe), no cron. Re-read on ACTION_USER_UNLOCKED /
            // foreground (the parent SDK) and on every queued verb ([recoverStorage]).
            storageUnavailable = true
            slot = AuthSlot.Empty
            heldReportPending = emptyList()
            hydrated = true
            return
        }
        storageUnavailable = false
        // Read-first: `auth_session`; else the four frozen keys (write-forward on a coherent install).
        //
        // ⚠ DOWNGRADE CYCLE. A 4.25.0 does not know `auth_session`: its signOut() /
        // deleteAccount() clear only the four frozen keys, so after
        // 4.26 → 4.25 → signOut → 4.26 the record SURVIVES and, trusted blindly,
        // would reinstall the account the user signed out of (or deleted). The
        // record is trusted ONLY when its refresh token equals the frozen refresh
        // key — every install writes the frozen keys FIRST, so a crash can leave
        // "frozen without record" (write-forward repairs it) but never "record
        // without frozen". A record with no matching frozen counterpart (absent,
        // different, or unparseable) is a leftover: never installed, and the frozen keys are the truth.
        // ⚠ (s58.415, zero guest-loss G7) …and a leftover that carries a GUEST's (or an undeterminable owner's) refresh
        // token is never DELETED either: it is moved to QUARANTINE first (confirmed), and the record is dropped only then.
        var sessionJson = sessionRaw
        var session = sessionJson?.let { AuthCodecs.sessionFromJson(it) }
        // (step-2 T2) A frozen refresh key that is permanently UNREADABLE is not the absent key a 4.25.0 sign-out leaves:
        // a coherent `auth_session` is then the session (never dropped as a leftover — it may be the only readable copy).
        val frozenUnreadable = frozenRefresh == null && AuthKeys.REFRESH in permanentlyUnreadable
        var keepLeftoverRecord = false
        if (sessionJson != null && (session?.refreshToken.isNullOrEmpty() || (session?.refreshToken != frozenRefresh && !frozenUnreadable))) {
            // An "older generation of the same session" exists only when the frozen session (its refresh token) is there.
            val frozenUserId = if (frozenRefresh != null) legacyUserRawRead?.let { AuthCodecs.userFromJson(it) }?.id else null
            if (rescueLeftoverRecord(session, frozenUserId = frozenUserId)) commit(AuthTx.DropLeftoverRecord)
            else keepLeftoverRecord = true
            sessionJson = null
            session = null
        }
        val fromLegacy = session == null
        val legacyUserRaw = if (fromLegacy) legacyUserRawRead else null
        val user = if (fromLegacy) legacyUserRaw?.let { AuthCodecs.userFromJson(it) } else session!!.user
        val access = if (fromLegacy) legacyAccessRead else session!!.accessToken
        val refresh = if (fromLegacy) frozenRefresh else session!!.refreshToken
        val expiresAt = if (fromLegacy) legacyExpiresRead else session!!.expiresAt
        heldReportPending = session?.heldReportPending ?: emptyList()

        if (!refresh.isNullOrEmpty() && !originMatches(session?.origin)) {
            // ⚠ (s58.415, G3) `hydrate.project_mismatch` with reason origin_mismatch: the stored session was issued by ANOTHER
            // API origin (a staging build over prod, an env switch). Presenting it here would ask a backend that never
            // issued it — which answers `deleted`. WITHHELD: NO network, NO writes, no cron; the token stays where it is.
            val who = user ?: userFromClaims(access ?: "", decodeJwtPayload(access)?.optString("sub", "")?.takeIf { it.isNotEmpty() } ?: "")
            val actual = decodeJwtPayload(access)?.let { c -> if (c.has(PROJECT_CLAIM) && !c.isNull(PROJECT_CLAIM)) c.opt(PROJECT_CLAIM) as? String else null } ?: who.project
            val info = WithheldInfo(machine.expectedProjectId ?: machine.projectId ?: "", actual, who.id, who.isAnonymous).also {
                it.reason = "origin_mismatch"; it.expectedOrigin = machine.origin; it.actualOrigin = session?.origin
            }
            slot = AuthSlot.Withheld(refresh, access, expiresAt, info, session?.origin)
            cron.disarm()
            onIdentityWithheld()
        } else if (refresh.isNullOrEmpty()) {
            // LIMBO_B: a user blob (or tokens) with no refresh token → clear the stale blob → SIGNED_OUT.
            // (step-2 T2) …unless the refresh token IS there but permanently unreadable: then nothing is cleared.
            // (s58.415, G7) a leftover record that could not be rescued into quarantine keeps its bytes.
            if ((legacyUserRaw != null || access != null || sessionJson != null) && !frozenUnreadable) commit(AuthTx.ClearStaleBlob(keepSession = keepLeftoverRecord))
            slot = AuthSlot.Empty
        } else if (user == null || access.isNullOrEmpty()) {
            // LIMBO_A: the refresh token is independently valid and the ONLY thing
            // that can still recover the account — keep it, stay UNKNOWN, let the
            // single gap-fill refresh answer (never signed_out, never a mint).
            slot = AuthSlot.Limbo(refresh, access, expiresAt, user)
            cron.arm { tickProactive() }
        } else {
            commit(AuthTx.Install(
                record = AuthRecord(user, access, refresh, expiresAt),
                reason = InstallReason.HYDRATE,
                expectIdentity = null,
                holdPreviousGuest = false,
                revokePreviousIdentified = false,
                emit = Emit.None,
                writeForward = fromLegacy,
            ))
        }
        // INV-9 slot dedupe — (s58.415, G5) ONLY a slot whose refresh token IS the current one (never by userId alone: a
        // held slot of the same user with another token is a different handle, hidden from the lists and refused by the
        // verbs, but kept). Never in WITHHELD (zero writes there).
        if (slot !is AuthSlot.Withheld) dropSlotsDuplicatingCurrent()
        hydrated = true
        // `hydrate.refresh_inflight` (rev 3, INV-16): a refresh was sent and its rotated pair never confirmed on disk
        // (the answer was lost, the write failed, or the process died first) — refresh NOW with the token on disk,
        // inside the server's 60 s grace if we still can; past it a guest is QUARANTINED, never dropped.
        if (storage.plainGet(AuthKeys.REFRESH_INFLIGHT) != null) {
            when (slot) {
                // `staleToken` = the cached access token: the refresh must reach the server even though that token still serves.
                is AuthSlot.Session, is AuthSlot.Limbo -> schedule(0L) { refreshAccessToken(staleToken = accessToken ?: STALE_NONE) }
                AuthSlot.Empty -> commit(AuthTx.ClearMarker)
                is AuthSlot.Withheld -> Unit // a withheld session is never refreshed; the marker waits for a matching build
            }
        }
        if (slot !is AuthSlot.Withheld) {
            // (s58.415, L1) Guests on an encrypted store that was set aside (unreadable) and opens now: into free slots.
            importRecoveredStores()
            // (s58.415, D3) No local session (a fresh install, a new phone, cleared data): the Block Store backup is read
            // before the first mint / identity change of this process, and nothing is written to it until then.
            if (backup != null && slot == AuthSlot.Empty && !backupReconciled) backupRestorePending = true
        }
        // B15: retry the pending hold reports (fire-and-forget), never from WITHHELD (zero writes there).
        if (slot !is AuthSlot.Withheld) {
            for (userId in heldReportPending) {
                heldSlots.firstOrNull { it?.parsed?.userId == userId }?.parsed?.let { reportHeld(it) }
            }
        }
    }

    /**
     * (s58.415, G5) Release — silently, by occupant — every held / quarantine slot whose refresh token IS the current
     * session's: the same handle twice (a restore whose slot release waited for its install to reach the disk, T7).
     * Run at hydrate and after every CONFIRMED install.
     */
    private fun dropSlotsDuplicatingCurrent() {
        val current = (slot as? AuthSlot.Session)?.record?.refreshToken ?: (slot as? AuthSlot.Limbo)?.refreshToken ?: return
        for (i in heldSlots.indices) {
            heldSlots[i]?.parsed?.takeIf { it.refreshToken == current }?.let { g ->
                commit(AuthTx.Release(i, g.userId, GuestReleasedReason.RESET, endReason = null, silent = true, heldAt = g.heldAt))
            }
        }
        for (i in quarantineSlots.indices) {
            quarantineSlots[i]?.parsed?.takeIf { it.refreshToken == current }?.let { q ->
                commit(AuthTx.QuarantineRelease(i, q.userId, GuestReleasedReason.RESET, endReason = null, quarantinedAt = q.quarantinedAt, silent = true))
            }
        }
    }

    /**
     * (s58.415, G7) A leftover `auth_session` record (its refresh token is not the frozen key's) is never installed — but
     * when it names a GUEST (or an owner the SDK cannot determine) and is not an older generation of the frozen session's
     * own user, its token goes to a FREE quarantine slot first. `true` = the record may be dropped now (rescued, a
     * duplicate, an identified account, or nothing to rescue); `false` = keep its bytes (no free slot / not confirmed).
     */
    private fun rescueLeftoverRecord(session: com.sendoracloud.sdk.internal.SessionRecordParts?, frozenUserId: String?): Boolean {
        val refresh = session?.refreshToken?.takeIf { it.isNotEmpty() } ?: return true
        val user = session.user
        if (user != null && !user.isAnonymous) return true
        if (user == null && claimsSayIdentified(session.accessToken)) return true
        if (user != null && frozenUserId != null && user.id == frozenUserId) return true // an older token of the SAME session
        if (knownRefreshTokens().contains(refresh)) return true
        val claims = decodeJwtPayload(session.accessToken)
        val q = QuarantinedGuest(
            userId = user?.id ?: claims?.optString("sub", "")?.takeIf { it.isNotEmpty() } ?: unknownOccupant(refresh),
            sid = claims?.optString("sid", "")?.takeIf { it.isNotEmpty() },
            refreshToken = refresh, quarantinedAt = clock(),
            project = claims?.let { c -> if (c.has(PROJECT_CLAIM) && !c.isNull(PROJECT_CLAIM)) c.opt(PROJECT_CLAIM) as? String else null } ?: user?.project,
            accessToken = session.accessToken, origin = session.origin,
        )
        val i = freeQuarantineIndex() ?: return false
        if (!writeQuarantine(i, q)) { quarantineSlots[i] = null; storage.secureCommit(listOf(AuthKeys.QUARANTINE_SLOT_KEYS[i] to null)); return false }
        SendoraCloudLogger.error("A stored session record no install wrote (a downgrade round trip) carried a guest's token — kept in quarantine")
        return true
    }

    /**
     * (s58.415, Batch C2) Re-read every key T2 gave up as unreadable. `true` = at least one still errors (its bytes may be
     * a guest's credential — nothing may be written over it). `false` = they all read now (a value or absent): they leave
     * the given-up set and the caller re-hydrates.
     */
    private fun recheckGivenUpKeys(): Boolean {
        val keys = (permanentlyUnreadable + overwriteGuard).toList()
        var still = false
        for (k in keys) {
            try {
                if (k == AuthKeys.EXPIRES) storage.secureReadLong(k) else storage.secureRead(k)
            } catch (_: StorageReadException) {
                still = true
            }
        }
        if (!still) { permanentlyUnreadable.removeAll(keys.toSet()); overwriteGuard.clear() }
        return still
    }

    /**
     * (s58.415, Batch C2) Before a session-installing verb: while [overwriteGuard] holds keys, re-read them. Still
     * unreadable → `STORAGE_UNAVAILABLE` (retryable; nothing sent, nothing written). Readable now → the guard lifts and the
     * store is re-hydrated, so the verb runs against the stored session (an `ensureSession()` returns it).
     */
    private fun guardGivenUpKeys(): SendoraCloudAuthError? {
        if (overwriteGuard.isEmpty()) return null
        if (recheckGivenUpKeys()) return storageUnavailableError()
        synchronized(hydrateLock) { hydrate() }
        notifySettledIfNeeded()
        return null
    }

    /** Every refresh token this device holds: the current session's + every readable slot's. */
    private fun knownRefreshTokens(): Set<String> = buildSet {
        when (val s = slot) {
            is AuthSlot.Session -> add(s.record.refreshToken)
            is AuthSlot.Limbo -> add(s.refreshToken)
            is AuthSlot.Withheld -> add(s.refreshToken)
            AuthSlot.Empty -> Unit
        }
        heldSlots.forEach { it?.parsed?.let { g -> add(g.refreshToken) } }
        quarantineSlots.forEach { it?.parsed?.let { q -> add(q.refreshToken) } }
    }

    /**
     * (s58.415, L1) An encrypted store that was set aside unreadable and opens now: its guests (current session, held,
     * quarantined) go into FREE slots of the live store — a guest current session as a held guest (auto-restorable), an
     * undeterminable owner into quarantine; an identified account is skipped (it has its credential). Tokens already on
     * the device are skipped. Marked imported only when every guest found a slot (else retried on the next launch).
     */
    private fun importRecoveredStores() {
        val stores: List<RecoveredSecureStore> = try { storage.recoveredStores() } catch (t: Throwable) { SendoraCloudLogger.error("Could not read set-aside stores", t); emptyList() }
        for (rs in stores) {
            var complete = true
            val e = rs.entries
            fun str(k: String) = (e[k] as? String)?.takeIf { it.isNotEmpty() }
            val record = str(AuthKeys.SESSION)?.let { AuthCodecs.sessionFromJson(it) }
            val refresh = record?.refreshToken?.takeIf { it.isNotEmpty() } ?: str(AuthKeys.REFRESH)
            val access = record?.accessToken ?: str(AuthKeys.ACCESS)
            val user = record?.user ?: str(AuthKeys.USER)?.let { AuthCodecs.userFromJson(it) }
            val held = AuthKeys.HELD_SLOT_KEYS.mapNotNull { k -> str(k)?.let { HeldGuest.fromJson(it) } }.toMutableList()
            val quarantined = AuthKeys.QUARANTINE_SLOT_KEYS.mapNotNull { k -> str(k)?.let { QuarantinedGuest.fromJson(it) } }.toMutableList()
            if (refresh != null && !(user?.isAnonymous == false || (user == null && claimsSayIdentified(access)))) {
                val claims = decodeJwtPayload(access)
                val id = user?.id ?: claims?.optString("sub", "")?.takeIf { it.isNotEmpty() }
                val project = claims?.let { c -> if (c.has(PROJECT_CLAIM) && !c.isNull(PROJECT_CLAIM)) c.opt(PROJECT_CLAIM) as? String else null } ?: user?.project
                if (id != null) held += HeldGuest(id, claims?.optString("sid", "")?.takeIf { it.isNotEmpty() }, refresh, refresh, Long.MAX_VALUE, project, true, access, record?.origin)
                else quarantined += QuarantinedGuest(unknownOccupant(refresh), null, refresh, clock(), project, access, record?.origin)
            }
            for (g in held) {
                if (g.refreshToken in knownRefreshTokens()) continue
                val placed = freeHeldIndex()?.let { i -> writeHeld(i, g.copy(heldAt = if (g.heldAt == Long.MAX_VALUE) nextHeldAt() else g.heldAt)).also { ok -> if (!ok) heldSlots[i] = null } } == true
                if (!placed) quarantined += QuarantinedGuest(g.userId, g.sid, g.refreshToken, clock(), g.project, g.accessToken, g.origin)
            }
            for (q in quarantined) {
                if (q.refreshToken in knownRefreshTokens()) continue
                val placed = freeQuarantineIndex()?.let { i -> writeQuarantine(i, q).also { ok -> if (!ok) quarantineSlots[i] = null } } == true
                if (!placed) complete = false
            }
            if (complete) storage.markRecoveredImported(rs.name)
            else SendoraCloudLogger.error("Not every guest of the set-aside store ${rs.name} found a free slot — retried on the next launch")
        }
    }

    private fun reportHeld(guest: HeldGuest) {
        background {
            val res = client.post("/auth-service/guest/held", mapOf("refreshToken" to guest.refreshToken))
            if (res?.get("success") == true) commit(AuthTx.HeldReported(guest.userId))
        }
    }

    // ═══════════════════════════════════════════════════════════════════════
    // commit() — the ONLY writer (INV-1). Every storage write, every slot
    // assignment, every cron arm/disarm, every emission decision and every
    // parent-hook call below this line and nowhere else. §3.3's transaction
    // vocabulary, one `when` arm each.
    // ═══════════════════════════════════════════════════════════════════════

    private enum class InstallReason { MINT, SIGN_IN, UPGRADE, REFRESH, CLAIM, RESTORE, HYDRATE }

    private sealed class Emit {
        object None : Emit()
        data class SignedIn(val cause: AuthSignedInCause) : Emit()
        data class UserUpdated(val cause: AuthUserUpdatedCause) : Emit()
    }

    private sealed class AuthTx {
        class Install(
            val record: AuthRecord,
            val reason: InstallReason,
            /** The identity snapshot the result was derived from; `null` = "no session". Ignored for HYDRATE. */
            val expectIdentity: String?,
            val holdPreviousGuest: Boolean,
            val revokePreviousIdentified: Boolean,
            val emit: Emit,
            val writeForward: Boolean = false,
        ) : AuthTx()
        class Clear(
            val reason: AuthSignedOutReason,
            /** Token CAS: skip when the slot no longer holds this refresh token. `null` = local-first (sign-out). */
            val expectRefresh: String?,
            val revokeToken: String?,
            val effects: AuthWipeEffects,
            val stampHeldNoAutoRestore: Boolean,
            /** The server's `endReason` on a dead verdict (4.26.1) → `SignedOut.endReason`, never `reason`. */
            val endReason: String? = null,
        ) : AuthTx()
        class UpdateUser(val user: SendoraCloudAuthUser, val cause: AuthUserUpdatedCause, val expectIdentity: String?) : AuthTx()
        class Rotate(val sent: String, val accessToken: String, val refreshToken: String, val expiresAt: Long, val user: SendoraCloudAuthUser?) : AuthTx()
        class RotateHeld(val index: Int, val sent: String, val newRefresh: String, val project: String?, val recordProject: Boolean, val newAccess: String? = null) : AuthTx()
        /**
         * (s58.415, G1) A held slot's token came back dead with anything but `deleted`: move it to a FREE quarantine slot
         * (confirmed), then release the held slot by occupant; no free quarantine slot → keep it with `autoRestore = false`.
         */
        class QuarantineHeld(val index: Int, val guest: HeldGuest, val endReason: String?) : AuthTx()
        /** (rev 3, N4) names the slot AND its occupant: a slot that now holds anyone else is left alone. */
        class Release(val index: Int, val userId: String, val reason: GuestReleasedReason, val endReason: String?, val silent: Boolean = false, val heldAt: Long? = null) : AuthTx()
        class HeldReported(val userId: String) : AuthTx()
        class MintKey(val key: String?) : AuthTx()
        /** 4.28.0 — remember the server's `knownDeviceToken` for this email (newest first, ≤ 20). */
        class KnownDevice(val email: String, val token: String) : AuthTx()
        /** 4.28.0 — deleteAccount's half: forget the deleted account's known-device token only. */
        class ForgetKnownDevice(val email: String) : AuthTx()
        class ClearStaleBlob(val keepSession: Boolean = false) : AuthTx()
        /** An `auth_session` record with no matching frozen refresh key (a 4.25.0 signed out / deleted under it). */
        object DropLeftoverRecord : AuthTx()
        // ── ADR-033 rev 3 §3.8 ──
        /** INV-16: write + CONFIRM the plain-tier refresh marker before a current-session `/token/refresh`. */
        class Marker(val sid: String?, val startedAt: Long) : AuthTx()
        /** INV-16: drop the marker (only when it is there). */
        object ClearMarker : AuthTx()
        /** INV-16: re-write the in-memory session whose write did not confirm (never re-rotate). */
        object RetryPendingCommit : AuthTx()
        /** Decision D / (s58.415, G1): a dead verdict but `deleted` on the CURRENT guest → quarantine its token (confirmed), then clear. */
        class Quarantine(val sent: String, val endReason: String?) : AuthTx()
        /** CAS per quarantine slot: a recovery's rotation persisted into the slot before anything else. */
        class QuarantineTokens(val index: Int, val sent: String, val newRefresh: String, val newAccess: String? = null) : AuthTx()
        /** N4: release BY OCCUPANT. */
        class QuarantineRelease(val index: Int, val userId: String, val reason: GuestReleasedReason, val endReason: String?, val quarantinedAt: Long? = null, val silent: Boolean = false) : AuthTx()
    }

    private sealed class CommitOutcome {
        data class Applied(val heldPrevious: Boolean) : CommitOutcome()
        object CasDropped : CommitOutcome()
        data class ProjectMismatch(val expected: String, val actual: String?) : CommitOutcome()
        object Withheld : CommitOutcome()
        object StayUnknown : CommitOutcome()
        object HeldLimit : CommitOutcome()
        /** (rev 3) The previous guest's hold could not be CONFIRMED on disk — nothing installed, the new session revoked. */
        object StorageFailed : CommitOutcome()

        fun asError(record: AuthRecord): SendoraCloudAuthError = when (this) {
            is Applied -> SendoraCloudAuthError.Unknown("applied")
            CasDropped -> SendoraCloudAuthError.Superseded("The session changed while the request was in flight; its result was dropped and its tokens revoked")
            is ProjectMismatch -> SendoraCloudAuthError.ProjectMismatch(
                "The server answered for project ${actual ?: "<org-wide>"} but this build expects $expected (user ${record.user.id})", expected, actual,
            )
            Withheld -> SendoraCloudAuthError.SessionWithheld("The session was withheld")
            StayUnknown -> SendoraCloudAuthError.Network("The session's project could not be determined")
            HeldLimit -> SendoraCloudAuthError.HeldGuestLimit("All held-guest slots are occupied")
            StorageFailed -> SendoraCloudAuthError.Unknown(
                "The current guest could not be saved to this device's storage, so it was not replaced; retry",
                code = "STORAGE_UNAVAILABLE", kind = SendoraCloudAuthErrorKind.NETWORK,
            )
        }
    }

    private enum class RotateOutcome { APPLIED, WITHHELD, DROPPED }

    /** (step-2 T8) A held / quarantine slot rotation: landed, PENDING (in memory, write not confirmed — retried), or CAS-dropped. */
    private enum class SlotWrite { OK, PENDING, CAS }

    /**
     * The fire-and-forget revoke of an install that did not happen — the session a mint / sign-in just created. ⚠ Never
     * on RESTORE (a held guest or a quarantined one being recovered): that token is the guest's only credential, already
     * persisted into its slot by `RotateHeld` / `QuarantineTokens` (step-2 T4, review H1).
     */
    private fun revokeUnlessRestoring(tx: AuthTx.Install, record: AuthRecord) {
        if (tx.reason == InstallReason.RESTORE) return
        background { client.post("/auth-service/token/revoke", mapOf("refreshToken" to record.refreshToken)) }
    }

    private fun commit(tx: AuthTx.Install): CommitOutcome {
        val record = tx.record
        // 1. ProjectGuard — BEFORE any assignment (INV-15).
        when (verdictFor(record)) {
            ProjectVerdict.MISMATCH -> {
                val expected = machine.expectedProjectId!!
                val actual = actualProjectOf(record)
                if (tx.reason == InstallReason.HYDRATE) {
                    // → WITHHELD. NOTHING on disk: no write-forward, no schema bump,
                    // no `user_id` removal — rollback and re-init see identical bytes.
                    slot = AuthSlot.Withheld(record.refreshToken, record.accessToken, record.expiresAt,
                        WithheldInfo(expected, actual, record.user.id, record.user.isAnonymous))
                    cron.disarm()
                    onIdentityWithheld()
                    return CommitOutcome.Withheld
                }
                // A record minted by THIS process under THIS key: install nothing,
                // revoke what was minted, reject loudly (§8-Q14). Never a guest being restored (step-2 T4).
                revokeUnlessRestoring(tx, record)
                return CommitOutcome.ProjectMismatch(expected, actual)
            }
            ProjectVerdict.UNKNOWN -> if (tx.reason == InstallReason.HYDRATE) {
                // Unreadable claim on a stored record: stay UNKNOWN, arm the gap-fill, write nothing.
                slot = AuthSlot.Limbo(record.refreshToken, record.accessToken, record.expiresAt, record.user)
                cron.arm { tickProactive() }
                return CommitOutcome.StayUnknown
            }
            ProjectVerdict.MATCH -> Unit
        }
        // 2. Identity CAS (INV-2): the session this result was derived from must still be current.
        if (tx.reason != InstallReason.HYDRATE && identityKey() != tx.expectIdentity) {
            revokeUnlessRestoring(tx, record)
            return CommitOutcome.CasDropped
        }
        // 2b. ⚠ (s58.415, Batch C2 — Codex #3) Keys T2 gave up as unreadable may still be a guest's only credential: an
        //     install never writes over them blind. Re-read: still unreadable → refuse; readable now → re-hydrate (that
        //     stored session comes back) and drop this result. A freshly minted / signed-in pair is revoked either way.
        if (tx.reason != InstallReason.HYDRATE && overwriteGuard.isNotEmpty()) {
            val stillUnreadable = recheckGivenUpKeys()
            revokeUnlessRestoring(tx, record)
            if (stillUnreadable) return CommitOutcome.StorageFailed
            synchronized(hydrateLock) { hydrate() }
            notifySettledIfNeeded()
            return CommitOutcome.CasDropped
        }
        // 3. The previous slot: HOLD a guest (slot written FIRST), revoke a different identified account.
        val previous = (slot as? AuthSlot.Session)?.record
        var heldPrevious: HeldGuest? = null
        var heldIndex = -1
        if (previous != null && previous.user.id != record.user.id) {
            if (previous.user.isAnonymous && tx.holdPreviousGuest) {
                val free = freeHeldIndex() ?: return CommitOutcome.HeldLimit
                heldPrevious = HeldGuest(
                    userId = previous.user.id, sid = previous.sid, refreshToken = previous.refreshToken,
                    tokenAtHold = previous.refreshToken, heldAt = nextHeldAt(), project = previous.projectClaim, autoRestore = true,
                    // (s58.415, G2 / G3) the last access token (sent as accessTokenHint) and the API origin it belongs to.
                    accessToken = previous.accessToken, origin = machine.origin,
                )
                // rev 3, INV-16 / step-2 T4: the hold must be CONFIRMED before the guest's only token leaves the current slot.
                // Unconfirmed ⇒ undo it (memory and the prefs mirror), install NOTHING; a freshly minted session is revoked —
                // but never a guest being RESTORED (its rotated token is its only handle, already in its slot: H1).
                if (!writeHeld(free, heldPrevious)) {
                    heldSlots[free] = null
                    storage.secureCommit(listOf(AuthKeys.HELD_SLOT_KEYS[free] to null))
                    revokeUnlessRestoring(tx, record)
                    return CommitOutcome.StorageFailed
                }
                heldIndex = free
                heldReportPending = heldReportPending + previous.user.id
            } else if (!previous.user.isAnonymous && tx.revokePreviousIdentified) {
                val token = previous.refreshToken
                background { client.post("/auth-service/token/revoke", mapOf("refreshToken" to token)) }
            }
        }
        // 4. Dual-write the slot: the four frozen keys + `auth_session`, schema v2, drop the mint key.
        //    A hydrate writes ONLY to carry a legacy (4.25.0) record forward into
        //    `auth_session`; re-reading an `auth_session` the SDK wrote itself
        //    writes nothing (boot is a read).
        //    rev 3, INV-16: a write that did not confirm leaves the session working in memory as a PENDING COMMIT
        //    (retried on the next tick / before the next identity verb); a MINT then keeps its mint key, so a
        //    process death re-presents it and gets the same guest back (B10).
        val landed = if (tx.reason != InstallReason.HYDRATE || tx.writeForward) writeSlot(record) else true
        if (tx.reason == InstallReason.MINT && !landed) {
            // ⚠ (s58.415, Batch C3 — Codex #4 / #7) A minted guest is handed to the app ONLY once its session is on disk.
            // Not durable → it is DROPPED (never installed, never returned), the mint key is KEPT (a retry replays the same
            // guest — B10; past the key's 24 h the server mints fresh, and the first guest was never exposed), nothing is
            // revoked. The prefs mirror goes back to what the disk holds, and a hold made for this mint is undone.
            if (previous != null) writeSlot(previous)
            else storage.secureCommit(AuthKeys.SLOT_KEYS.filter { it !in permanentlyUnreadable }.map { it to null })
            if (heldIndex >= 0 && heldPrevious != null) {
                heldSlots[heldIndex] = null
                storage.secureCommit(listOf(AuthKeys.HELD_SLOT_KEYS[heldIndex] to null))
                heldReportPending = heldReportPending - heldPrevious.userId
            }
            return CommitOutcome.StorageFailed
        }
        pendingCommit = !landed
        // (s58.415, G6) The mint key is cleared only once the minted session is DURABLE — else by the pending-commit retry
        // when it lands (a death before that re-presents the key and gets the same guest back, B10).
        if (tx.reason == InstallReason.MINT) { if (landed) clearMintKey() else mintKeyClearPending = true }
        slot = AuthSlot.Session(record)
        // (s58.415, G5) the same-handle coherence check at every CONFIRMED install, not only at hydrate. A RESTORE releases
        // its own slot right after (with its `GuestReleased(RESTORED)`), so it is not pre-empted here.
        if (landed && tx.reason != InstallReason.HYDRATE && tx.reason != InstallReason.RESTORE) dropSlotsDuplicatingCurrent()
        // 5. Cron + parent hook.
        cron.arm { tickProactive() }
        onIdentityChange(record.user.id)
        // 6. Emission — confirmed transitions only (INV-7).
        heldPrevious?.let {
            emitAuthState(AuthStateChange.GuestHeld(it.userId, heldCount()))
            reportHeld(it)
        }
        when (val e = tx.emit) {
            Emit.None -> Unit
            is Emit.SignedIn -> emitAuthState(AuthStateChange.SignedIn(record.user, e.cause))
            is Emit.UserUpdated -> emitAuthState(AuthStateChange.UserUpdated(record.user, e.cause))
        }
        notifySettledIfNeeded()
        // (s58.415, D3) a confirmed install (or a hold) is backed up — best effort, off this path.
        if (landed || heldPrevious != null) backupDirty()
        return CommitOutcome.Applied(heldPrevious != null)
    }

    private suspend fun commit(tx: AuthTx.Clear): Boolean {
        val s = slot
        val currentRefresh = when (s) {
            is AuthSlot.Session -> s.record.refreshToken
            is AuthSlot.Limbo -> s.refreshToken
            is AuthSlot.Withheld -> s.refreshToken
            AuthSlot.Empty -> return false
        }
        if (tx.expectRefresh != null && tx.expectRefresh != currentRefresh) return false
        // Decision C (2026-10-26) removed J.1's hold-on-sign-out (and its quarantine fallback): a guest's sign-out drops
        // its token like an account's. A guest is HELD only when a sign-in / switch / restore REPLACES it (commit(Install)).
        clearSlotKeys()
        slot = AuthSlot.Empty
        heldReportPending = emptyList()
        cron.disarm()
        // Drop the clock-skew finding with everything else: a wipe is exactly when to inherit no beliefs.
        clockSkewConfirmed = false
        if (tx.stampHeldNoAutoRestore) {
            for (i in heldSlots.indices) {
                val g = heldSlots[i]?.parsed ?: continue
                if (g.autoRestore) writeHeld(i, g.copy(autoRestore = false))
            }
        }
        if (tx.effects.clearUserId || tx.effects.rotateDeviceId || tx.effects.clearQueue) onAnonymousWipe(tx.effects)
        emitAuthState(AuthStateChange.SignedOut(tx.reason, tx.endReason))
        tx.revokeToken?.let { token -> background { client.post("/auth-service/token/revoke", mapOf("refreshToken" to token)) } }
        notifySettledIfNeeded()
        backupDirty()
        return true
    }

    private fun commit(tx: AuthTx.UpdateUser): Boolean {
        val s = slot as? AuthSlot.Session ?: return false
        if (identityKey() != tx.expectIdentity) return false
        val record = s.record.copy(user = tx.user)
        val landed = writeSlot(record)
        if (!landed) pendingCommit = true
        slot = AuthSlot.Session(record)
        if (landed) backupDirty()
        emitAuthState(AuthStateChange.UserUpdated(record.user, tx.cause))
        return true
    }

    private fun commit(tx: AuthTx.Rotate): RotateOutcome {
        when (val s = slot) {
            is AuthSlot.Session, is AuthSlot.Limbo -> {
                val currentRefresh = if (s is AuthSlot.Session) s.record.refreshToken else (s as AuthSlot.Limbo).refreshToken
                if (currentRefresh == tx.sent) return rotateCurrent(s, tx)
            }
            else -> Unit
        }
        // Routed by token: a held slot's refresh (restore / claim / discard presented it). CAS per slot.
        val i = heldSlots.indexOfFirst { it?.parsed?.refreshToken == tx.sent }
        if (i >= 0) {
            settleSlotWrite(pendingHeldWrites, i, writeHeld(i, heldSlots[i]!!.parsed!!.copy(refreshToken = tx.refreshToken, accessToken = tx.accessToken)))
            if (slot == AuthSlot.Empty) commit(AuthTx.ClearMarker)
            return RotateOutcome.APPLIED
        }
        // Neither: a refresh that landed after signOut / replace — installing it
        // would resurrect a session the user left (P16). DROP.
        if (slot == AuthSlot.Empty) commit(AuthTx.ClearMarker)
        return RotateOutcome.DROPPED
    }

    private fun rotateCurrent(s: AuthSlot, tx: AuthTx.Rotate): RotateOutcome {
        val previousUser = (s as? AuthSlot.Session)?.record?.user ?: (s as? AuthSlot.Limbo)?.user
        val candidateUser = tx.user ?: previousUser
        val candidate = candidateUser?.let { AuthRecord(it, tx.accessToken, tx.refreshToken, tx.expiresAt) }
        val verdict = if (candidate != null) verdictFor(candidate) else projectVerdict(machine.expectedProjectId, tx.accessToken)
        when (verdict) {
            ProjectVerdict.MISMATCH -> {
                // Persist the rotation the server already performed (sent-token CAS)
                // and NOTHING else; uninstall the in-memory user; stop the cron.
                val expected = machine.expectedProjectId!!
                val actual = candidate?.let { actualProjectOf(it) }
                val userId = candidateUser?.id ?: decodeJwtPayload(tx.accessToken)?.optString("sub", "") ?: ""
                settleRotationWrite(writeTokensOnly(tx.accessToken, tx.refreshToken, tx.expiresAt, candidateUser))
                slot = AuthSlot.Withheld(tx.refreshToken, tx.accessToken, tx.expiresAt,
                    WithheldInfo(expected, actual, userId, candidateUser?.isAnonymous ?: true))
                cron.disarm()
                onIdentityWithheld()
                emitAuthState(AuthStateChange.SessionWithheld(expected, actual, userId))
                notifySettledIfNeeded()
                return RotateOutcome.WITHHELD
            }
            ProjectVerdict.UNKNOWN -> {
                // The claim is unreadable on this token too: rotate, but do not
                // settle an UNKNOWN record — the next refresh re-judges it.
                if (s is AuthSlot.Session && candidate != null) {
                    settleRotationWrite(writeSlot(candidate))
                    slot = AuthSlot.Session(candidate)
                } else {
                    settleRotationWrite(writeTokensOnly(tx.accessToken, tx.refreshToken, tx.expiresAt, candidateUser))
                    slot = AuthSlot.Limbo(tx.refreshToken, tx.accessToken, tx.expiresAt, candidateUser)
                }
                return RotateOutcome.APPLIED
            }
            ProjectVerdict.MATCH -> {
                if (candidate == null) {
                    // UNKNOWN with no user in the response: rotate, stay UNKNOWN.
                    settleRotationWrite(writeTokensOnly(tx.accessToken, tx.refreshToken, tx.expiresAt, null))
                    slot = AuthSlot.Limbo(tx.refreshToken, tx.accessToken, tx.expiresAt, null)
                    return RotateOutcome.APPLIED
                }
                // rev 3, INV-16: the rotated pair is installed in memory FIRST (the session keeps working either way);
                // its write is then CONFIRMED before the marker goes. A failed write is a PENDING COMMIT — retried,
                // never repaired by re-rotating (presenting `sent` again would burn the pair the server just issued).
                settleRotationWrite(writeSlot(candidate))
                slot = AuthSlot.Session(candidate)
                if (!pendingCommit) { dropSlotsDuplicatingCurrent(); backupDirty() }
                cron.arm { tickProactive() }
                if (previousUser == null) onIdentityChange(candidate.user.id)
                // A rotation is not a transition. Recovering an identity the SDK
                // had none of (the gap-fill from UNKNOWN) IS one and is reported as
                // the 4.12.0 `SignedIn` with no cause (parity: RN `recover`, 1.29.0);
                // a user object that CHANGED under the same session is `UserUpdated(REFRESH)`.
                if (previousUser == null) emitAuthState(AuthStateChange.SignedIn(candidate.user))
                else if (previousUser != candidate.user) emitAuthState(AuthStateChange.UserUpdated(candidate.user, AuthUserUpdatedCause.REFRESH))
                notifySettledIfNeeded()
                return RotateOutcome.APPLIED
            }
        }
    }

    /** INV-16: a rotation's write CONFIRMED → drop the marker; not confirmed → pending commit, the marker stays. */
    private fun settleRotationWrite(landed: Boolean) {
        if (landed) {
            pendingCommit = false
            commit(AuthTx.ClearMarker)
            // (s58.415, G6) a minted session that only now reached the disk releases its mint key.
            if (mintKeyClearPending) clearMintKey()
        } else {
            pendingCommit = true
        }
    }

    private fun commit(tx: AuthTx.Marker): Boolean {
        val json = JSONObject().apply {
            put("v", 1)
            put("sid", tx.sid ?: "")
            put("startedAt", tx.startedAt)
        }.toString()
        return storage.plainCommit(AuthKeys.REFRESH_INFLIGHT, json)
    }

    @Suppress("UNUSED_PARAMETER")
    private fun commit(tx: AuthTx.ClearMarker) {
        if (storage.plainGet(AuthKeys.REFRESH_INFLIGHT) != null) storage.plainCommit(AuthKeys.REFRESH_INFLIGHT, null)
    }

    @Suppress("UNUSED_PARAMETER")
    private fun commit(tx: AuthTx.RetryPendingCommit) {
        // (step-2 T8) held / quarantine slot rotations that did not confirm: re-write what memory holds.
        for (i in pendingHeldWrites.toList()) {
            val g = heldSlots[i]?.parsed
            if (g == null) pendingHeldWrites.remove(i) else settleSlotWrite(pendingHeldWrites, i, writeHeld(i, g))
        }
        for (i in pendingQuarantineWrites.toList()) {
            val q = quarantineSlots[i]?.parsed
            if (q == null) pendingQuarantineWrites.remove(i) else settleSlotWrite(pendingQuarantineWrites, i, writeQuarantine(i, q))
        }
        if (!pendingCommit) return
        val landed = when (val s = slot) {
            is AuthSlot.Session -> writeSlot(s.record)
            is AuthSlot.Limbo -> writeTokensOnly(s.accessToken ?: run { pendingCommit = false; return }, s.refreshToken, s.expiresAt, s.user)
            else -> { pendingCommit = false; return }
        }
        settleRotationWrite(landed)
        // (s58.415, G5 / D3) the install is confirmed now: drop a slot duplicating it, back it up.
        if (landed) { dropSlotsDuplicatingCurrent(); backupDirty() }
    }

    /** (step-2) Anything held in memory whose write has not confirmed — the current slot or a held / quarantine slot. */
    private fun anyPendingWrite(): Boolean = pendingCommit || pendingHeldWrites.isNotEmpty() || pendingQuarantineWrites.isNotEmpty()

    /**
     * Decision D (rev 3) / (s58.415, G1): move the CURRENT guest's token — or an undeterminable owner's — into a FREE
     * quarantine slot, CONFIRMED on disk, then clear the session (`GuestQuarantined(userId, endReason)` →
     * `SignedOut(SESSION_EXPIRED, endReason)`). A full quarantine is NEVER overwritten (the oldest may still be
     * recoverable — ADR-036); no free slot, or a write that does not confirm, clears NOTHING (`false`: the caller keeps the
     * session and backs off, T6). An unknown occupant is named `unknown:<16 hex of sha256(refreshToken)>`.
     */
    private suspend fun commit(tx: AuthTx.Quarantine): Boolean {
        val s = slot
        val (refresh, access) = when (s) {
            is AuthSlot.Session -> s.record.refreshToken to s.record.accessToken
            is AuthSlot.Limbo -> s.refreshToken to s.accessToken
            else -> return false
        }
        if (refresh != tx.sent) return false
        if (currentOwnerIdentified()) return false
        val record = (s as? AuthSlot.Session)?.record
        val user = record?.user ?: (s as? AuthSlot.Limbo)?.user
        val claims = decodeJwtPayload(access)
        // (step-2 T10) In UNKNOWN the identity comes from the disk record's user, else the access token's own claims;
        // (s58.415) neither → an `unknown:` occupant (the token is kept all the same).
        val userId = user?.id ?: claims?.optString("sub", "")?.takeIf { it.isNotEmpty() } ?: unknownOccupant(refresh)
        val clear = AuthTx.Clear(
            reason = AuthSignedOutReason.SESSION_EXPIRED, expectRefresh = tx.sent, revokeToken = null, endReason = tx.endReason,
            effects = AuthWipeEffects(rotateDeviceId = false, clearQueue = false, clearUserId = true),
            stampHeldNoAutoRestore = false,
        )
        val i = freeQuarantineIndex() ?: return false
        val q = QuarantinedGuest(userId, record?.sid ?: claims?.optString("sid", "")?.takeIf { it.isNotEmpty() }, refresh, clock(),
            record?.projectClaim ?: user?.project ?: claims?.let { c -> if (c.has(PROJECT_CLAIM) && !c.isNull(PROJECT_CLAIM)) c.opt(PROJECT_CLAIM) as? String else null },
            accessToken = access, origin = machine.origin)
        if (!writeQuarantine(i, q)) {
            // Not confirmed: memory goes back to what the disk still holds — a phantom slot would list the CURRENT guest
            // as quarantined and let the next attempt pick another slot for it (parity F12). Best effort on the prefs
            // mirror too, so a later whole-file commit does not carry the unconfirmed value.
            storage.secureCommit(listOf(AuthKeys.QUARANTINE_SLOT_KEYS[i] to null))
            quarantineSlots[i] = null
            return false
        }
        emitAuthState(AuthStateChange.GuestQuarantined(userId, tx.endReason ?: "unknown"))
        return commit(clear)
    }

    /** (s58.415, G1) See [AuthTx.QuarantineHeld]. Runs with `mutex` held (restore / claim / auto-restore). */
    private fun commit(tx: AuthTx.QuarantineHeld) {
        val g = tx.guest
        val current = heldSlots[tx.index]?.parsed
        if (current == null || current.userId != g.userId || current.heldAt != g.heldAt || current.refreshToken != g.refreshToken) return
        val i = freeQuarantineIndex()
        if (i != null) {
            val q = QuarantinedGuest(g.userId, g.sid, g.refreshToken, clock(), g.project, g.accessToken, g.origin)
            if (writeQuarantine(i, q)) {
                // (s58.415, C5) `guest_released{quarantined, endReason}` then `guest_quarantined{userId, endReason}`.
                commit(AuthTx.Release(tx.index, g.userId, GuestReleasedReason.QUARANTINED, tx.endReason, heldAt = g.heldAt))
                emitAuthState(AuthStateChange.GuestQuarantined(g.userId, tx.endReason ?: "unknown"))
                return
            }
            storage.secureCommit(listOf(AuthKeys.QUARANTINE_SLOT_KEYS[i] to null))
            quarantineSlots[i] = null
        }
        // No free quarantine slot (or it did not confirm): KEEP the held slot, never presented again by auto-restore.
        if (g.autoRestore) settleSlotWrite(pendingHeldWrites, tx.index, writeHeld(tx.index, g.copy(autoRestore = false)))
    }

    private fun commit(tx: AuthTx.QuarantineTokens): SlotWrite {
        val q = quarantineSlots[tx.index]?.parsed ?: return SlotWrite.CAS
        if (q.refreshToken != tx.sent) return SlotWrite.CAS
        return settleSlotWrite(pendingQuarantineWrites, tx.index, writeQuarantine(tx.index, q.copy(refreshToken = tx.newRefresh, accessToken = tx.newAccess ?: q.accessToken)))
    }

    /** (step-2 T8) A slot rotation that did not confirm stays in memory as a pending write (re-written, never re-rotated). */
    private fun settleSlotWrite(pending: MutableSet<Int>, index: Int, landed: Boolean): SlotWrite {
        if (landed) pending.remove(index) else pending.add(index)
        if (landed) backupDirty()
        return if (landed) SlotWrite.OK else SlotWrite.PENDING
    }

    private fun commit(tx: AuthTx.QuarantineRelease) {
        val q = quarantineSlots[tx.index]?.parsed ?: return
        // N4: the slot holds someone else now — (step-2 T14) the occupant is its userId AND its quarantinedAt.
        if (q.userId != tx.userId || (tx.quarantinedAt != null && q.quarantinedAt != tx.quarantinedAt)) return
        storage.secureCommit(listOf(AuthKeys.QUARANTINE_SLOT_KEYS[tx.index] to null))
        quarantineSlots[tx.index] = null
        pendingQuarantineWrites.remove(tx.index)
        if (!tx.silent) emitAuthState(AuthStateChange.GuestReleased(tx.userId, tx.reason, tx.endReason))
        backupDirty()
    }

    /**
     * A FREE quarantine slot, or `null`. ⚠ (s58.415) A full quarantine is NEVER overwritten: ADR-036 (amended) can recover
     * a quarantined token for as long as nobody presented its successor, so the oldest slot is a live handle. Reserved
     * (unreadable / unparseable) slots are never free either.
     */
    private fun freeQuarantineIndex(): Int? = quarantineSlots.indices.firstOrNull { quarantineSlots[it] == null }

    private fun commit(tx: AuthTx.RotateHeld): SlotWrite {
        // CAS PER SLOT: re-read at write time; if the slot no longer holds `sent`, DROP.
        val g = heldSlots[tx.index]?.parsed ?: return SlotWrite.CAS
        if (g.refreshToken != tx.sent) return SlotWrite.CAS
        return settleSlotWrite(pendingHeldWrites, tx.index, writeHeld(tx.index, g.copy(refreshToken = tx.newRefresh, project = if (tx.recordProject) tx.project else g.project, accessToken = tx.newAccess ?: g.accessToken)))
    }

    private fun commit(tx: AuthTx.Release) {
        val g = heldSlots[tx.index] ?: return
        // rev 3, N4: release BY OCCUPANT — a delayed discard / release must not empty a slot another guest now holds
        // (and never an unreadable / unparseable one, which has no named occupant).
        // (step-2 T14) …named by its userId AND its heldAt (a re-hold of the same guest is a different occupant).
        if (g.parsed?.userId != tx.userId || (tx.heldAt != null && g.parsed.heldAt != tx.heldAt)) return
        storage.secureCommit(listOf(AuthKeys.HELD_SLOT_KEYS[tx.index] to null))
        heldSlots[tx.index] = null
        pendingHeldWrites.remove(tx.index)
        heldReportPending = heldReportPending - tx.userId
        if (!tx.silent) emitAuthState(AuthStateChange.GuestReleased(tx.userId, tx.reason, tx.endReason))
        backupDirty()
    }

    private fun commit(tx: AuthTx.HeldReported) {
        if (tx.userId !in heldReportPending) return
        heldReportPending = heldReportPending - tx.userId
        (slot as? AuthSlot.Session)?.let { storage.secureCommit(listOf(AuthKeys.SESSION to AuthCodecs.sessionToJson(it.record, heldReportPending, machine.origin))) }
    }

    /** (s58.415, G6) CONFIRMED (`commit()`): `false` = the key is not known to be on disk — the mint must not go ahead. */
    private fun commit(tx: AuthTx.MintKey): Boolean = storage.plainCommit(AuthKeys.MINT_KEY, tx.key)

    /** (s58.415, G6) The minted session is durable (or gone): its mint key is released. */
    private fun clearMintKey() {
        mintKeyClearPending = false
        if (storage.plainGet(AuthKeys.MINT_KEY) != null) storage.plainCommit(AuthKeys.MINT_KEY, null)
    }

    private fun commit(tx: AuthTx.KnownDevice) {
        val next = KnownDeviceTokens.put(knownDeviceEntries(), tx.email, tx.token, clock())
        storage.securePut(AuthKeys.KNOWN_DEVICE_TOKENS, KnownDeviceTokens.encode(next))
    }

    private fun commit(tx: AuthTx.ForgetKnownDevice) {
        val current = knownDeviceEntries()
        val next = KnownDeviceTokens.remove(current, tx.email)
        if (next.size == current.size) return
        storage.securePut(AuthKeys.KNOWN_DEVICE_TOKENS, if (next.isEmpty()) null else KnownDeviceTokens.encode(next))
    }

    private fun commit(tx: AuthTx.ClearStaleBlob) {
        storage.secureCommit(listOf(AuthKeys.USER to null, AuthKeys.ACCESS to null, AuthKeys.EXPIRES to 0L, AuthKeys.SESSION to null)
            .filter { it.first !in permanentlyUnreadable && !(tx.keepSession && it.first == AuthKeys.SESSION) })
    }

    @Suppress("UNUSED_PARAMETER")
    private fun commit(tx: AuthTx.DropLeftoverRecord) {
        storage.secureCommit(listOf(AuthKeys.SESSION to null))
    }

    // ── the writes themselves (called ONLY from the commit arms above) ────────

    /**
     * Dual-write: the four frozen keys (a downgrade reads a valid session) + `auth_session` + schema v2.
     * rev 3, INV-16: ONE editor, `commit()` — the record lands whole or the call returns `false` (the
     * caller keeps it in memory as a pending commit). The frozen keys are still listed FIRST and the
     * record LAST: hydrate trusts a record only when the frozen refresh key matches it.
     */
    private fun writeSlot(record: AuthRecord): Boolean {
        val landed = storage.secureCommit(listOf(
            AuthKeys.ACCESS to record.accessToken,
            AuthKeys.REFRESH to record.refreshToken,
            AuthKeys.EXPIRES to record.expiresAt,
            AuthKeys.USER to AuthCodecs.userToJson(record.user).toString(),
            AuthKeys.SESSION to AuthCodecs.sessionToJson(record, heldReportPending, machine.origin),
        ))
        if (storage.plainGet(AuthKeys.SCHEMA_VERSION) != AuthKeys.SCHEMA_VERSION_V2) storage.plainPut(AuthKeys.SCHEMA_VERSION, AuthKeys.SCHEMA_VERSION_V2)
        // (step-2 T2) A new value replaced every permanently unreadable slot key — they read again.
        if (landed) permanentlyUnreadable.removeAll(AuthKeys.SLOT_KEYS.toSet())
        return landed
    }

    /** A server-performed rotation and nothing else (the withhold / unsettled paths): the token keys in both representations, one commit. */
    private fun writeTokensOnly(accessToken: String, refreshToken: String, expiresAt: Long, user: SendoraCloudAuthUser?): Boolean {
        val entries = mutableListOf<Pair<String, Any?>>(
            AuthKeys.ACCESS to accessToken,
            AuthKeys.REFRESH to refreshToken,
            AuthKeys.EXPIRES to expiresAt,
        )
        if (storage.secureGet(AuthKeys.SESSION) != null && user != null) {
            entries += AuthKeys.SESSION to AuthCodecs.sessionToJson(AuthRecord(user, accessToken, refreshToken, expiresAt), heldReportPending, machine.origin)
        }
        val landed = storage.secureCommit(entries)
        if (landed) permanentlyUnreadable.removeAll(entries.map { it.first }.toSet())
        return landed
    }

    /** Exactly the slot's keys (+ the rev-3 refresh marker) — never a held / quarantine slot, never `user_id`, never the queue. */
    private fun clearSlotKeys() {
        // (step-2 T2) A key given up as permanently unreadable is never removed by the SDK — only a new value replaces it.
        storage.secureCommit(listOf<Pair<String, Any?>>(
            AuthKeys.ACCESS to null,
            AuthKeys.REFRESH to null,
            AuthKeys.EXPIRES to 0L,
            AuthKeys.USER to null,
            AuthKeys.SESSION to null,
        ).filter { it.first !in permanentlyUnreadable })
        commit(AuthTx.ClearMarker)
        // (s58.415, G6) a cleared session's pending mint key goes too — re-presenting it would hand the same guest back.
        if (mintKeyClearPending) clearMintKey()
        pendingCommit = false
        graceRetry = null
    }

    /** One held slot, one commit. Memory follows (the caller decides what a `false` means). */
    private fun writeHeld(index: Int, guest: HeldGuest): Boolean {
        val json = guest.toJson()
        val landed = storage.secureCommit(listOf(AuthKeys.HELD_SLOT_KEYS[index] to json))
        heldSlots[index] = HeldSlot(json, guest)
        return landed
    }

    /** One quarantine slot, one commit (rev 3). `false` = not known to have landed. */
    private fun writeQuarantine(index: Int, guest: QuarantinedGuest): Boolean {
        val json = guest.toJson()
        val landed = storage.secureCommit(listOf(AuthKeys.QUARANTINE_SLOT_KEYS[index] to json))
        quarantineSlots[index] = QuarantineSlot(json, guest)
        return landed
    }

    // ═══════════════════════════════════════════════════════════════════════
    // END commit()
    // ═══════════════════════════════════════════════════════════════════════

    private companion object {
        const val HELD_CAPACITY = 5
        const val SWITCH_PAYLOAD_MAX_AGE_MS = 5L * 60_000L
        /** A [refreshAccessToken] `staleToken` that matches no real token: "do not serve the cache". */
        const val STALE_NONE = "\u0000stale"
        /** (review M7) Ceiling of the current session's refresh back-off. */
        const val REFRESH_BACKOFF_CAP_MS = 30_000L
        /** (step-2 T6) A guest kept on `reuse` because no quarantine handle could be made retries no sooner than this. */
        const val QUARANTINE_HOLD_BACKOFF_MS = 30_000L
        /** (s58.415, D3) Block Store's per-entry limit (`BlockstoreClient.MAX_SIZE`). */
        const val BACKUP_ENTRY_MAX_BYTES = 4096
    }
}

/**
 * Result of [SendoraCloudAuth.unlink].
 *
 * `removed` can exceed 1: an account may hold more than one row for a provider
 * (distinct provider user ids across projects), and unlinking takes all of them.
 */
data class UnlinkResult(
    val provider: String,
    val removed: Int,
    val remaining: Int,
)

/**
 * The production [RefreshCron]: a 60 s coroutine tick. Armed and disarmed only by the auth commit funnel.
 *
 * (4.34.0) The foreground tick is no longer registered here. It used to add a `ProcessLifecycleOwner` observer by
 * reflection from `arm()` — but `arm()` runs on whatever thread committed the install, `LifecycleRegistry.addObserver`
 * throws off the main thread, and the catch-all read that as "androidx.lifecycle missing" (it never is:
 * `lifecycle-process` is an `implementation` dependency). `SendoraCloud`'s own lifecycle observer now calls
 * [SendoraCloudAuth.onAppForeground].
 */
internal class CoroutineRefreshCron(private val scope: CoroutineScope) : RefreshCron {
    private var job: Job? = null

    override val isArmed: Boolean get() = job?.isActive == true

    override fun arm(tick: suspend () -> Unit) {
        if (isArmed) return
        job = scope.launch {
            while (isActive) {
                runCatching { tick() }
                delay(60_000L)
            }
        }
    }

    override fun disarm() {
        job?.cancel()
        job = null
    }
}

// MARK: access-token expiry

/**
 * True when the token's OWN `exp` claim is still in the future by the device
 * clock — or when the token carries no readable `exp` at all.
 *
 * ⚠ Unreadable → `true` is deliberate, and it is what makes this safe to layer
 * UNDER the tracked-deadline check rather than in place of it. An opaque or
 * non-JWT access token keeps exactly the behaviour it had before this guard
 * existed; the pair can only ever refresh earlier, never later.
 *
 * ⚠ Never derive the tracked deadline FROM `exp`. The two guards fail in
 * opposite directions and that is the point — `now + expiresIn` is
 * skew-INVARIANT (a permanently wrong clock cancels on both sides) and blind to
 * a clock that MOVES, while `exp` is written in the server's frame and survives
 * a clock step but is wrong by the full offset on a permanently wrong clock.
 */
internal fun accessTokenExpIsFuture(token: String, nowMs: Long): Boolean {
    val exp = decodeJwtExp(token) ?: return true
    return nowMs < exp * 1000.0
}

/**
 * Read `exp` out of a JWT payload. The signature is never verified
 * client-side — the server is the only authority on validity; this is a
 * freshness hint, not an authorization decision.
 */
internal fun decodeJwtExp(token: String): Double? = try {
    val json = decodeJwtPayload(token)
    if (json != null && json.has("exp")) {
        val exp = json.getDouble("exp")
        if (exp.isFinite()) exp else null
    } else {
        null
    }
} catch (_: Exception) {
    null
}
