package com.sendoracloud.sdk.internal

import org.json.JSONObject

/**
 * ADR-033 INV-18 — WHEN the SDK may start a refresh on its own.
 *
 * ⚠ VERBATIM PORT of `packages/shared/src/auth-machine/refresh-schedule.ts`. `AuthMachineConformanceTest` replays every
 * `refreshScheduleCases` row of the shared golden fixture against this object and compares the three constants, which
 * is what keeps the four SDKs from drifting.
 *
 * The server rotates the refresh token on every refresh. A rotation whose answer never reaches durable storage (the
 * process is frozen or killed between the server's rotation and the write) leaves the device holding a spent token.
 * The SDK decides when a rotation it was NOT asked for begins: only in the FOREGROUND (`ProcessLifecycleOwner` at least
 * STARTED), and EARLY (a fifth of the access token's lifetime left), so a `getAccessToken()` made at the moment a
 * player leaves almost never has to rotate right then.
 *
 * Integer arithmetic on purpose — four languages must agree on every boundary. Before 4.34.0 the tick computed
 * `max(remaining, 5 min) × 0.2 ± 30 s`, which can only be true in the last 30–90 s of the token's life.
 */
internal object RefreshSchedule {
    /** A scheduled refresh is due once `remaining ≤ ttl / PROACTIVE_REFRESH_DIVISOR` (80 % of the lifetime used). */
    const val PROACTIVE_REFRESH_DIVISOR: Long = 5L

    /** …but never later than this long before expiry… */
    const val PROACTIVE_REFRESH_FLOOR_MS: Long = 120_000L

    /** …and the floor never exceeds `ttl / PROACTIVE_REFRESH_FLOOR_DIVISOR` (a 2-minute token is not refreshed on every tick). */
    const val PROACTIVE_REFRESH_FLOOR_DIVISOR: Long = 2L

    /**
     * `exp − iat` of an access token in ms (both in the SERVER's frame, so a wrong device clock cancels); `null` when
     * either claim is missing, not a number, or the result is not positive.
     */
    fun accessTokenTtlMs(claims: JSONObject?): Long? {
        val iat = (claims?.opt("iat") as? Number)?.toDouble() ?: return null
        val exp = (claims.opt("exp") as? Number)?.toDouble() ?: return null
        if (iat.isNaN() || iat.isInfinite() || exp.isNaN() || exp.isInfinite()) return null
        val ttl = Math.floor((exp - iat) * 1000.0).toLong()
        return if (ttl > 0L) ttl else null
    }

    /** How much life must be left before a scheduled refresh is due. An unknown lifetime uses the floor. */
    fun proactiveRefreshThresholdMs(ttlMs: Long?): Long {
        if (ttlMs == null || ttlMs <= 0L) return PROACTIVE_REFRESH_FLOOR_MS
        val fifth = ttlMs / PROACTIVE_REFRESH_DIVISOR
        val floor = minOf(PROACTIVE_REFRESH_FLOOR_MS, ttlMs / PROACTIVE_REFRESH_FLOOR_DIVISOR)
        return maxOf(fifth, floor)
    }

    /**
     * May the SDK start a refresh nobody asked for, now? Checked by the 60 s tick and on every foreground transition.
     * [remainingMs] is the TRACKED deadline minus now (never the token's `exp` — the two-deadline rule); may be ≤ 0.
     */
    fun scheduledRefreshDue(ttlMs: Long?, remainingMs: Long, foreground: Boolean): Boolean {
        if (!foreground) return false
        return remainingMs <= proactiveRefreshThresholdMs(ttlMs)
    }
}

/**
 * INV-18 — "is the app process in the foreground?": `ProcessLifecycleOwner` is at least STARTED (one Activity is
 * visible). Updated by the observer `SendoraCloud.init` registers; `false` until its first `onStart`, so a process with
 * no Activity (a push-triggered service, a content provider) never starts a scheduled refresh.
 */
internal class ForegroundState {
    @Volatile
    var foreground: Boolean = false
        private set

    /** @return `true` when this call is a background → foreground transition. */
    fun set(value: Boolean): Boolean {
        val was = foreground
        foreground = value
        return value && !was
    }
}
