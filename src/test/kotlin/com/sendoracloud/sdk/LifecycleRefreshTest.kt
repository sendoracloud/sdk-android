package com.sendoracloud.sdk

import com.sendoracloud.sdk.internal.AuthKeys
import com.sendoracloud.sdk.internal.ForegroundState
import com.sendoracloud.sdk.internal.RefreshSchedule
import kotlinx.coroutines.runBlocking
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * ADR-033 INV-18 (4.34.0) — WHEN the SDK starts a refresh on its own. Android port of RN
 * `test/lifecycle-refresh.test.ts`.
 *
 * The old tick could only fire in the last 30–90 s of the access token's life and never looked at the process state:
 * a tick that ran as the process was being frozen rotated the refresh token and lost the answer. Now a scheduled
 * refresh starts only while the process is in the foreground (`ProcessLifecycleOwner` STARTED), once a fifth of the
 * token's lifetime is left.
 *
 * Driven against the real [SendoraCloudAuth] (machine harness): the real tick (the lambda the commit funnel armed the
 * cron with), the real `onAppForeground()`, a scripted transport, a fake clock. Not ported: RN's T6 / T8 (Android
 * commits the rotated pair synchronously — `commit()` — before it returns). Each test names the mutation that must
 * turn it red.
 * ⚠ Not JVM-testable: `SendoraCloud.init`'s `ProcessLifecycleOwner` observer (needs a Context) — the calls it makes
 * (`ForegroundState.set`, `onAppForeground()`) are.
 */
class LifecycleRefreshTest {

    private val guest = user("aaaaaaaa-0000-4000-8000-0000000000e1", anonymous = true)
    private val account = user("bbbbbbbb-0000-4000-8000-0000000000e2", anonymous = false, email = "b@x.io")
    private val refreshPath = "/auth-service/token/refresh"
    private val minute = 60_000L
    private val hour = 60 * minute
    private val t0 = 1_760_000_000_000L

    /** An access token with [leftMs] of a [ttlMs] lifetime left at the rig's start time (`iat` omitted when null). */
    private fun access(u: SendoraCloudAuthUser, ttlMs: Long?, leftMs: Long): String {
        val exp = (t0 + leftMs) / 1000
        return jwt(u.id, "sid-${u.id}", anonymous = u.isAnonymous, exp = exp, iat = ttlMs?.let { exp - it / 1000 })
    }

    /** A rig hydrated from a stored session whose access token has [leftMs] of [ttlMs] left; the server rotates. */
    private fun rig(u: SendoraCloudAuthUser, ttlMs: Long?, leftMs: Long, refresh: String = "rA", rotate: Boolean = true): Rig {
        val store = RecordingStore()
        store.seedLegacySession(u, access(u, ttlMs, leftMs), refresh, t0 + leftMs)
        val rig = Rig(store = store, now = t0)
        if (rotate) {
            rig.transport.on(refreshPath) { req ->
                val exp = (rig.now + hour) / 1000
                refreshEnvelope(u, jwt(u.id, "sid-${u.id}", anonymous = u.isAnonymous, exp = exp, iat = exp - 3600), "${req.body!!["refreshToken"]}+", expiresIn = 3600)
            }
        }
        rig.transport.requests.clear()
        return rig
    }

    private suspend fun Rig.tick() = cron.tick!!.invoke()
    private fun Rig.refreshes() = transport.sent(refreshPath)

    // ─── the port equals the shared fixture ─────────────────────────────────

    // Mutation: change a constant in RefreshSchedule → red here and in the threshold tests.
    @Test
    fun `the schedule constants and every refreshScheduleCases row equal the shared fixture`() {
        val f = repoFile("packages/shared/src/auth-machine/auth-transitions.conformance.json")
            ?: error("the shared fixture is the spec; it was not found above ${System.getProperty("user.dir")}")
        val fixture = JSONObject(f.readText())
        assertEquals(fixture.getLong("proactiveRefreshDivisor"), RefreshSchedule.PROACTIVE_REFRESH_DIVISOR)
        assertEquals(fixture.getLong("proactiveRefreshFloorMs"), RefreshSchedule.PROACTIVE_REFRESH_FLOOR_MS)
        assertEquals(fixture.getLong("proactiveRefreshFloorDivisor"), RefreshSchedule.PROACTIVE_REFRESH_FLOOR_DIVISOR)
        val cases = fixture.getJSONArray("refreshScheduleCases")
        assertTrue("the fixture carries the schedule rows", cases.length() >= 20)
        for (i in 0 until cases.length()) {
            val c = cases.getJSONObject(i)
            val ttl = if (c.isNull("ttlMs")) null else c.getLong("ttlMs")
            val got = if (RefreshSchedule.scheduledRefreshDue(ttl, c.getLong("remainingMs"), c.getBoolean("foreground"))) "refresh" else "none"
            assertEquals(c.getString("id"), c.getString("expect"), got)
        }
    }

    @Test
    fun `the lifetime is exp minus iat, and unknown without both`() {
        assertEquals(3_600_000L, RefreshSchedule.accessTokenTtlMs(JSONObject().put("iat", 1_000).put("exp", 4_600)))
        assertNull(RefreshSchedule.accessTokenTtlMs(JSONObject().put("exp", 4_600)))
        assertNull(RefreshSchedule.accessTokenTtlMs(JSONObject().put("iat", 1_000)))
        assertNull(RefreshSchedule.accessTokenTtlMs(JSONObject().put("iat", 4_600).put("exp", 1_000)))
        assertNull(RefreshSchedule.accessTokenTtlMs(JSONObject().put("iat", "1000").put("exp", 4_600)))
        assertNull(RefreshSchedule.accessTokenTtlMs(null))
    }

    // ─── T1 — nothing scheduled in the background ───────────────────────────

    // Mutation: drop the foreground check in tickProactive → 10 requests in the background.
    @Test
    fun `T1 - in the background ten ticks send nothing, at the threshold and for an expired token`() = runBlocking {
        for ((label, left) in listOf("3 minutes of 60 left" to 3 * minute, "expired" to -5_000L)) {
            val rig = rig(guest, hour, left)
            rig.foreground = false
            repeat(10) { rig.tick() }
            assertEquals("$label: nothing in the background", 0, rig.refreshes().size)
            rig.foreground = true
            rig.tick()
            assertEquals("$label: the same tick in the foreground refreshes once", 1, rig.refreshes().size)
        }
    }

    // Mutation: refuse an on-demand refresh in the background → null, no request.
    @Test
    fun `T9 - a refresh the app asks for still runs in the background`() = runBlocking {
        val rig = rig(guest, hour, -5_000L)
        rig.foreground = false
        val token = rig.auth.getAccessToken()
        assertTrue("a token came back", token != null)
        assertEquals(1, rig.refreshes().size)
        assertEquals("the cached token is served after that", token, rig.auth.getAccessToken())
        assertEquals(1, rig.refreshes().size)
    }

    // Mutation: gate the grace-retry schedule on the process state → the +2 s retry never happens.
    @Test
    fun `T2 - the grace retries of an attempt already made are not stopped by the background`() = runBlocking {
        val rig = rig(guest, hour, -5_000L, refresh = "rLost", rotate = false)
        var n = 0
        rig.transport.on(refreshPath) { req ->
            if (++n == 1) null // the answer never arrives (the server may have rotated)
            else refreshEnvelope(guest, access(guest, hour, hour), "${req.body!!["refreshToken"]}+", expiresIn = 3600)
        }
        assertNull(rig.auth.getAccessToken())
        rig.foreground = false
        rig.scheduler.advance(2_100)
        assertEquals(listOf("rLost", "rLost"), rig.refreshes().map { it.body!!["refreshToken"] })
        assertEquals("rLost+", rig.store.secure[AuthKeys.REFRESH])
    }

    // ─── T4 / T5 — the threshold ────────────────────────────────────────────

    // Mutations: the old `max(remaining, 5 min) * 0.2` formula → the 11-minute row sends nothing; no cap on the floor →
    // the 2-minute token refreshes at 61 s; lifetime taken from the remaining time → the 24-hour rows flip.
    @Test
    fun `T4 T5 - a scheduled refresh is due at a fifth of the token's own lifetime`() = runBlocking {
        data class Row(val ttl: Long?, val left: Long, val want: Int, val label: String)
        val rows = listOf(
            Row(hour, 13 * minute, 0, "60-min token, 13 min left: not due"),
            Row(hour, 11 * minute, 1, "60-min token, 11 min left: due"),
            Row(5 * minute, 121_000L, 0, "5-min token, just above the 2-minute floor: not due"),
            Row(5 * minute, 119_000L, 1, "5-min token, under the floor: due"),
            Row(2 * minute, 61_000L, 0, "2-min token, 61 s left: not due (floor capped at half)"),
            Row(2 * minute, 59_000L, 1, "2-min token, 59 s left: due"),
            Row(24 * hour, 5 * hour, 0, "24-h token, 5 h left: not due"),
            Row(24 * hour, 4 * hour, 1, "24-h token, 4 h left: due (a fifth is 4.8 h)"),
            Row(null, 11 * minute, 0, "no iat, 11 min left: not due (only the floor)"),
            Row(null, 119_000L, 1, "no iat, under 2 min: due"),
        )
        for (row in rows) {
            val rig = rig(guest, row.ttl, row.left)
            rig.tick()
            assertEquals(row.label, row.want, rig.refreshes().size)
        }
    }

    // ─── T3 — the foreground transition ─────────────────────────────────────

    // Mutations: onAppForeground() does not run the pass → 0 everywhere; it refreshes unconditionally → the 25 % case sends one.
    @Test
    fun `T3 - coming to the foreground runs the same check`() = runBlocking {
        val notDue = rig(account, hour, 15 * minute)
        notDue.foreground = true
        notDue.auth.onAppForeground()
        assertEquals("25 % left: nothing (one threshold, not an earlier one at foreground)", 0, notDue.refreshes().size)

        val due = rig(account, hour, 9 * minute)
        due.auth.onAppForeground()
        assertEquals("15 % left: exactly one", 1, due.refreshes().size)
        assertEquals("rA+", due.store.secure[AuthKeys.REFRESH])
        due.auth.onAppForeground()
        assertEquals("a second transition does not refresh again (the new token is fresh)", 1, due.refreshes().size)

        val expired = rig(guest, hour, -30 * minute)
        expired.auth.onAppForeground()
        assertEquals("a token that expired while the app was away is refreshed at the transition", 1, expired.refreshes().size)
    }

    // Mutation: onAppForeground() relies on the foreground flag instead of the event → 0 (the flag is still false here).
    @Test
    fun `T3 - the foreground event itself is the proof, whatever the flag says at that instant`() = runBlocking {
        val rig = rig(guest, hour, 5 * minute)
        rig.foreground = false
        rig.auth.onAppForeground()
        assertEquals(1, rig.refreshes().size)
    }

    // A property, not a mutation guard: with no session the pass has nothing to refresh whether or not the cron guard
    // in onAppForeground() is there (the tick returns on an empty slot) — the guard only avoids touching the back-off.
    @Test
    fun `T3 - coming to the foreground while signed out sends nothing`() = runBlocking {
        val rig = Rig(now = t0)
        rig.transport.on(refreshPath) { error("nothing may be refreshed") }
        rig.auth.onAppForeground()
        assertEquals(0, rig.refreshes().size)
    }

    // ─── T7 — an attempt that ended without an answer ───────────────────────

    // Mutations: skip the unresolved check → the foreground sends nothing (the token is not due);
    // let the tick re-present in the background → a request while backgrounded;
    // keep the background back-off on foreground → still red (the re-present is a grace attempt, exempt) — see T7b.
    @Test
    fun `T7 - an unanswered attempt is presented again with the same token at the next foreground, not before`() = runBlocking {
        val rig = rig(account, hour, 40 * minute, refresh = "rUnres", rotate = false)
        var lose = true
        rig.transport.on(refreshPath) { req ->
            if (lose) null else refreshEnvelope(account, access(account, hour, hour), "${req.body!!["refreshToken"]}+", expiresIn = 3600)
        }
        assertNull(rig.auth.getAccessToken(forceRefresh = true))
        assertEquals(1, rig.refreshes().size)
        // The process was frozen through the whole grace schedule: every armed retry fires late and still loses.
        rig.foreground = false
        rig.scheduler.advance(10 * minute)
        val lostSoFar = rig.refreshes().size
        assertTrue("the grace schedule ran out", rig.scheduler.pending == 0)
        lose = false
        rig.tick()
        assertEquals("in the background the tick does not present it", lostSoFar, rig.refreshes().size)
        rig.auth.onAppForeground()
        assertEquals("the foreground transition presents it once", lostSoFar + 1, rig.refreshes().size)
        assertTrue("always the SAME token", rig.refreshes().all { it.body!!["refreshToken"] == "rUnres" })
        assertEquals("rUnres+", rig.store.secure[AuthKeys.REFRESH])
        rig.foreground = true
        rig.tick()
        assertEquals("nothing further on the next tick", lostSoFar + 1, rig.refreshes().size)
    }

    // Mutation: onAppForeground() keeps the back-off → the due refresh is swallowed.
    @Test
    fun `T7b - a back-off left by a background failure does not swallow the foreground pass`() = runBlocking {
        val rig = rig(guest, hour, 5 * minute, refresh = "rBack", rotate = false)
        var fail = true
        rig.transport.on(refreshPath) { req ->
            if (fail) errorEnvelope("INTERNAL", 500)
            else refreshEnvelope(guest, access(guest, hour, hour), "${req.body!!["refreshToken"]}+", expiresIn = 3600)
        }
        rig.tick() // a transient failure arms the refresh's own back-off
        val failed = rig.refreshes().size
        assertTrue(failed >= 1)
        fail = false
        rig.tick() // still inside the back-off: an ordinary tick sends nothing new
        rig.auth.onAppForeground()
        assertTrue("the foreground pass got through", rig.refreshes().size > failed)
        assertEquals("rBack+", rig.store.secure[AuthKeys.REFRESH])
    }

    // ─── the foreground flag ────────────────────────────────────────────────

    // Mutation: ForegroundState starts true → a process with no Activity would be "in the foreground".
    @Test
    fun `ForegroundState starts in the background and reports only a background to foreground transition`() {
        val s = ForegroundState()
        assertFalse("a process with no started Activity is not in the foreground", s.foreground)
        assertTrue("first onStart is a transition", s.set(true))
        assertTrue(s.foreground)
        assertFalse("a repeated onStart is not", s.set(true))
        assertFalse(s.set(false))
        assertFalse(s.foreground)
        assertTrue(s.set(true))
    }
}
