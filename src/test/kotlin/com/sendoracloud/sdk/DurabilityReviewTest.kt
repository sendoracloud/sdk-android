package com.sendoracloud.sdk

import android.content.SharedPreferences
import com.sendoracloud.sdk.internal.AuthKeys
import com.sendoracloud.sdk.internal.AuthMachineSets
import com.sendoracloud.sdk.internal.MemoryPrefs
import com.sendoracloud.sdk.internal.Storage
import kotlinx.coroutines.runBlocking
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * ADR-033 rev 3 — the step-2 review fixes (`docs/audit/sdk-auth-s58.415/TRIAGE-step2.md`, decision C + T1–T17), one
 * behavioural test each, reproducing the reviewer's scenario against the real [SendoraCloudAuth] (the machine
 * harness) or the real [Storage]. Lockstep with RN `test/durability-review.test.ts` (cebf4bf4); the Android-only
 * findings (review-internal-android H1, M1–M7; Gemini LOW-2; parity F10/F13/F14) are here too.
 * Not applicable on Android: T3 / T11 / T13 (RN storage + body read — `ApiClient`'s `withTimeoutOrNull(10_000)`
 * already bounds the whole exchange, body included), T15 (iOS).
 */
class DurabilityReviewTest {

    private val uA = user("aaaaaaaa-0000-4000-8000-0000000000d1", anonymous = true)
    private val uB = user("bbbbbbbb-0000-4000-8000-0000000000d2", anonymous = false, email = "b@x.io")
    private fun tokA() = jwt(uA.id, "sid-A", anonymous = true)
    private fun tokB() = jwt(uB.id, "sid-B", anonymous = false)
    private val far = 2_000_000_000_000L

    private fun guestRig(store: RecordingStore = RecordingStore(), refresh: String = "rA", expiresAt: Long = far): Rig {
        store.seedLegacySession(uA, tokA(), refresh, expiresAt)
        return Rig(store = store).also { it.store.writes.clear(); it.transport.requests.clear() }
    }

    private fun qrec(userId: String, refresh: String, at: Long = 5L): String =
        JSONObject().put("v", 1).put("userId", userId).put("sid", "sid-$userId").put("refreshToken", refresh).put("quarantinedAt", at).put("project", PROJECT_A).toString()

    private val refreshPath = "/auth-service/token/refresh"
    private fun Result<*>.code(): String? = (exceptionOrNull() as? SendoraCloudAuthError)?.code

    // ─── decision C (+ review M6) ───────────────────────────────────────────

    @Test
    fun `C - a guest's plain signOut drops its token, so sign-out and ensureSession cycles never fill the held slots`() = runBlocking {
        val rig = guestRig()
        var n = 0
        rig.transport.on("/auth-service/anonymous") { n++; sessionEnvelope(user("fresh-$n", true), jwt("fresh-$n", "s$n"), "rF$n") }
        rig.transport.on("/auth-service/token/revoke") { okEnvelope() }
        repeat(7) { i ->
            val before = rig.auth.getRefreshToken()!!
            rig.auth.signOut()
            assertEquals("cycle $i: signed out", AuthStatus.SIGNED_OUT, rig.auth.status())
            assertEquals("cycle $i: its token revoked (dropped, never held)", before, rig.transport.sent("/auth-service/token/revoke").last().body!!["refreshToken"])
            assertTrue("cycle $i: ensureSession() mints (J.1 failed HELD_GUEST_LIMIT on the 6th)", rig.auth.ensureSession().isSuccess)
        }
        assertTrue("nothing was ever held", rig.auth.getHeldGuests().isEmpty())
        assertFalse("no guest_held event", rig.eventNames.contains("guest_held"))
    }

    @Test
    fun `M6 - the plain signOut() never throws`() = runBlocking {
        val store = RecordingStore(); store.seedLegacySession(uA, tokA(), "rA", far)
        val auth = SendoraCloudAuth(
            client = StubTransport(), storage = store, onIdentityChange = {},
            onAnonymousWipe = { throw IllegalStateException("a host hook that blows up") },
            cron = RecordingCron(), background = { b -> runBlocking { b() } },
        )
        auth.signOut() // must return, not throw (4.32 call sites: lifecycleScope.launch { auth.signOut(); goToLogin() })
        assertEquals(AuthStatus.SIGNED_OUT, auth.status())
        // …and the explicit erasure still reports a refusal.
        val r2 = guestRig()
        r2.transport.enqueue("/auth-service/guest/discard", errorEnvelope("INTERNAL", 500))
        assertTrue(runCatching { r2.auth.signOut(discardGuest = true) }.exceptionOrNull() is SendoraCloudAuthError)
    }

    // ─── T1 — grace retries per attempt ─────────────────────────────────────

    @Test
    fun `T1 - a later lost answer gets its OWN grace schedule, not the token's first-ever one`() = runBlocking {
        val rig = guestRig()
        var lose = true
        var loseNext = 0
        rig.transport.on(refreshPath) { req -> if (lose || loseNext-- > 0) null else refreshEnvelope(uA, tokA(), "${req.body!!["refreshToken"]}-rot") }
        rig.auth.getAccessToken(forceRefresh = true)
        rig.scheduler.advance(10 * 60_000L) // an earlier outage: every grace retry of rA lost, the schedule long past its deadline
        assertEquals(5, rig.transport.count(refreshPath))
        lose = false; loseNext = 1
        assertNull(rig.auth.getAccessToken(forceRefresh = true)) // a NEW attempt whose answer is lost
        rig.scheduler.advance(2_000L)
        assertEquals("the lost answer is retried at +2 s from THIS attempt", 7, rig.transport.count(refreshPath))
        assertEquals("…and recovered", "rA-rot", rig.store.secure[AuthKeys.REFRESH])
    }

    // ─── T2 — a permanent read failure has an exit ───────────────────────────

    @Test
    fun `T2 - a frozen refresh key that never reads is given up after the window, and a coherent auth_session is the session`() = runBlocking {
        val store = RecordingStore()
        guestRig(store) // a 4.26+ write: frozen keys + auth_session
        assertNotNull(store.secure[AuthKeys.SESSION])
        store.readErrors += AuthKeys.REFRESH // the frozen copy decrypts no more (deterministic)
        val rig = Rig(store = store)
        assertEquals(AuthStatus.UNKNOWN, rig.auth.status())
        val t0 = rig.now
        assertEquals("the guest is recovered from auth_session — never dropped as a 'leftover'", uA.id, rig.auth.ensureSession().getOrThrow().id)
        assertTrue(rig.now - t0 >= AuthMachineSets.STORAGE_UNAVAILABLE_QUEUE_MS)
        assertEquals(0, rig.transport.count("/auth-service/anonymous"))
        assertNotNull("auth_session kept", store.secure[AuthKeys.SESSION])
        // A clear never removes the bytes given up as unreadable: only a new value replaces them.
        rig.auth.signOut()
        assertEquals(AuthStatus.SIGNED_OUT, rig.auth.status())
        assertEquals("the unreadable refresh bytes are still on disk", "rA", store.secure[AuthKeys.REFRESH])
        assertTrue(store.writes.none { w -> w.key == AuthKeys.REFRESH && w.value == null })
    }

    @Test
    fun `T2 - a locked device keeps the hold (STORAGE_UNAVAILABLE), only an unlocked one gives up`() = runBlocking {
        val store = RecordingStore(); store.seedLegacySession(uA, tokA(), "rA", far); store.readErrors += AuthKeys.REFRESH
        val rig = Rig(store = store)
        rig.unlocked = false
        assertEquals("STORAGE_UNAVAILABLE", rig.auth.ensureSession().code())
        assertEquals(AuthStatus.UNKNOWN, rig.auth.status()); assertTrue(store.writes.isEmpty())
        rig.unlocked = true
        // ⚠ Converted (s58.415, Batch C2 — Codex #3): an unlocked window still gives the READ up (status settles; a sign-out
        // can run), but nothing is minted over the given-up bytes: STORAGE_UNAVAILABLE, nothing sent.
        rig.transport.enqueue("/auth-service/anonymous", sessionEnvelope(user("next", true), jwt("next", "s"), "rN"))
        assertEquals("STORAGE_UNAVAILABLE", rig.auth.ensureSession().code())
        assertEquals(0, rig.transport.count("/auth-service/anonymous")); assertEquals("rA", store.secure[AuthKeys.REFRESH])
        // The value reads again → re-hydrated: the ORIGINAL guest, nothing minted.
        store.readErrors.clear()
        assertEquals(uA.id, rig.auth.ensureSession().getOrThrow().id); assertEquals(0, rig.transport.count("/auth-service/anonymous"))
    }

    // ─── T4 — a hold confirmed before the install; a restored guest is never revoked ───

    @Test
    fun `T4 - a sign-in over a guest whose hold does not reach disk changes nothing`() = runBlocking {
        val rig = guestRig()
        rig.store.durable = { k -> !k.startsWith("auth_held_") }
        rig.transport.enqueue("/auth-service/login", sessionEnvelope(uB, tokB(), "rB"))
        val r = rig.auth.signIn("b@x.io", "pw")
        assertEquals("STORAGE_UNAVAILABLE", r.code()); assertTrue((r.exceptionOrNull() as SendoraCloudAuthError).retryable)
        assertEquals(AuthStatus.ANONYMOUS, rig.auth.status()); assertEquals(uA.id, rig.auth.currentUser?.id); assertEquals("rA", rig.store.secure[AuthKeys.REFRESH])
        assertTrue("the unconfirmed hold was undone", rig.auth.getHeldGuests().isEmpty() && rig.store.heldJson(0) == null)
        assertEquals("the new account session is revoked (not left live)", "rB", rig.transport.sent("/auth-service/token/revoke").single().body!!["refreshToken"])
    }

    @Test
    fun `T4 (review H1) - a restore whose hold of the current guest fails never revokes the guest being restored`() = runBlocking {
        val store = RecordingStore(); store.seedHeld(0, heldSlotJson("hg", "held-rt", heldAt = 1))
        val rig = guestRig(store)
        rig.transport.on(refreshPath) { req -> refreshEnvelope(user("hg", true), jwt("hg", "sid-hg"), "${req.body!!["refreshToken"]}-rot") }
        rig.store.durable = { k -> k != AuthKeys.HELD_SLOT_KEYS[1] } // the rotated hg lands in slot 0; holding A (slot 1) fails
        val r = rig.auth.restoreHeldGuest("hg")
        assertEquals("STORAGE_UNAVAILABLE", r.code())
        assertEquals(0, rig.transport.count("/auth-service/token/revoke"))
        assertEquals("the guest's rotated token is still its slot's", "held-rt-rot", rig.store.heldJson(0)!!.getString("refreshToken"))
        assertEquals(uA.id, rig.auth.currentUser?.id); assertNull(rig.store.heldJson(1))
        // …and the same for a quarantined guest being recovered.
        val qs = RecordingStore(); qs.secure[AuthKeys.QUARANTINE_SLOT_KEYS[0]] = qrec("qg", "q-rt")
        val q = guestRig(qs)
        q.transport.on(refreshPath) { refreshEnvelope(user("qg", true), jwt("qg", "sid-qg"), "q-rt-rot") }
        q.store.durable = { k -> !k.startsWith("auth_held_") }
        assertEquals("STORAGE_UNAVAILABLE", q.auth.recoverQuarantinedGuest("qg").code())
        assertEquals(0, q.transport.count("/auth-service/token/revoke"))
        assertEquals("q-rt-rot", JSONObject(qs.secure[AuthKeys.QUARANTINE_SLOT_KEYS[0]] as String).getString("refreshToken"))
    }

    // ─── T5 — an uncertain refresh is settled before a hold ──────────────────

    @Test
    fun `T5 (review M5) - a hold settles an UNCERTAIN refresh first, so the held slot carries the live successor`() = runBlocking {
        val rig = guestRig()
        var n = 0
        rig.transport.on(refreshPath) { if (++n == 1) null else refreshEnvelope(uA, tokA(), "rA-live") } // the 1st answer is lost
        assertNull(rig.auth.getAccessToken(forceRefresh = true))
        assertEquals("precondition: a grace retry is pending (outcome unknown)", 1, rig.scheduler.pending)
        rig.transport.enqueue("/auth-service/login", sessionEnvelope(uB, tokB(), "rB"))
        rig.auth.signIn("b@x.io", "pw").getOrThrow()
        assertEquals("the held guest got the LIVE successor, not the possibly-spent token", "rA-live", rig.store.heldJson(0)!!.getString("refreshToken"))
    }

    // ─── T6 — reuse with no readable quarantine slot keeps the session ───────

    @Test
    fun `T6 - reuse on a guest with NO readable quarantine slot keeps the session and backs off`() = runBlocking {
        val store = RecordingStore()
        for (k in AuthKeys.QUARANTINE_SLOT_KEYS) store.secure[k] = "{ torn"
        val rig = guestRig(store)
        rig.transport.on(refreshPath) { deadRefresh("reuse") }
        rig.auth.getAccessToken(forceRefresh = true)
        assertEquals(AuthStatus.ANONYMOUS, rig.auth.status()); assertEquals("rA", store.secure[AuthKeys.REFRESH]); assertEquals(emptyList<String>(), rig.eventNames)
        assertTrue("no reserved slot overwritten", AuthKeys.QUARANTINE_SLOT_KEYS.all { store.secure[it] == "{ torn" })
        rig.auth.getAccessToken(forceRefresh = true)
        assertEquals("…and it backs off (no reuse loop)", 1, rig.transport.count(refreshPath))
    }

    // ─── T7 — release only after the installed session is on disk ───────────

    @Test
    fun `T7 - a restore releases the slot only once the installed session is on disk`() = runBlocking {
        val store = RecordingStore(); store.seedHeld(0, heldSlotJson("hg", "held-rt", heldAt = 1))
        val rig = Rig(store = store)
        rig.transport.on(refreshPath) { req -> refreshEnvelope(user("hg", true), jwt("hg", "sid-hg"), "${req.body!!["refreshToken"]}-rot") }
        store.durable = { k -> k.startsWith("auth_held_") || k == AuthKeys.REFRESH_INFLIGHT }
        assertEquals("hg", rig.auth.restoreHeldGuest().getOrThrow().id)
        assertEquals(AuthStatus.ANONYMOUS, rig.auth.status())
        assertEquals("the slot (with the rotated token) is KEPT while the session is unconfirmed", "held-rt-rot", store.heldJson(0)?.getString("refreshToken"))
        assertFalse(rig.eventNames.contains("guest_released"))
        // …and a quarantined guest's slot the same.
        val qs = RecordingStore(); qs.secure[AuthKeys.QUARANTINE_SLOT_KEYS[0]] = qrec("qg", "q-rt")
        val q = Rig(store = qs)
        q.transport.on(refreshPath) { refreshEnvelope(user("qg", true), jwt("qg", "sid-qg"), "q-rt-rot") }
        qs.durable = { k -> k.startsWith("auth_quarantine_") || k == AuthKeys.REFRESH_INFLIGHT }
        assertEquals("qg", q.auth.recoverQuarantinedGuest("qg").getOrThrow().id)
        assertEquals("q-rt-rot", JSONObject(qs.secure[AuthKeys.QUARANTINE_SLOT_KEYS[0]] as String).getString("refreshToken"))
    }

    // ─── T8 — slot rotations confirmed ───────────────────────────────────────

    @Test
    fun `T8 (review M4) - a held slot's rotated token that does not reach disk stops the restore, kept in memory and re-written`() = runBlocking {
        val store = RecordingStore(); store.seedHeld(0, heldSlotJson("hg", "held-rt", heldAt = 1))
        val rig = Rig(store = store)
        rig.transport.on(refreshPath) { req -> refreshEnvelope(user("hg", true), jwt("hg", "sid-hg"), "${req.body!!["refreshToken"]}-rot") }
        store.durable = { k -> !k.startsWith("auth_held_") }
        val r = rig.auth.restoreHeldGuest("hg")
        assertTrue("RESTORE_FAILED (retryable), nothing installed", r.exceptionOrNull() is SendoraCloudAuthError.RestoreFailed && (r.exceptionOrNull() as SendoraCloudAuthError).retryable)
        assertEquals(AuthStatus.SIGNED_OUT, rig.auth.status()); assertEquals(listOf("hg"), rig.auth.getHeldGuests().map { it.userId })
        // The disk recovers: the next identity verb re-writes the PENDING slot first, and presents the rotated token.
        store.durable = { true }
        val mark = store.writes.size
        rig.auth.restoreHeldGuest("hg").getOrThrow()
        assertEquals("the pending rotation was re-written before anything else", "held-rt-rot", (store.writes[mark].value as String).let { JSONObject(it).getString("refreshToken") })
        assertEquals("the retry presented the rotated token, never the spent one", listOf("held-rt", "held-rt-rot"), rig.transport.sent(refreshPath).map { it.body!!["refreshToken"] })
        // A quarantine slot's rotation that does not land: STORAGE_UNAVAILABLE, nothing installed.
        val qs = RecordingStore(); qs.secure[AuthKeys.QUARANTINE_SLOT_KEYS[0]] = qrec("qg", "q-rt")
        val q = Rig(store = qs)
        q.transport.on(refreshPath) { refreshEnvelope(user("qg", true), jwt("qg", "sid-qg"), "q-rt-rot") }
        qs.durable = { k -> !k.startsWith("auth_quarantine_") }
        assertEquals("STORAGE_UNAVAILABLE", q.auth.recoverQuarantinedGuest("qg").code())
        assertEquals(AuthStatus.SIGNED_OUT, q.auth.status())
    }

    // ─── T9 — signOut while unreadable is deferred, never throws ─────────────

    @Test
    fun `T9 - signOut while unreadable deletes nothing, and runs when an unlocked window gives the read up`() = runBlocking {
        val store = RecordingStore(); store.seedLegacySession(uA, tokA(), "rA", far); store.readErrors += AuthKeys.REFRESH
        val rig = Rig(store = store)
        rig.auth.signOut()
        assertEquals(AuthStatus.UNKNOWN, rig.auth.status()); assertTrue(store.writes.isEmpty()); assertEquals(0, rig.transport.requests.size)
        // A verb waits the window on an unlocked device → given up → the deferred sign-out runs (scheduled).
        // ⚠ Converted (s58.415, Batch C2): the verb itself mints nothing over the given-up bytes (it minted "n" before, and the
        // deferred sign-out cleared that); the explicit, deferred sign-out is what authorises replacing them — after it a
        // mint goes through.
        rig.transport.enqueue("/auth-service/anonymous", sessionEnvelope(user("n", true), jwt("n", "s"), "rN"))
        assertEquals("STORAGE_UNAVAILABLE", rig.auth.ensureSession().code()); assertEquals(0, rig.transport.count("/auth-service/anonymous"))
        rig.scheduler.runDue()
        assertEquals("the deferred sign-out ran once the store was given up — and authorised a new session", "n", rig.auth.ensureSession().getOrThrow().id)
    }

    // ─── T10 — quarantine reuse from UNKNOWN ─────────────────────────────────

    @Test
    fun `T10 - reuse in UNKNOWN (no readable user) decides guest-ness from the token claim - quarantined, not cleared`() = runBlocking {
        val store = RecordingStore()
        store.secure[AuthKeys.REFRESH] = "rA"; store.secure[AuthKeys.ACCESS] = tokA(); store.secure[AuthKeys.USER] = "{not json"
        val rig = Rig(store = store)
        assertEquals(AuthStatus.UNKNOWN, rig.auth.status())
        rig.transport.on(refreshPath) { deadRefresh("reuse") }
        rig.auth.getAccessToken()
        assertEquals(listOf("guest_quarantined", "signed_out"), rig.eventNames)
        assertEquals(uA.id, JSONObject(store.secure[AuthKeys.QUARANTINE_SLOT_KEYS[0]] as String).getString("userId"))
        assertEquals("rA", JSONObject(store.secure[AuthKeys.QUARANTINE_SLOT_KEYS[0]] as String).getString("refreshToken"))
    }

    // ─── T12 — a pending commit blocks the next rotation ─────────────────────

    @Test
    fun `T12 - a rotation still unconfirmed on disk blocks the next rotation`() = runBlocking {
        val rig = guestRig()
        rig.transport.on(refreshPath) { req -> refreshEnvelope(uA, tokA(), "${req.body!!["refreshToken"]}-rot") }
        rig.store.durable = { k -> k == AuthKeys.REFRESH_INFLIGHT }
        rig.auth.getAccessToken(forceRefresh = true)
        assertEquals("precondition: rA-rot is a pending commit", "rA-rot", rig.auth.getRefreshToken())
        rig.auth.getAccessToken(forceRefresh = true)
        assertEquals("no second /token/refresh while the first pair is not on disk", 1, rig.transport.count(refreshPath))
    }

    // ─── T14 — release by occupant names the timestamp ───────────────────────

    @Test
    fun `T14 - a release names the occupant's timestamp too`() {
        val store = RecordingStore()
        store.seedHeld(0, heldSlotJson("hg", "rH", heldAt = 1_000)); store.secure[AuthKeys.QUARANTINE_SLOT_KEYS[0]] = qrec("qg", "q-rt", at = 5)
        val rig = Rig(store = store)
        fun tx(name: String, vararg args: Any?): Pair<Class<*>, Any> {
            val c = Class.forName("com.sendoracloud.sdk.SendoraCloudAuth\$AuthTx\$$name")
            return c to c.declaredConstructors.single { it.parameterCount == args.size }.also { it.isAccessible = true }.newInstance(*args)
        }
        fun commit(t: Pair<Class<*>, Any>) = SendoraCloudAuth::class.java.declaredMethods.single { it.name == "commit" && it.parameterTypes.singleOrNull() == t.first }.also { it.isAccessible = true }.invoke(rig.auth, t.second)
        commit(tx("Release", 0, "hg", GuestReleasedReason.DISCARDED, null, false, 999L))
        assertNotNull("same userId, different heldAt → DROPPED", store.secure[AuthKeys.HELD_SLOT_KEYS[0]])
        // (s58.415) QuarantineRelease gained a 6th parameter (`silent`, for the G5 dedupe) — passed explicitly here.
        commit(tx("QuarantineRelease", 0, "qg", GuestReleasedReason.DISCARDED, null, 4L, false))
        assertNotNull("same userId, different quarantinedAt → DROPPED", store.secure[AuthKeys.QUARANTINE_SLOT_KEYS[0]])
        commit(tx("Release", 0, "hg", GuestReleasedReason.DISCARDED, null, false, 1_000L))
        commit(tx("QuarantineRelease", 0, "qg", GuestReleasedReason.DISCARDED, null, 5L, false))
        assertNull(store.secure[AuthKeys.HELD_SLOT_KEYS[0]]); assertNull(store.secure[AuthKeys.QUARANTINE_SLOT_KEYS[0]])
    }

    // ─── T16 — Android: off the main thread, marker file, passkey gate, claims fallback ───

    @Test
    fun `T16 (review M1) - a verb's synchronous commits run on the IO dispatcher, never the caller's thread`() = runBlocking {
        val rig = guestRig()
        rig.transport.on(refreshPath) { req -> refreshEnvelope(uA, tokA(), "${req.body!!["refreshToken"]}-rot") }
        rig.transport.on("/auth-service/token/revoke") { okEnvelope() }
        rig.store.commitThreads.clear()
        val caller = Thread.currentThread().name
        rig.auth.getAccessToken(forceRefresh = true)
        rig.auth.signOut()
        assertTrue("commits happened", rig.store.commitThreads.size >= 3)
        assertTrue("no commit on the caller's thread ($caller): ${rig.store.commitThreads}", rig.store.commitThreads.none { it == caller })
    }

    @Test
    fun `T16 (review M1) - the refresh marker lives in its own file, so a marker write never rewrites the event queue`() {
        val plainMap = mutableMapOf<String, Any?>("event_queue" to "[1]")
        val markerMap = mutableMapOf<String, Any?>()
        var plainCommits = 0
        val plain = object : SharedPreferences by MemoryPrefs(plainMap) {
            override fun edit(): SharedPreferences.Editor {
                val inner = MemoryPrefs(plainMap).edit()
                return object : SharedPreferences.Editor by inner { override fun commit(): Boolean { plainCommits++; return inner.commit() } }
            }
        }
        val s = Storage(plain, MemoryPrefs(mutableMapOf()), MemoryPrefs(markerMap))
        assertTrue(s.plainCommit(AuthKeys.REFRESH_INFLIGHT, "{\"v\":1}"))
        assertEquals("{\"v\":1}", s.plainGet(AuthKeys.REFRESH_INFLIGHT)); assertEquals("{\"v\":1}", markerMap[AuthKeys.REFRESH_INFLIGHT])
        assertTrue(s.plainCommit(AuthKeys.REFRESH_INFLIGHT, null))
        assertEquals("the file holding the event queue was never committed", 0, plainCommits)
        assertFalse(plainMap.containsKey(AuthKeys.REFRESH_INFLIGHT))
    }

    @Test
    fun `T16 (review M3) - a passkey sign-in honours the storage-unavailable gate`() = runBlocking {
        val store = RecordingStore(); store.seedLegacySession(uA, tokA(), "rA", far); store.readErrors += AuthKeys.REFRESH
        val rig = Rig(store = store)
        rig.unlocked = false
        val pk = rig.auth.passkeys
        @Suppress("UNCHECKED_CAST")
        fun <T> field(name: String) = SendoraCloudPasskeys::class.java.getDeclaredField(name).also { it.isAccessible = true }.get(pk) as T
        val gate = field<suspend () -> Throwable?>("storageGate")
        assertEquals("the gate refuses BEFORE the system sheet", "STORAGE_UNAVAILABLE", (gate() as? SendoraCloudAuthError)?.code)
        val install = field<suspend (Map<String, Any?>) -> SendoraCloudAuthUser?>("installSession")
        val payload = mapOf("user" to userMap(uB), "tokens" to mapOf("accessToken" to tokB(), "refreshToken" to "rPK", "expiresIn" to 900))
        val e = runCatching { install(payload) }.exceptionOrNull()
        assertEquals("STORAGE_UNAVAILABLE", (e as? SendoraCloudAuthError)?.code)
        assertTrue("nothing written over the unreadable session", store.writes.isEmpty())
        assertEquals("the minted passkey session is revoked", "rPK", rig.transport.sent("/auth-service/token/revoke").single().body!!["refreshToken"])
    }

    @Test
    fun `T16 (Gemini LOW-2, parity F13) - recovery and restore fall back to the token's claims when the answer has no user`() = runBlocking {
        val qs = RecordingStore(); qs.secure[AuthKeys.QUARANTINE_SLOT_KEYS[0]] = qrec("qg", "q-rt")
        val q = Rig(store = qs)
        q.transport.on(refreshPath) { refreshEnvelope(null, jwt("qg", "sid-qg"), "q-rt-rot") }
        assertEquals("qg", q.auth.recoverQuarantinedGuest("qg").getOrThrow().id)
        assertEquals("q-rt-rot", qs.secure[AuthKeys.REFRESH])
        val hs = RecordingStore(); hs.seedHeld(0, heldSlotJson("hg", "held-rt", heldAt = 1))
        val h = Rig(store = hs)
        h.transport.on(refreshPath) { refreshEnvelope(null, jwt("hg", "sid-hg"), "held-rt-rot") }
        assertEquals("hg", h.auth.restoreHeldGuest("hg").getOrThrow().id)
        assertTrue(h.auth.currentUser!!.isAnonymous)
    }

    // ─── T17 — HELD_GUEST_GONE casing ────────────────────────────────────────

    @Test
    fun `T17 (parity F10) - HeldGuestGone carries the cross-SDK code HELD_GUEST_GONE`() {
        assertEquals("HELD_GUEST_GONE", SendoraCloudAuthError.HeldGuestGone("gone", "deleted").code)
    }

    // ─── review M7 — the refresh keeps its own back-off ──────────────────────

    @Test
    fun `M7 - an app-triggered refresh inside the back-off sends nothing, the grace retries still run`() = runBlocking {
        val rig = guestRig()
        rig.transport.on(refreshPath) { errorEnvelope("INTERNAL", 503) }
        rig.auth.getAccessToken(forceRefresh = true)
        repeat(5) { rig.auth.getAccessToken(forceRefresh = true) }
        assertEquals("no refresh storm from app calls during an outage", 1, rig.transport.count(refreshPath))
        rig.scheduler.advance(2_000L)
        assertEquals("the scheduled grace retry is exempt", 2, rig.transport.count(refreshPath))
        rig.now += 60_000L
        rig.auth.getAccessToken(forceRefresh = true)
        assertEquals("after the back-off an app call refreshes again", 3, rig.transport.count(refreshPath))
    }
}
