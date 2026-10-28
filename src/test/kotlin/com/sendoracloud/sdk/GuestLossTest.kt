package com.sendoracloud.sdk

import com.sendoracloud.sdk.internal.AuthCodecs
import com.sendoracloud.sdk.internal.AuthKeys
import com.sendoracloud.sdk.internal.AuthRecord
import com.sendoracloud.sdk.internal.InitGuard
import com.sendoracloud.sdk.internal.RecoveredSecureStore
import com.sendoracloud.sdk.internal.unknownOccupant
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * s58.415 — zero guest-account loss (`docs/audit/sdk-auth-s58.415/SPEC-guest-loss-sdk.md`, rules G1–G8 + the Android
 * items L1 / L2 / L4 / H8 / H9 / R5 and operator decision D3, Google Block Store). One behavioural test (or a few) per
 * rule, on the REAL [SendoraCloudAuth] through the machine harness — what was SENT, what is on DISK, what was EMITTED.
 * The opener-level L1 / H8 / H9 cases live in `internal/SecureStoreRecoveryTest`; the changed shared rows are replayed
 * by `AuthMachineConformanceTest`. Lockstep with RN / web / iOS (same spec).
 */
class GuestLossTest {

    private val uA = user("aaaaaaaa-0000-4000-8000-0000000000e1", anonymous = true)
    private val uB = user("bbbbbbbb-0000-4000-8000-0000000000e2", anonymous = false, email = "b@x.io")
    private fun tokA(exp: Long = 1_760_000_900L) = jwt(uA.id, "sid-A", anonymous = true, exp = exp)
    private fun tokB() = jwt(uB.id, "sid-B", anonymous = false)
    private val far = 2_000_000_000_000L
    private val refreshPath = "/auth-service/token/refresh"
    private val ORIGIN = "https://api.sendoracloud.com"
    private val OTHER = "https://api-dev.sendoracloud.com"

    private fun guestRig(store: RecordingStore = RecordingStore(), origin: String? = ORIGIN, backup: FakeGuestBackup? = null, refresh: String = "rA"): Rig {
        store.seedLegacySession(uA, tokA(), refresh, far)
        return Rig(store = store, origin = origin, backup = backup).also { it.store.writes.clear(); it.transport.requests.clear() }
    }

    private fun qrec(userId: String, refresh: String, at: Long = 5L, accessToken: String? = null, origin: String? = null): String =
        JSONObject().put("v", 1).put("userId", userId).put("sid", "sid-$userId").put("refreshToken", refresh).put("quarantinedAt", at).put("project", PROJECT_A)
            .also { o -> accessToken?.let { o.put("accessToken", it) }; origin?.let { o.put("origin", it) } }.toString()

    private fun Result<*>.code(): String? = (exceptionOrNull() as? SendoraCloudAuthError)?.code
    private fun q(store: RecordingStore, i: Int): JSONObject? = (store.secure[AuthKeys.QUARANTINE_SLOT_KEYS[i]] as? String)?.let { JSONObject(it) }

    // ═══ G1 — never throw a guest's token away on a server verdict ═══════════════════════════════════════════════

    @Test
    fun `G1 - the current guest is dropped ONLY on a confirmed deleted - every other verdict quarantines it first`() = runBlocking {
        for (reason in listOf("reuse", "revoked", "expired", "evicted", "unknown", null)) {
            val rig = guestRig()
            rig.transport.enqueue(refreshPath, deadRefresh(reason))
            assertNull(rig.auth.getAccessToken(forceRefresh = true))
            assertEquals("$reason", AuthStatus.SIGNED_OUT, rig.auth.status())
            assertEquals("$reason", listOf("guest_quarantined", "signed_out"), rig.eventNames)
            assertEquals("rA", q(rig.store, 0)!!.getString("refreshToken")); assertEquals(uA.id, q(rig.store, 0)!!.getString("userId"))
            assertEquals(ORIGIN, q(rig.store, 0)!!.getString("origin"))
        }
        val deleted = guestRig()
        deleted.transport.enqueue(refreshPath, deadRefresh("deleted"))
        deleted.auth.getAccessToken(forceRefresh = true)
        assertEquals(listOf("signed_out"), deleted.eventNames); assertNull(q(deleted.store, 0))
    }

    @Test
    fun `G1 - a full quarantine is never overwritten - the session is kept, and quarantined once a slot frees`() = runBlocking {
        val store = RecordingStore()
        for (i in 0 until 3) store.secure[AuthKeys.QUARANTINE_SLOT_KEYS[i]] = qrec("q$i", "rq$i", at = i.toLong())
        val rig = guestRig(store)
        rig.transport.enqueue(refreshPath, deadRefresh("revoked"))
        rig.auth.getAccessToken(forceRefresh = true)
        assertEquals("KEPT, never cleared without a handle", AuthStatus.ANONYMOUS, rig.auth.status())
        assertEquals(listOf("q0", "q1", "q2"), (0 until 3).map { q(store, it)!!.getString("userId") })
        rig.transport.enqueue("/auth-service/guest/discard", okEnvelope())
        assertTrue(rig.auth.discardQuarantinedGuest("q0").isSuccess)
        rig.now += 31_000L // past the T6 back-off
        rig.transport.enqueue(refreshPath, deadRefresh("revoked"))
        rig.auth.getAccessToken(forceRefresh = true)
        assertEquals(AuthStatus.SIGNED_OUT, rig.auth.status())
        assertEquals("rA", q(store, 0)!!.getString("refreshToken"))
    }

    @Test
    fun `G1 - an owner the SDK cannot determine is treated as a guest - quarantined as unknown-occupant - a readable identified claim clears`() = runBlocking {
        val store = RecordingStore(); store.secure[AuthKeys.REFRESH] = "rL"; store.secure[AuthKeys.USER] = "{not json"
        val rig = Rig(store = store, origin = ORIGIN)
        assertEquals(AuthStatus.UNKNOWN, rig.auth.status())
        rig.transport.enqueue(refreshPath, deadRefresh("revoked"))
        rig.transport.enqueue("/auth-service/anonymous", sessionEnvelope(user("fresh", true), jwt("fresh", "s"), "rF"))
        rig.auth.ensureSession()
        assertEquals("rL", q(store, 0)!!.getString("refreshToken"))
        assertEquals(unknownOccupant("rL"), q(store, 0)!!.getString("userId"))
        assertEquals(unknownOccupant("rL"), (rig.events.first { it is AuthStateChange.GuestQuarantined } as AuthStateChange.GuestQuarantined).userId)
        // A LIMBO record whose access token READABLY says identified: cleared, nothing quarantined.
        val s2 = RecordingStore(); s2.secure[AuthKeys.REFRESH] = "rI"; s2.secure[AuthKeys.ACCESS] = tokB(); s2.secure[AuthKeys.USER] = "{not json"
        val r2 = Rig(store = s2)
        r2.transport.enqueue(refreshPath, deadRefresh("revoked"))
        r2.transport.enqueue("/auth-service/anonymous", sessionEnvelope(user("fresh", true), jwt("fresh", "s"), "rF"))
        r2.auth.ensureSession()
        assertNull(q(s2, 0))
    }

    @Test
    fun `G1 - auto-restore of a held guest answered revoked quarantines it, then mints in the same call`() = runBlocking {
        val store = RecordingStore(); store.seedHeld(0, heldSlotJson("g1", "rG1", heldAt = 10))
        val rig = Rig(store = store, origin = ORIGIN)
        rig.transport.enqueue(refreshPath, deadRefresh("revoked"))
        rig.transport.enqueue("/auth-service/anonymous", sessionEnvelope(user("fresh", true), jwt("fresh", "s"), "rF"))
        assertEquals("fresh", rig.auth.ensureSession().getOrThrow().id)
        assertEquals("rG1", q(store, 0)!!.getString("refreshToken"))
        assertEquals(listOf("guest_released", "guest_quarantined", "signed_in"), rig.eventNames)
        assertEquals(GuestReleasedReason.QUARANTINED, (rig.events[0] as AuthStateChange.GuestReleased).reason)
        // With the quarantine FULL the held guest is kept with autoRestore:false — and the next ensureSession() never
        // presents it again (no RESTORE_FAILED loop on it).
        val s2 = RecordingStore(); s2.seedHeld(0, heldSlotJson("g1", "rG1", heldAt = 10))
        for (i in 0 until 3) s2.secure[AuthKeys.QUARANTINE_SLOT_KEYS[i]] = qrec("q$i", "rq$i", at = i.toLong())
        val r2 = Rig(store = s2, origin = ORIGIN)
        r2.transport.enqueue(refreshPath, deadRefresh("revoked"))
        r2.transport.on("/auth-service/anonymous") { sessionEnvelope(user("fresh", true), jwt("fresh", "s"), "rF") }
        assertEquals("fresh", r2.auth.ensureSession().getOrThrow().id)
        assertFalse(s2.heldJson(0)!!.getBoolean("autoRestore")); assertEquals("rG1", s2.heldJson(0)!!.getString("refreshToken"))
        r2.auth.signOut(); r2.auth.ensureSession()
        assertEquals("presented exactly once", 1, r2.transport.count(refreshPath))
    }

    // ═══ G2 — accessTokenHint on every refresh ═══════════════════════════════════════════════════════════════════

    @Test
    fun `G2 - a hold stores the guest's access token and every slot rotation refreshes it - no access token, no hint`() = runBlocking {
        val rig = guestRig()
        rig.transport.enqueue("/auth-service/login", sessionEnvelope(uB, tokB(), "rB"))
        rig.auth.signIn("b@x.io", "pw").getOrThrow()
        val held = rig.store.heldJson(0)!!
        assertEquals(tokA(), held.getString("accessToken")); assertEquals(ORIGIN, held.getString("origin"))
        // A held restore whose install does not reach the disk keeps the ROTATED slot (T7) — with the NEW access token.
        val s2 = RecordingStore(); s2.seedHeld(0, heldSlotJson("g1", "rG1", heldAt = 10, accessToken = "at-old"))
        val r2 = Rig(store = s2, origin = ORIGIN)
        val atNew = jwt("g1", "sid-g1", exp = 1_760_000_950L)
        r2.transport.enqueue(refreshPath, refreshEnvelope(user("g1", true), atNew, "rG1-rot"))
        s2.durable = { k -> k != AuthKeys.SESSION }
        r2.auth.restoreHeldGuest("g1")
        assertEquals("at-old", r2.transport.sent(refreshPath).single().body!!["accessTokenHint"])
        assertEquals("rG1-rot", s2.heldJson(0)!!.getString("refreshToken")); assertEquals(atNew, s2.heldJson(0)!!.getString("accessToken"))
        // No access token known (LIMBO, no access key) → no hint key at all.
        val s3 = RecordingStore(); s3.secure[AuthKeys.REFRESH] = "rL"
        val r3 = Rig(store = s3)
        r3.transport.enqueue(refreshPath, refreshEnvelope(uA, tokA(), "rL2"))
        r3.auth.getAccessToken()
        assertFalse(r3.transport.sent(refreshPath).single().body!!.containsKey("accessTokenHint"))
        // A token past the route's 8 KB bound is not sent.
        val s4 = RecordingStore(); s4.seedLegacySession(uA, "x".repeat(8193), "rBig", far)
        val r4 = Rig(store = s4)
        r4.transport.enqueue(refreshPath, refreshEnvelope(uA, tokA(), "rBig2"))
        r4.auth.getAccessToken(forceRefresh = true)
        assertFalse(r4.transport.sent(refreshPath).single().body!!.containsKey("accessTokenHint"))
    }

    // ═══ G3 — origin binding ═════════════════════════════════════════════════════════════════════════════════════

    @Test
    fun `G3 - a slot of another API origin is never presented, never auto-restored, never released, never listed`() = runBlocking {
        val store = RecordingStore(); store.seedHeld(0, heldSlotJson("g-other", "rGo", heldAt = 10, origin = OTHER))
        store.secure[AuthKeys.QUARANTINE_SLOT_KEYS[0]] = qrec("q-other", "rQo", origin = OTHER)
        val rig = Rig(store = store, origin = ORIGIN)
        assertTrue(rig.auth.getHeldGuests().isEmpty()); assertTrue(rig.auth.getQuarantinedGuests().isEmpty())
        assertEquals("HELD_GUEST_NOT_FOUND", rig.auth.restoreHeldGuest("g-other").code())
        assertEquals("QUARANTINED_GUEST_NOT_FOUND", rig.auth.discardQuarantinedGuest("q-other").code())
        rig.transport.enqueue("/auth-service/anonymous", sessionEnvelope(user("fresh", true), jwt("fresh", "s"), "rF"))
        assertEquals("ensureSession() mints instead of presenting it", "fresh", rig.auth.ensureSession().getOrThrow().id)
        assertEquals("nothing presented to this origin", 0, rig.transport.count(refreshPath) + rig.transport.count("/auth-service/guest/discard"))
        rig.auth.resetSession(includeHeldGuests = true)
        assertNotNull("never released", store.heldJson(0)); assertNotNull(q(store, 0))
        // The same bytes under the matching origin: listed and usable.
        assertEquals(listOf("g-other"), Rig(store = store, origin = OTHER).auth.getHeldGuests().map { it.userId })
        // deleteAccount(alsoDiscardHeldGuests) never sends another origin's token.
        val s2 = RecordingStore(); s2.seedLegacySession(uB, tokB(), "rB", far); s2.seedHeld(0, heldSlotJson("g-other", "rGo", heldAt = 10, origin = OTHER))
        val r2 = Rig(store = s2, origin = ORIGIN)
        r2.transport.enqueue("/auth-service/me", okEnvelope(mapOf("status" to "purged")))
        val res = r2.auth.deleteAccount(alsoDiscardHeldGuests = true).getOrThrow()
        assertEquals(listOf("g-other"), res.heldGuestDiscardFailures); assertEquals(0, r2.transport.count("/auth-service/guest/discard"))
    }

    @Test
    fun `G3 + G4 - an origin-mismatched guest is held under ITS origin by discardWithheld, never revoked`() = runBlocking {
        val written = Rig(origin = OTHER)
        written.transport.enqueue("/auth-service/anonymous", sessionEnvelope(uA, tokA(), "rA"))
        written.auth.ensureSession().getOrThrow()
        val rig = Rig(store = written.store, origin = ORIGIN)
        assertEquals(AuthStatus.WITHHELD, rig.auth.status()); assertEquals("origin_mismatch", rig.auth.withheld()!!.reason)
        assertEquals(true, rig.auth.discardWithheld().getOrThrow())
        assertEquals(AuthStatus.SIGNED_OUT, rig.auth.status())
        val held = written.store.heldJson(0)!!
        assertEquals("rA", held.getString("refreshToken")); assertEquals(OTHER, held.getString("origin")); assertFalse(held.getBoolean("autoRestore"))
        assertEquals("never revoked, nothing sent to the wrong host", 0, rig.transport.requests.size)
        assertTrue("reserved here", rig.auth.getHeldGuests().isEmpty())
        // signOut() while WITHHELD with no free held slot: never throws, stays withheld, nothing sent.
        val s2 = RecordingStore()
        val w = Rig(origin = OTHER, store = s2)
        w.transport.enqueue("/auth-service/anonymous", sessionEnvelope(uA, tokA(), "rA"))
        w.auth.ensureSession().getOrThrow()
        for (i in 0 until 5) s2.seedHeld(i, heldSlotJson("h$i", "rh$i", heldAt = i.toLong()))
        val full = Rig(store = s2, origin = ORIGIN)
        full.auth.signOut()
        assertEquals(AuthStatus.WITHHELD, full.auth.status()); assertEquals(0, full.transport.requests.size)
    }

    // ═══ G5 — slots vs the current session ═══════════════════════════════════════════════════════════════════════

    @Test
    fun `G5 - every slot verb refuses the CURRENT user's slot, nothing sent, nothing removed`() = runBlocking {
        val store = RecordingStore()
        store.seedHeld(0, heldSlotJson(uA.id, "rA-old", heldAt = 5))
        store.secure[AuthKeys.QUARANTINE_SLOT_KEYS[0]] = qrec(uA.id, "rA-q")
        val rig = guestRig(store)
        assertTrue(rig.auth.getHeldGuests().isEmpty()); assertTrue(rig.auth.getQuarantinedGuests().isEmpty())
        assertEquals("SLOT_IS_CURRENT", rig.auth.restoreHeldGuest(uA.id).code())
        assertEquals("SLOT_IS_CURRENT", rig.auth.discardHeldGuest(uA.id).code())
        assertEquals("SLOT_IS_CURRENT", rig.auth.recoverQuarantinedGuest(uA.id).code())
        assertEquals("SLOT_IS_CURRENT", rig.auth.discardQuarantinedGuest(uA.id).code())
        assertEquals(SendoraCloudAuthErrorKind.CONFIG, (rig.auth.restoreHeldGuest(uA.id).exceptionOrNull() as SendoraCloudAuthError).kind)
        assertEquals(0, rig.transport.requests.size)
        assertNotNull(store.heldJson(0)); assertNotNull(q(store, 0)); assertEquals(AuthStatus.ANONYMOUS, rig.auth.status())
        // claim over an identified account whose own id sits in a held slot.
        val s2 = RecordingStore(); s2.seedLegacySession(uB, tokB(), "rB", far); s2.seedHeld(0, heldSlotJson(uB.id, "rB-old", heldAt = 5))
        val r2 = Rig(store = s2)
        assertEquals("SLOT_IS_CURRENT", r2.auth.claimHeldGuest(uB.id).code()); assertEquals(0, r2.transport.requests.size)
    }

    @Test
    fun `G5 - the same-handle coherence check runs at every confirmed install, not only at hydrate`() = runBlocking {
        val store = RecordingStore(); store.seedHeld(0, heldSlotJson("g1", "rG1", heldAt = 10))
        val rig = Rig(store = store, origin = ORIGIN)
        rig.transport.enqueue(refreshPath, refreshEnvelope(user("g1", true), jwt("g1", "sid-g1"), "rG1-rot"))
        store.durable = { k -> k != AuthKeys.SESSION }
        assertEquals("g1", rig.auth.restoreHeldGuest("g1").getOrThrow().id)
        assertEquals("T7: the install is pending, the slot (rotated in place) is kept", "rG1-rot", store.heldJson(0)!!.getString("refreshToken"))
        store.durable = { true }
        rig.cron.tick!!.invoke() // the pending commit lands
        assertNull("…and the slot duplicating the now-durable session is dropped at once", store.heldJson(0))
        assertEquals("rG1-rot", store.secure[AuthKeys.REFRESH])
    }

    // ═══ G6 / Android R5 — the mint key ══════════════════════════════════════════════════════════════════════════

    @Test
    fun `G6 - a mint key that cannot be confirmed aborts the mint - STORAGE_UNAVAILABLE, nothing sent`() = runBlocking {
        val rig = Rig(origin = ORIGIN)
        rig.store.durable = { k -> k != AuthKeys.MINT_KEY }
        val r = rig.auth.ensureSession()
        assertEquals("STORAGE_UNAVAILABLE", r.code()); assertTrue((r.exceptionOrNull() as SendoraCloudAuthError).retryable)
        assertEquals(0, rig.transport.count("/auth-service/anonymous"))
    }

    @Test
    fun `G6 + C3 - a minted guest is handed out only once on disk - else dropped, mint key kept, the retry replays it`() = runBlocking {
        // ⚠ Converted (s58.415, Batch C3 — Codex #4 / #7): the minted session used to be installed as a pending commit (in
        // memory, returned to the app) — a death past the mint key's 24 h then lost it. It is now DROPPED.
        val rig = Rig(origin = ORIGIN)
        rig.transport.on("/auth-service/anonymous") { sessionEnvelope(uA, tokA(), "rA") } // B10: the same key replays the same guest
        rig.store.durable = { k -> k != AuthKeys.SESSION }
        val r = rig.auth.ensureSession()
        assertEquals("STORAGE_UNAVAILABLE", r.code()); assertTrue((r.exceptionOrNull() as SendoraCloudAuthError).retryable)
        assertEquals("never installed", AuthStatus.SIGNED_OUT, rig.auth.status()); assertNull(rig.auth.currentUser)
        assertNull("the prefs mirror went back to what the disk holds", rig.store.secure[AuthKeys.REFRESH])
        assertTrue("never handed to the app", rig.events.none { it is AuthStateChange.SignedIn })
        assertEquals("nothing revoked (the retry replays this very guest)", 0, rig.transport.count("/auth-service/token/revoke"))
        val key = rig.store.plain[AuthKeys.MINT_KEY]
        assertNotNull("the mint key is KEPT", key)
        rig.store.durable = { true }
        assertEquals(uA.id, rig.auth.ensureSession().getOrThrow().id)
        assertEquals("the retry presented the SAME key", listOf(key, key), rig.transport.sent("/auth-service/anonymous").map { it.body!!["mintKey"] })
        assertNull("released once the minted session is on disk", rig.store.plain[AuthKeys.MINT_KEY])
        // forceNew over a current guest: the hold made for the undurable mint is undone; the guest stays current.
        val g = guestRig()
        g.transport.on("/auth-service/anonymous") { sessionEnvelope(user("m2", true), jwt("m2", "s"), "rM2") }
        g.store.durable = { k -> k != AuthKeys.SESSION }
        assertEquals("STORAGE_UNAVAILABLE", g.auth.signInAnonymously(forceNew = true).code())
        assertEquals(uA.id, g.auth.currentUser?.id); assertEquals("rA", g.store.secure[AuthKeys.REFRESH]); assertNull(g.store.heldJson(0))
    }

    // ═══ Batch C (Codex review) ══════════════════════════════════════════════════════════════════════════════════

    @Test
    fun `C1 - a slot rotation that never reached the disk is confirmed before the slot is presented again - ONE refresh`() = runBlocking {
        val store = RecordingStore(); store.seedHeld(0, heldSlotJson("g1", "rG1", heldAt = 10))
        val rig = Rig(store = store, origin = ORIGIN)
        rig.transport.on(refreshPath) { req -> refreshEnvelope(user("g1", true), jwt("g1", "sid-g1"), "${req.body!!["refreshToken"]}-rot") }
        store.durable = { k -> k != AuthKeys.HELD_SLOT_KEYS[0] }
        assertTrue(rig.auth.restoreHeldGuest("g1").exceptionOrNull() is SendoraCloudAuthError.RestoreFailed)
        val r = rig.auth.restoreHeldGuest("g1") // same fault
        assertEquals("STORAGE_UNAVAILABLE", r.code())
        assertEquals("R2 is never presented while it is not durable (R2 → R3 would strand R1)", 1, rig.transport.count(refreshPath))
        // Durable again: the pending R2 is written, confirmed, and THEN presented.
        store.durable = { true }
        assertEquals("g1", rig.auth.restoreHeldGuest("g1").getOrThrow().id)
        assertEquals(listOf("rG1", "rG1-rot"), rig.transport.sent(refreshPath).map { it.body!!["refreshToken"] })
        // The same for a quarantined guest being recovered.
        val qs = RecordingStore(); qs.secure[AuthKeys.QUARANTINE_SLOT_KEYS[0]] = qrec("qg", "rQ1")
        val q = Rig(store = qs, origin = ORIGIN)
        q.transport.on(refreshPath) { req -> refreshEnvelope(user("qg", true), jwt("qg", "sid-qg"), "${req.body!!["refreshToken"]}-rot") }
        qs.durable = { k -> k != AuthKeys.QUARANTINE_SLOT_KEYS[0] }
        assertEquals("STORAGE_UNAVAILABLE", q.auth.recoverQuarantinedGuest("qg").code())
        assertEquals("STORAGE_UNAVAILABLE", q.auth.recoverQuarantinedGuest("qg").code())
        assertEquals(1, q.transport.count(refreshPath))
    }

    @Test
    fun `C2 - Codex probe - a 10 s read outage on an unlocked device never mints over the stored guest`() = runBlocking {
        val store = RecordingStore(); store.seedLegacySession(uA, tokA(), "rA", far)
        store.secure[AuthKeys.SESSION] = AuthCodecs.sessionToJson(AuthRecord(uA, tokA(), "rA", far), emptyList())
        store.readErrors += AuthKeys.SLOT_KEYS
        val rig = Rig(store = store, origin = ORIGIN)
        rig.transport.on("/auth-service/anonymous") { store.readErrors.clear(); sessionEnvelope(user("new", true), jwt("new", "s"), "rNEW") }
        val t0 = rig.now
        val r = rig.auth.ensureSession()
        assertTrue("it waited the window", rig.now - t0 >= 10_000L)
        assertEquals("STORAGE_UNAVAILABLE", r.code())
        assertEquals("nothing minted while the bytes are unreadable", 0, rig.transport.count("/auth-service/anonymous"))
        assertEquals("rA", store.secure[AuthKeys.REFRESH])
        // Storage heals: the next verb re-reads, and guest A is the session — never overwritten, nothing minted.
        store.readErrors.clear()
        assertEquals(uA.id, rig.auth.ensureSession().getOrThrow().id)
        assertEquals(0, rig.transport.count("/auth-service/anonymous")); assertEquals("rA", store.secure[AuthKeys.REFRESH])
        // An explicit sign-out authorises replacing a session that stayed unreadable.
        val s2 = RecordingStore(); s2.seedLegacySession(uA, tokA(), "rA", far); s2.readErrors += AuthKeys.SLOT_KEYS
        val r2 = Rig(store = s2, origin = ORIGIN)
        r2.transport.on("/auth-service/anonymous") { sessionEnvelope(user("new", true), jwt("new", "s"), "rNEW") }
        assertEquals("STORAGE_UNAVAILABLE", r2.auth.ensureSession().code())
        r2.auth.signOut()
        assertEquals("new", r2.auth.ensureSession().getOrThrow().id)
    }

    // ═══ G7 — a record the frozen keys lack is never deleted by hydrate ═════════════════════════════════════════

    @Test
    fun `G7 - a leftover record carrying a guest's token is quarantined, never deleted`() {
        val store = RecordingStore()
        store.secure[AuthKeys.SESSION] = AuthCodecs.sessionToJson(AuthRecord(uA, tokA(), "rRec", far), emptyList())
        val rig = Rig(store = store, origin = ORIGIN)
        assertEquals("never installed (a downgrade sign-out must stay signed out)", AuthStatus.SIGNED_OUT, rig.auth.status())
        assertEquals("rRec", q(store, 0)!!.getString("refreshToken")); assertEquals(uA.id, q(store, 0)!!.getString("userId"))
        assertNull("dropped only once it is quarantined", store.secure[AuthKeys.SESSION])
        // An IDENTIFIED leftover is dropped (the account has its credential); nothing quarantined.
        val s2 = RecordingStore(); s2.secure[AuthKeys.SESSION] = AuthCodecs.sessionToJson(AuthRecord(uB, tokB(), "rRecB", far), emptyList())
        Rig(store = s2); assertNull(s2.secure[AuthKeys.SESSION]); assertNull(q(s2, 0))
        // An older generation of the frozen session's OWN user is no other guest: dropped, not quarantined.
        val s3 = RecordingStore(); s3.seedLegacySession(uA, tokA(), "rA2", far)
        s3.secure[AuthKeys.SESSION] = AuthCodecs.sessionToJson(AuthRecord(uA, tokA(), "rA1", far), emptyList())
        val r3 = Rig(store = s3); assertEquals(AuthStatus.ANONYMOUS, r3.auth.status()); assertNull(q(s3, 0))
        // No free quarantine slot: the record's bytes are KEPT (even through the stale-blob clear).
        val s4 = RecordingStore()
        for (i in 0 until 3) s4.secure[AuthKeys.QUARANTINE_SLOT_KEYS[i]] = qrec("q$i", "rq$i", at = i.toLong())
        s4.secure[AuthKeys.USER] = userJson(uA)
        val rec = AuthCodecs.sessionToJson(AuthRecord(uA, tokA(), "rRec", far), emptyList())
        s4.secure[AuthKeys.SESSION] = rec
        Rig(store = s4)
        assertEquals(rec, s4.secure[AuthKeys.SESSION])
    }

    // ═══ G8 — restore / recover await an in-flight refresh of the current session ═══════════════════════════════

    @Test
    fun `G8 - a restore that reaches its commit while the current guest's refresh is in flight holds the ROTATED token`() = runBlocking {
        val store = RecordingStore(); store.seedHeld(0, heldSlotJson("g1", "rG1", heldAt = 10))
        val rig = guestRig(store)
        val restoreGate = Gate()
        val currentGate = Gate()
        val tokA2 = tokA(exp = 1_760_000_990L)
        rig.transport.on(refreshPath) { req ->
            when (req.body!!["refreshToken"]) {
                "rG1" -> { restoreGate.await(); refreshEnvelope(user("g1", true), jwt("g1", "sid-g1"), "rG1-rot") }
                "rA" -> { currentGate.await(); refreshEnvelope(uA, tokA2, "rA-rot") }
                else -> null
            }
        }
        val restore = CoroutineScope(Dispatchers.Default).async { rig.auth.restoreHeldGuest("g1") }
        withTimeout(5_000) { restoreGate.opened.await() }
        val refresh = CoroutineScope(Dispatchers.Default).async { rig.auth.getAccessToken(forceRefresh = true) }
        withTimeout(5_000) { currentGate.opened.await() }
        restoreGate.release()
        delay(200) // the restore reaches its commit and must WAIT for the in-flight refresh
        currentGate.release()
        assertEquals("g1", withTimeout(5_000) { restore.await() }.getOrThrow().id)
        withTimeout(5_000) { refresh.await() }
        val heldA = (0 until 5).mapNotNull { store.heldJson(it) }.single { it.getString("userId") == uA.id }
        assertEquals("the held guest is the LIVE successor, never the spent token", "rA-rot", heldA.getString("refreshToken"))
        assertEquals("rG1-rot", store.secure[AuthKeys.REFRESH])
    }

    // ═══ Android L2 — cancellation mid-refresh ═══════════════════════════════════════════════════════════════════

    @Test
    fun `L2 - a caller cancelled after the server rotated never loses the rotated pair`() = runBlocking {
        val rig = guestRig()
        val gate = Gate()
        val tokA2 = tokA(exp = 1_760_000_990L)
        rig.transport.on(refreshPath) { gate.await(); refreshEnvelope(uA, tokA2, "rA-rot") }
        val caller = CoroutineScope(Dispatchers.Default).launch { rig.auth.getAccessToken(forceRefresh = true) }
        withTimeout(5_000) { gate.opened.await() } // the request is in flight (the server is rotating)
        caller.cancel() // the screen closed: viewModelScope / lifecycleScope cancelled
        gate.release()
        withTimeout(5_000) { caller.join() }
        assertTrue(caller.isCancelled)
        assertEquals("the rotated pair landed", "rA-rot", rig.store.secure[AuthKeys.REFRESH])
        assertEquals("rA-rot", rig.auth.getRefreshToken())
        assertNull("the marker went with the confirmed write", rig.store.plain[AuthKeys.REFRESH_INFLIGHT])
    }

    @Test
    fun `L2 - a restore or recovery cancelled after the server rotated keeps the rotated token in its slot`() = runBlocking {
        val store = RecordingStore(); store.seedHeld(0, heldSlotJson("g1", "rG1", heldAt = 10))
        store.secure[AuthKeys.QUARANTINE_SLOT_KEYS[0]] = qrec("qg", "rQ1")
        val rig = Rig(store = store, origin = ORIGIN)
        val gate = Gate()
        rig.transport.on(refreshPath) { req ->
            gate.await()
            val sent = req.body!!["refreshToken"] as String
            val who = if (sent == "rG1") "g1" else "qg"
            refreshEnvelope(user(who, true), jwt(who, "sid-$who"), "$sent-rot")
        }
        val restore = CoroutineScope(Dispatchers.Default).launch { rig.auth.restoreHeldGuest("g1") }
        withTimeout(5_000) { gate.opened.await() }
        restore.cancel(); gate.release(); withTimeout(5_000) { restore.join() }
        // The rotation landed — in the slot, or installed (the restore may run to completion before it next suspends);
        // the SPENT token is nowhere on the device.
        fun onDevice(t: String) = store.secure.values.any { v -> v == t || (v as? String)?.contains("\"$t\"") == true }
        assertTrue("rG1-rot on disk", onDevice("rG1-rot")); assertFalse("the spent rG1 is gone", onDevice("rG1"))
        val gate2 = Gate()
        rig.transport.on(refreshPath) { req -> gate2.await(); refreshEnvelope(user("qg", true), jwt("qg", "sid-qg"), "${req.body!!["refreshToken"]}-rot") }
        val recover = CoroutineScope(Dispatchers.Default).launch { rig.auth.recoverQuarantinedGuest("qg") }
        withTimeout(5_000) { gate2.opened.await() }
        recover.cancel(); gate2.release(); withTimeout(5_000) { recover.join() }
        assertTrue("rQ1-rot on disk", onDevice("rQ1-rot")); assertFalse("the spent rQ1 is gone", onDevice("rQ1"))
    }

    @Test
    fun `L2 - the tick refreshes at once when the current token's outcome is unknown and no retry is armed`() = runBlocking {
        val rig = guestRig()
        rig.transport.on(refreshPath) { null } // every answer lost
        rig.auth.getAccessToken(forceRefresh = true)
        rig.scheduler.advance(10 * 60_000L) // the whole grace schedule runs out
        val sent = rig.transport.count(refreshPath)
        assertEquals("first attempt + the four grace retries", 5, sent)
        rig.cron.tick!!.invoke()
        assertEquals("the tick does not wait for the access token's anticipation threshold", sent + 1, rig.transport.count(refreshPath))
        assertEquals("rA", rig.transport.sent(refreshPath).last().body!!["refreshToken"])
    }

    // ═══ Android H9 — a failed secure OPEN is storage unavailable ════════════════════════════════════════════════

    @Test
    fun `H9 - a secure store that failed to open is UNKNOWN - nothing written, the marker kept - and recovers on re-open`() = runBlocking {
        val store = RecordingStore(isSecureAvailable = false)
        store.seedLegacySession(uA, tokA(), "rA", far)
        store.plain[AuthKeys.REFRESH_INFLIGHT] = """{"v":1,"sid":"sid-A","startedAt":1}"""
        val before = store.snapshot()
        val rig = Rig(store = store)
        assertEquals("never SIGNED_OUT", AuthStatus.UNKNOWN, rig.auth.status())
        val replay = mutableListOf<AuthStateChange>(); rig.auth.onAuthStateChanged { replay += it }
        assertTrue((replay.first() as AuthStateChange.Initial).storageUnavailable)
        assertEquals("nothing written, the marker kept", before, store.snapshot()); assertEquals(emptyList<StoreWrite>(), store.writes)
        assertTrue("a session verb fails at once, typed", rig.auth.ensureSession().exceptionOrNull() is SendoraCloudAuthError.SecureStorageUnavailable)
        assertEquals(0, rig.transport.requests.size)
        store.secureOpen = true
        assertTrue(rig.auth.recoverStorage())
        assertEquals(AuthStatus.ANONYMOUS, rig.auth.status()); assertEquals(uA.id, rig.auth.currentUser?.id)
        assertEquals("the kept marker schedules the immediate refresh", 1, rig.scheduler.pending)
    }

    // ═══ Android L1 — guests of a store that was set aside ══════════════════════════════════════════════════════

    @Test
    fun `L1 - an aside store that opens later hands its guests to free slots - the guest is then auto-restored`() = runBlocking {
        val store = RecordingStore()
        store.recovered += RecoveredSecureStore("sendora_sdk_secure_v2.unreadable-1", mapOf(
            AuthKeys.SESSION to AuthCodecs.sessionToJson(AuthRecord(uA, tokA(), "rAside", far), emptyList()),
            AuthKeys.HELD_SLOT_KEYS[0] to heldSlotJson("hg", "rHg", heldAt = 3),
            AuthKeys.QUARANTINE_SLOT_KEYS[0] to qrec("qg", "rQg"),
        ))
        store.recovered += RecoveredSecureStore("sendora_sdk_secure_v2.unreadable-2", mapOf(
            AuthKeys.SESSION to AuthCodecs.sessionToJson(AuthRecord(uB, tokB(), "rIdentified", far), emptyList()),
        ))
        val rig = Rig(store = store, origin = ORIGIN)
        assertEquals(listOf(uA.id, "hg"), rig.auth.getHeldGuests().map { it.userId })
        assertEquals(listOf("qg"), rig.auth.getQuarantinedGuests().map { it.userId })
        assertTrue("an identified account is not a guest — never held", store.secure.values.none { "rIdentified" in it.toString() })
        assertEquals(listOf("sendora_sdk_secure_v2.unreadable-1", "sendora_sdk_secure_v2.unreadable-2"), store.imported)
        rig.transport.enqueue(refreshPath, refreshEnvelope(uA, tokA(), "rAside-rot"))
        assertEquals("the recovered guest comes back (refresh first)", uA.id, rig.auth.ensureSession().getOrThrow().id)
        assertEquals("rAside", rig.transport.sent(refreshPath).single().body!!["refreshToken"])
        // No free slot for every guest → NOT marked imported (offered again next launch); duplicates are skipped by token.
        val s2 = RecordingStore()
        for (i in 0 until 5) s2.seedHeld(i, heldSlotJson("h$i", "rh$i", heldAt = i.toLong()))
        for (i in 0 until 3) s2.secure[AuthKeys.QUARANTINE_SLOT_KEYS[i]] = qrec("q$i", "rq$i", at = i.toLong())
        s2.recovered += RecoveredSecureStore("aside-3", mapOf(AuthKeys.SESSION to AuthCodecs.sessionToJson(AuthRecord(uA, tokA(), "rAside", far), emptyList())))
        Rig(store = s2)
        assertTrue(s2.imported.isEmpty())
    }

    // ═══ Android L4 — one machine per process, main process only ═════════════════════════════════════════════════

    @Test
    fun `L4 - init is idempotent and runs in the main process only`() {
        assertEquals(InitGuard.Decision.INIT, InitGuard.decide(false, "com.app", "com.app"))
        assertEquals(InitGuard.Decision.ALREADY_CONFIGURED, InitGuard.decide(true, "com.app", "com.app"))
        assertEquals(InitGuard.Decision.NOT_MAIN_PROCESS, InitGuard.decide(false, "com.app", "com.app:remote"))
        assertEquals("an unknown process is treated as main (never disabled on a guess)", InitGuard.Decision.INIT, InitGuard.decide(false, "com.app", null))
        assertEquals("android:process on <application> is honoured", InitGuard.Decision.INIT, InitGuard.decide(false, "com.app:main", "com.app:main"))
    }

    // ═══ D3 — Google Block Store ═════════════════════════════════════════════════════════════════════════════════

    private fun backupCurrent(userId: String, refresh: String, access: String?, origin: String? = ORIGIN) = JSONObject().apply {
        put("v", 1); put("userId", userId); put("refreshToken", refresh); access?.let { put("accessToken", it) }
        put("sid", "sid-$userId"); put("project", PROJECT_A); origin?.let { put("origin", it) }; put("savedAt", 1L)
    }

    @Test
    fun `D3 - a guest is backed up after the mint and after every rotation - an identified account never is`() = runBlocking {
        val b = FakeGuestBackup()
        val rig = Rig(origin = ORIGIN, backup = b)
        rig.transport.enqueue("/auth-service/anonymous", sessionEnvelope(uA, tokA(), "rM"))
        rig.auth.ensureSession().getOrThrow()
        rig.scheduler.runDue()
        val cur = b.json(AuthKeys.BACKUP_CURRENT_KEY)!!
        assertEquals("rM", cur.getString("refreshToken")); assertEquals(uA.id, cur.getString("userId"))
        assertEquals(tokA(), cur.getString("accessToken")); assertEquals(ORIGIN, cur.getString("origin"))
        rig.transport.enqueue(refreshPath, refreshEnvelope(uA, tokA(exp = 1_760_000_990L), "rM2"))
        rig.auth.getAccessToken(forceRefresh = true); rig.scheduler.runDue()
        assertEquals("rM2", b.json(AuthKeys.BACKUP_CURRENT_KEY)!!.getString("refreshToken"))
        // A sign-in replaces the guest: it is HELD — and backed up as held; the identified account is never backed up.
        rig.transport.enqueue("/auth-service/login", sessionEnvelope(uB, tokB(), "rB"))
        rig.auth.signIn("b@x.io", "pw").getOrThrow(); rig.scheduler.runDue()
        assertNull(b.json(AuthKeys.BACKUP_CURRENT_KEY))
        val slots = b.json(AuthKeys.BACKUP_SLOTS_KEY)!!
        assertEquals("rM2", slots.getJSONArray("held").getJSONObject(0).getString("refreshToken"))
        assertTrue(b.entries.values.none { "rB" == JSONObject(String(it)).optString("refreshToken") })
    }

    @Test
    fun `D3 - a fresh install restores the backed-up guest before any mint - refresh first - with its held and quarantined guests`() = runBlocking {
        val b = FakeGuestBackup()
        b.seed(AuthKeys.BACKUP_CURRENT_KEY, backupCurrent("g-backup", "rB1", "at-b"))
        b.seed(AuthKeys.BACKUP_SLOTS_KEY, JSONObject().put("v", 1)
            .put("held", JSONArray().put(JSONObject(heldSlotJson("h1", "rH1", heldAt = 3))))
            .put("quarantine", JSONArray().put(JSONObject(qrec("q1", "rQ1")))))
        val rig = Rig(origin = ORIGIN, backup = b)
        rig.transport.on(refreshPath) { req -> if (req.body!!["refreshToken"] == "rB1") refreshEnvelope(user("g-backup", true), jwt("g-backup", "sid-g-backup"), "rB2") else null }
        assertEquals("g-backup", rig.auth.ensureSession().getOrThrow().id)
        assertEquals("no fresh guest minted", 0, rig.transport.count("/auth-service/anonymous"))
        assertEquals("at-b", rig.transport.sent(refreshPath).single().body!!["accessTokenHint"])
        assertEquals(listOf("signed_in", "guest_released"), rig.eventNames)
        assertEquals(AuthSignedInCause.RESTORE, (rig.events[0] as AuthStateChange.SignedIn).cause)
        assertEquals(listOf("h1"), rig.auth.getHeldGuests().map { it.userId }); assertEquals(listOf("q1"), rig.auth.getQuarantinedGuests().map { it.userId })
        rig.scheduler.runDue()
        assertEquals("the backup follows the rotation", "rB2", b.json(AuthKeys.BACKUP_CURRENT_KEY)!!.getString("refreshToken"))
    }

    @Test
    fun `D3 - a cloned token answered reuse is quarantined, never destroyed, then a fresh guest is minted`() = runBlocking {
        val b = FakeGuestBackup()
        b.seed(AuthKeys.BACKUP_CURRENT_KEY, backupCurrent("g-backup", "rB1", "at-b"))
        val rig = Rig(origin = ORIGIN, backup = b)
        rig.transport.enqueue(refreshPath, deadRefresh("reuse"))
        rig.transport.enqueue("/auth-service/anonymous", sessionEnvelope(uA, tokA(), "rFresh"))
        assertEquals(uA.id, rig.auth.ensureSession().getOrThrow().id)
        assertEquals("rB1", q(rig.store, 0)!!.getString("refreshToken")); assertEquals("g-backup", q(rig.store, 0)!!.getString("userId"))
        rig.scheduler.runDue()
        assertEquals("…and it stays in the backup (as quarantined)", "rB1", b.json(AuthKeys.BACKUP_SLOTS_KEY)!!.getJSONArray("quarantine").getJSONObject(0).getString("refreshToken"))
        // A backed-up guest of ANOTHER API origin is imported reserved — never presented here.
        val b2 = FakeGuestBackup(); b2.seed(AuthKeys.BACKUP_CURRENT_KEY, backupCurrent("g-other", "rO1", null, origin = OTHER))
        val r2 = Rig(origin = ORIGIN, backup = b2)
        r2.transport.enqueue("/auth-service/anonymous", sessionEnvelope(uA, tokA(), "rFresh"))
        r2.auth.ensureSession().getOrThrow()
        assertEquals(0, r2.transport.count(refreshPath)); assertEquals(OTHER, r2.store.heldJson(0)!!.getString("origin"))
    }

    @Test
    fun `D3 - an explicit signOut removes the backed-up guest - a later fresh hydrate never resurrects it`() = runBlocking {
        val b = FakeGuestBackup()
        val rig = Rig(origin = ORIGIN, backup = b)
        rig.transport.enqueue("/auth-service/anonymous", sessionEnvelope(uA, tokA(), "rM"))
        rig.auth.ensureSession().getOrThrow(); rig.scheduler.runDue()
        assertNotNull(b.json(AuthKeys.BACKUP_CURRENT_KEY))
        rig.auth.signOut(); rig.scheduler.runDue()
        assertNull("removed", b.json(AuthKeys.BACKUP_CURRENT_KEY)); assertNull("confirmed → the flag is gone", rig.store.plain[AuthKeys.BACKUP_CLEAR_PENDING])
        // The removal FAILED (no Play services right then): the flag stays, and the next launch never restores that guest.
        val b2 = FakeGuestBackup()
        val r2 = Rig(origin = ORIGIN, backup = b2)
        r2.transport.enqueue("/auth-service/anonymous", sessionEnvelope(uA, tokA(), "rM"))
        r2.auth.ensureSession().getOrThrow(); r2.scheduler.runDue()
        b2.failWrites = true
        r2.auth.signOut(); r2.scheduler.runDue()
        assertNotNull(b2.json(AuthKeys.BACKUP_CURRENT_KEY)); assertNotNull(r2.store.plain[AuthKeys.BACKUP_CLEAR_PENDING])
        b2.failWrites = false
        val next = Rig(store = r2.store, origin = ORIGIN, backup = b2)
        next.transport.enqueue("/auth-service/anonymous", sessionEnvelope(user("fresh", true), jwt("fresh", "s"), "rF"))
        assertEquals("fresh", next.auth.ensureSession().getOrThrow().id)
        assertEquals("the signed-out guest was never presented", 0, next.transport.count(refreshPath))
        next.scheduler.runDue()
        assertEquals("rF", b2.json(AuthKeys.BACKUP_CURRENT_KEY)!!.getString("refreshToken"))
        assertNull(next.store.plain[AuthKeys.BACKUP_CLEAR_PENDING])
    }

    @Test
    fun `D3 - a Block Store failure never blocks auth - and an unread backup is never overwritten`() = runBlocking {
        val b = FakeGuestBackup()
        b.seed(AuthKeys.BACKUP_CURRENT_KEY, backupCurrent("g-backup", "rB1", "at-b"))
        b.failReads = true; b.failWrites = true
        val rig = Rig(origin = ORIGIN, backup = b)
        rig.transport.enqueue("/auth-service/anonymous", sessionEnvelope(uA, tokA(), "rM"))
        assertEquals("the mint goes ahead", uA.id, rig.auth.ensureSession().getOrThrow().id)
        rig.transport.enqueue(refreshPath, refreshEnvelope(uA, tokA(exp = 1_760_000_990L), "rM2"))
        assertNotNull(rig.auth.getAccessToken(forceRefresh = true))
        b.failWrites = false
        rig.scheduler.runDue()
        assertEquals("never overwritten before it was read", "rB1", b.json(AuthKeys.BACKUP_CURRENT_KEY)!!.getString("refreshToken"))
        // The read succeeds on the next identity verb: the backed-up guest is HELD here, then the backup follows.
        b.failReads = false
        rig.transport.enqueue("/auth-service/anonymous", sessionEnvelope(user("second", true), jwt("second", "s2"), "rS"))
        rig.auth.signInAnonymously(forceNew = true).getOrThrow()
        assertTrue(rig.auth.getHeldGuests().map { it.userId }.containsAll(listOf("g-backup", uA.id)))
        rig.scheduler.runDue()
        val held = b.json(AuthKeys.BACKUP_SLOTS_KEY)!!.getJSONArray("held")
        assertTrue((0 until held.length()).map { held.getJSONObject(it).getString("refreshToken") }.containsAll(listOf("rB1", "rM2")))
    }

    @Test
    fun `D3 - a sign-in on a fresh install holds the backed-up guest before replacing - and every slot fits Block Store's 4 KB`() = runBlocking {
        val b = FakeGuestBackup()
        b.seed(AuthKeys.BACKUP_CURRENT_KEY, backupCurrent("g-backup", "rB1", "at-b"))
        val rig = Rig(origin = ORIGIN, backup = b)
        rig.transport.enqueue("/auth-service/login", sessionEnvelope(uB, tokB(), "rB"))
        rig.auth.signIn("b@x.io", "pw").getOrThrow()
        assertEquals(listOf("g-backup"), rig.auth.getHeldGuests().map { it.userId })
        rig.scheduler.runDue()
        assertNull(b.json(AuthKeys.BACKUP_CURRENT_KEY))
        assertEquals("rB1", b.json(AuthKeys.BACKUP_SLOTS_KEY)!!.getJSONArray("held").getJSONObject(0).getString("refreshToken"))
        // 5 held + 3 quarantined with long access tokens: the slots entry still fits (access hints dropped first).
        val big = "a".repeat(1_000)
        val store = RecordingStore()
        for (i in 0 until 5) store.seedHeld(i, heldSlotJson("h$i", "rh$i", heldAt = i.toLong(), accessToken = big))
        for (i in 0 until 3) store.secure[AuthKeys.QUARANTINE_SLOT_KEYS[i]] = qrec("q$i", "rq$i", at = i.toLong(), accessToken = big)
        val b2 = FakeGuestBackup()
        val r2 = guestRig(store, backup = b2)
        r2.transport.enqueue(refreshPath, refreshEnvelope(uA, tokA(exp = 1_760_000_990L), "rA2"))
        r2.auth.getAccessToken(forceRefresh = true); r2.scheduler.runDue()
        val bytes = b2.entries[AuthKeys.BACKUP_SLOTS_KEY]!!
        assertTrue(bytes.size <= 4096)
        val o = JSONObject(String(bytes))
        assertEquals(5, o.getJSONArray("held").length()); assertEquals(3, o.getJSONArray("quarantine").length())
    }
}
