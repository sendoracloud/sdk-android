package com.sendoracloud.sdk

import com.sendoracloud.sdk.internal.ApiClient
import com.sendoracloud.sdk.internal.AuthKeys
import com.sendoracloud.sdk.internal.Storage
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeoutOrNull
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Durability step 1 (s58.415) — the faulty-storage scenarios FS1–FS6 of
 * `docs/audit/sdk-auth-s58.415/faulty-storage-scenarios.md`, same ids as the RN / web / iOS suites.
 *
 * The invariant: a storage fault never costs the device its account. Each scenario is written against TODAY's
 * code and wrapped in [knownDefect] (passes while the defect exists, fails "FSn now passes — remove knownDefect"
 * once fixed — step 2 flips it to a plain test in the same commit). Each has a plain CONTROL with the fault
 * off first, so a red inside the wrapper is the fault's doing, not the harness's.
 *
 * STEP 2 (ADR-033 rev 3 §3.8, s58.415): every scenario is FIXED on Android and runs PLAIN; FS1 / FS2 assert the
 * CORRECTED spec (a device that holds only the spent R1 can be recovered inside the 60 s grace, never past it — past
 * it the guest is QUARANTINED, its token kept). `knownDefect` stays in the harness for the next defect.
 * The machine's timers (grace retries, the marker's immediate refresh) run on [FsRig.scheduler] over the fake
 * clock, so "time passes" in these tests means `rig.scheduler.advance(…)`.
 *
 * Doubles ([FaultyStorageHarness.kt]): [FaultyPrefs] under the REAL `Storage` (FS1–FS4, where the defect is
 * `apply()` / the uncaught decrypt failure), the `AuthStore` seam ([RecordingStore]) where it is the machine
 * (FS5, FS6), and [FakeAuthServer] for the rotation / 60 s grace / `reuse` rule.
 *
 * Android-specific notes (nothing is N/A here):
 *  - FS1: SharedPreferences writes the WHOLE file, so ONE failed write of R2 is rescued by the next successful
 *    write of the same file (writeSlot's later keys land R2 too). The account-losing case is a disk that stays
 *    full (ENOSPC) from the rotation until the process dies; that is what FS1 models.
 *  - FS3 / FS4(read): a read fault is `SecurityException("Could not decrypt value")`. ⚠ step-2 (review M2): it is
 *    DETERMINISTIC on Android, so FS3 no longer models an in-process recovery — locked device = held; unlocked for the
 *    whole window = permanent (proceed as absent, delete nothing). ⚠ MED-9's proposed fix — catch, REMOVE the key,
 *    return null — would still be wrong: it destroys the token.
 *  - FS4(unparseable) already holds on Android (an unparseable slot is kept, never free) → plain test.
 *  - FS5 has two shapes: the transport fails after the server committed (null from the seam), and the real
 *    `ApiClient.withTimeoutOrNull(10_000)` discarding an answer that completed at ~10.6 s (real socket, ~11 s).
 */
class FaultyStorageTest {

    private val uA = user("aaaaaaaa-0000-4000-8000-0000000000a1", anonymous = true)
    private val uB = user("bbbbbbbb-0000-4000-8000-0000000000b2", anonymous = false, email = "b@x.io")
    private val R1 = "R1"
    private val GRACE_PLUS = 61_000L

    // ─── setup helpers ──────────────────────────────────────────────────────

    private class Device(val secureDisk: MutableMap<String, Any?> = mutableMapOf(), val plainDisk: MutableMap<String, Any?> = mutableMapOf()) {
        lateinit var secure: FaultyPrefs
        lateinit var plain: FaultyPrefs
        /** A process start over the same files. */
        fun boot(configure: (FaultyPrefs) -> Unit = {}): Storage {
            secure = FaultyPrefs(secureDisk).also(configure)
            plain = FaultyPrefs(plainDisk)
            return Storage(plain, secure)
        }
    }

    /** The guest's session as it sits on disk: the four frozen keys, access token due for refresh now. */
    private fun seedGuest(disk: MutableMap<String, Any?>, u: SendoraCloudAuthUser, refresh: String, clock: FakeClock) {
        disk[AuthKeys.USER] = userJson(u)
        disk[AuthKeys.ACCESS] = jwt(u.id, "sid-${u.id}", anonymous = u.isAnonymous)
        disk[AuthKeys.REFRESH] = refresh
        disk[AuthKeys.EXPIRES] = clock.now + 20_000L // inside the 30 s safety margin → the next read refreshes
    }

    private fun RecordingStore.seed(u: SendoraCloudAuthUser, refresh: String, clock: FakeClock) =
        seedLegacySession(u, jwt(u.id, "sid-${u.id}", anonymous = u.isAnonymous), refresh, clock.now + 20_000L)

    /** Any copy of [token] on disk: the slot keys, a held slot, a quarantine — step 2 decides where. */
    private fun onDisk(disk: Map<String, Any?>, token: String) = disk.values.any { v -> v is String && (v == token || v.contains("\"$token\"")) }

    /**
     * The spec's practical assertion for FS1/FS2: after the cold start, with the server's clock past the grace, a
     * refresh keeps the session — not `signed_out`, no new guest, still [u].
     */
    private suspend fun assertSurvivesRefreshPastGrace(id: String, rig: FsRig, server: FakeAuthServer, u: SendoraCloudAuthUser) {
        val mints = server.mints
        rig.auth.getAccessToken(forceRefresh = true)
        assertTrue(
            "$id: the cold start's refresh must keep the session — presented ${server.lastVerdict()}; server live token " +
                "${server.liveTokenFor(u.id)}; status ${rig.auth.status()}; events ${rig.eventNames}",
            rig.auth.status() != AuthStatus.SIGNED_OUT && "signed_out" !in rig.eventNames,
        )
        withTimeoutOrNull(1_000) { rig.auth.ensureSession() }
        assertEquals("$id: no new guest minted over the account", mints, server.mints)
        assertEquals("$id: still the original account", u.id, rig.auth.currentUser?.id)
    }

    /** One process: boot over [device], rotate R1 → R2 at T0 (the access token is due), optionally fault it, die. */
    private fun rotateThenDie(device: Device, clock: FakeClock, server: FakeAuthServer, configure: (FaultyPrefs) -> Unit, beforeDeath: (FaultyPrefs) -> Unit) = runBlocking {
        val rig = FsRig(device.boot(configure), server, clock)
        // Harness preconditions use check(): an IllegalStateException is never swallowed by knownDefect.
        check(rig.auth.status() == AuthStatus.ANONYMOUS) { "harness: the seeded guest did not boot (${rig.auth.status()})" }
        rig.auth.getAccessToken()
        check(server.lastVerdict() == "$R1 → rotated→R2") { "harness: no rotation (${server.lastVerdict()})" }
        check(rig.auth.getRefreshToken() == "R2") { "harness: the process does not hold R2 in memory" }
        beforeDeath(device.secure)
        device.secure.kill(); device.plain.kill()
    }

    private fun fs12(id: String, configure: (FaultyPrefs) -> Unit, armAtRotation: (FaultyPrefs) -> Unit, beforeDeath: (FaultyPrefs) -> Unit) = runBlocking {
        val clock = FakeClock()
        val server = FakeAuthServer(clock).apply { issue(uA, R1) }
        val device = Device().also { seedGuest(it.secureDisk, uA, R1, clock) }
        server.onRotate = { _, _ -> armAtRotation(device.secure) }
        rotateThenDie(device, clock, server, configure, beforeDeath)
        clock.now += GRACE_PLUS
        val cold = FsRig(device.boot(), server, clock)
        assertSurvivesRefreshPastGrace(id, cold, server, uA)
    }

    // ─── FS1 — the write of R2 fails after the server rotated ───────────────

    @Test
    fun `FS1 control - the rotated token lands on disk and survives a cold start past the grace`() =
        fs12("FS1", configure = {}, armAtRotation = {}, beforeDeath = {})

    /** One process rotates R1 → R2 with [fault] armed at the rotation, then dies; the cold start is [relaunchAfterMs] later. */
    private fun rotateFaultRelaunch(fault: (FaultyPrefs) -> Unit, relaunchAfterMs: Long): Triple<FsRig, FakeAuthServer, Device> = runBlocking {
        val clock = FakeClock()
        val server = FakeAuthServer(clock).apply { issue(uA, R1) }
        val device = Device().also { seedGuest(it.secureDisk, uA, R1, clock) }
        server.onRotate = { _, _ -> fault(device.secure) }
        rotateThenDie(device, clock, server, configure = {}, beforeDeath = { p ->
            check(p.failedDiskWrites > 0) { "harness: the write fault never fired" }
            check(device.plainDisk[AuthKeys.REFRESH_INFLIGHT] != null) { "harness: no INV-16 marker on disk at death" }
            check(device.secureDisk[AuthKeys.REFRESH] == R1) { "harness: R2 reached the disk" }
        })
        clock.now += relaunchAfterMs
        val cold = FsRig(device.boot(), server, clock)
        // The app does nothing: the marker alone makes the cold start refresh at once (`hydrate.refresh_inflight`).
        cold.scheduler.runDue()
        Triple(cold, server, device)
    }

    /** Relaunched INSIDE the grace: the marker refreshes at once with R1 and the server's replay hands R2 back. */
    private suspend fun assertRecoveredInsideGrace(id: String, rig: FsRig, server: FakeAuthServer, device: Device) {
        assertEquals("$id: R1 presented at boot, the server replays — ${server.presented}", "$R1 → grace→R2", server.lastVerdict())
        assertEquals("$id: session kept", AuthStatus.ANONYMOUS, rig.auth.status())
        assertEquals("$id: still the original guest", uA.id, rig.auth.currentUser?.id)
        assertEquals("$id: holds the server's live token", server.liveTokenFor(uA.id), rig.auth.getRefreshToken())
        assertEquals("$id: R2 on disk", "R2", device.secureDisk[AuthKeys.REFRESH])
        assertNull("$id: the marker is removed once R2's write confirmed", device.plainDisk[AuthKeys.REFRESH_INFLIGHT])
        val mints = server.mints
        assertEquals(uA.id, rig.auth.ensureSession().getOrThrow().id)
        assertEquals("$id: nothing minted", mints, server.mints)
        assertTrue("$id: no signed_out", "signed_out" !in rig.eventNames)
    }

    /** Relaunched PAST the grace: no SDK can recover a spent R1 there (ADR-036 is server-side) — QUARANTINED, never dropped. */
    private fun assertQuarantinedPastGrace(id: String, rig: FsRig, server: FakeAuthServer, device: Device) {
        assertEquals("$id: R1 presented at boot — ${server.presented}", "$R1 → dead(reuse)", server.lastVerdict())
        assertEquals("$id: guest_quarantined then signed_out — ${rig.events}", listOf("guest_quarantined", "signed_out"), rig.eventNames)
        assertEquals("reuse", (rig.events[1] as AuthStateChange.SignedOut).endReason)
        assertEquals("$id: listed as quarantined", listOf(uA.id), rig.auth.getQuarantinedGuests().map { it.userId })
        assertTrue("$id: R1 kept in a quarantine slot on disk", AuthKeys.QUARANTINE_SLOT_KEYS.any { (device.secureDisk[it] as? String)?.contains("\"$R1\"") == true })
        assertTrue("$id: never counted as held (not in T)", rig.auth.getHeldGuests().isEmpty())
    }

    @Test
    fun `FS1 - disk full from the rotation until death - relaunch inside the grace recovers R2`() = runBlocking {
        val (rig, server, device) = rotateFaultRelaunch({ it.diskFull = true }, relaunchAfterMs = 20_000L)
        assertRecoveredInsideGrace("FS1", rig, server, device)
    }

    @Test
    fun `FS1 - disk full from the rotation until death - relaunch past the grace quarantines the guest`() = runBlocking {
        val (rig, server, device) = rotateFaultRelaunch({ it.diskFull = true }, relaunchAfterMs = GRACE_PLUS)
        assertQuarantinedPastGrace("FS1", rig, server, device)
    }

    /** While the process lives, R2 is a PENDING COMMIT: it serves, and the next tick re-WRITES it (never re-rotates). */
    @Test
    fun `FS1 - a failed write is a pending commit retried by the next tick without a second rotation`() = runBlocking {
        val clock = FakeClock()
        val server = FakeAuthServer(clock).apply { issue(uA, R1) }
        val device = Device().also { seedGuest(it.secureDisk, uA, R1, clock) }
        server.onRotate = { _, _ -> device.secure.diskFull = true }
        val rig = FsRig(device.boot(), server, clock)
        val token = rig.auth.getAccessToken()
        assertNotNull("the session keeps working on the in-memory pair", token)
        assertEquals("R2", rig.auth.getRefreshToken())
        assertEquals("R1 still on disk", R1, device.secureDisk[AuthKeys.REFRESH])
        assertNotNull("the marker is KEPT while R2's write is unconfirmed", device.plainDisk[AuthKeys.REFRESH_INFLIGHT])
        device.secure.diskFull = false
        clock.now += 1_000
        (rig.cron.tick ?: error("harness: the cron is not armed"))()
        assertEquals("the retried WRITE landed", "R2", device.secureDisk[AuthKeys.REFRESH])
        assertNull("…and the marker went with it", device.plainDisk[AuthKeys.REFRESH_INFLIGHT])
        assertEquals("exactly ONE /token/refresh — a failed write is never repaired by re-rotating: ${server.presented}", 1, server.presented.size)
    }

    // ─── FS2 — the write of R2 is accepted but not durable ───────────────────

    @Test
    fun `FS2 control - apply() flushed before the process dies survives a cold start past the grace`() =
        fs12("FS2", configure = { it.bufferApply = true }, armAtRotation = {}, beforeDeath = { it.flush() })

    /**
     * The step-1 fault (`apply()` queued, never flushed) no longer exists for the session record: it is written in
     * ONE editor with `commit()`, which returns after the disk write — so R2 is on disk before the SDK moves on.
     */
    @Test
    fun `FS2 - the session record no longer rides apply(), a death before QueuedWork drains keeps R2`() =
        fs12("FS2", configure = { it.bufferApply = true }, armAtRotation = {}, beforeDeath = {})

    /** Corrected spec: the process dies AFTER the server rotated and BEFORE R2 is written — the disk holds R1 + the marker. */
    private fun dieMidRotation(relaunchAfterMs: Long): Triple<FsRig, FakeAuthServer, Device> = runBlocking {
        val clock = FakeClock()
        val server = FakeAuthServer(clock).apply { issue(uA, R1) }
        val device = Device().also { seedGuest(it.secureDisk, uA, R1, clock) }
        val rig = FsRig(device.boot { it.bufferApply = true }, server, clock)
        server.onRotate = { _, _ -> throw ProcessDeath() }
        val died = runCatching { rig.auth.getAccessToken() }.exceptionOrNull()
        check(died != null) { "harness: the process did not die mid-rotation" }
        check(server.liveTokenFor(uA.id) == "R2") { "harness: the server did not commit the rotation" }
        device.secure.kill(); device.plain.kill()
        check(device.secureDisk[AuthKeys.REFRESH] == R1 && device.plainDisk[AuthKeys.REFRESH_INFLIGHT] != null) { "harness: expected R1 + the marker on disk" }
        server.onRotate = null
        clock.now += relaunchAfterMs
        val cold = FsRig(device.boot(), server, clock)
        cold.scheduler.runDue()
        Triple(cold, server, device)
    }

    private class ProcessDeath : RuntimeException("process killed after the server rotated")

    @Test
    fun `FS2 - process dies before R2 lands - relaunch inside the grace recovers it`() = runBlocking {
        val (rig, server, device) = dieMidRotation(relaunchAfterMs = 20_000L)
        // The process died before the server's answer was recorded, so the FakeAuthServer log ends at the replay.
        assertRecoveredInsideGrace("FS2", rig, server, device)
    }

    @Test
    fun `FS2 - process dies before R2 lands - relaunch past the grace quarantines the guest, never drops it`() = runBlocking {
        val (rig, server, device) = dieMidRotation(relaunchAfterMs = GRACE_PLUS)
        assertQuarantinedPastGrace("FS2", rig, server, device)
    }

    // ─── FS3 — a read error at hydrate, the stored session intact ───────────

    /**
     * ⚠ Converted (step-2, review M2 / T2). This used to model the read RECOVERING in-process (`readFault = null` →
     * "the original guest is the session"), which EncryptedSharedPreferences cannot do: a per-value decrypt failure is
     * DETERMINISTIC (same bytes, the keyset already in memory — no Keystore call per value). Now two cases:
     *  - [locked] (the user is NOT unlocked — the only state where a read failure may still pass): the queued verb waits
     *    the window and rejects STORAGE_UNAVAILABLE, nothing written; a later boot where the read works gets the guest.
     *  - unlocked: the failure is PERMANENT after the whole window — the verb proceeds as if absent (a fresh mint), and
     *    the unreadable bytes were never removed by the SDK (only the new session's write replaces them).
     */
    private suspend fun fs3(readFault: ((String?) -> Throwable?)?, locked: Boolean = false) {
        val clock = FakeClock()
        val server = FakeAuthServer(clock).apply { issue(uA, R1) }
        val device = Device().also { seedGuest(it.secureDisk, uA, R1, clock) }
        val rig = try {
            FsRig(device.boot { it.readFault = readFault }, server, clock)
        } catch (e: SecurityException) {
            throw AssertionError("FS3: a read error at hydrate crashed init (SendoraCloudAuth constructor threw $e) — status cannot even be asked")
        }
        rig.unlocked = !locked
        assertNotEquals("FS3: a failing read is not 'no session'", AuthStatus.SIGNED_OUT, rig.auth.status())
        // What the disk held when (if ever) the mint request left: the unreadable token must still be there, untouched.
        var refreshAtMint: Any? = "<no mint>"
        rig.stub.on("/auth-service/anonymous") { req -> refreshAtMint = device.secureDisk[AuthKeys.REFRESH]; server.handle(req.path, req.body, null).second }
        val queued = withTimeoutOrNull(1_000) { rig.auth.ensureSession() }
        if (readFault == null) {
            assertEquals("FS3: no guest minted", 0, server.mints)
            assertEquals("FS3: the stored guest is the session", uA.id, queued?.getOrNull()?.id)
            return
        }
        // INV-17: UNKNOWN{storageUnavailable} at boot.
        val replay = mutableListOf<AuthStateChange>()
        val fresh = FsRig(device.boot { it.readFault = readFault }, server, clock)
        fresh.auth.onAuthStateChanged { replay += it }
        val initial = replay.first() as AuthStateChange.Initial
        assertTrue("FS3: initial{status:'unknown', storageUnavailable:true}", initial.status == AuthStatus.UNKNOWN && initial.storageUnavailable)
        if (locked) {
            // A queued mint waits the window and gives up retryably — never a mint over the unreadable session.
            val err = queued?.exceptionOrNull() as? SendoraCloudAuthError
            assertEquals("FS3: the queued verb rejects STORAGE_UNAVAILABLE", "STORAGE_UNAVAILABLE", err?.code)
            assertTrue("FS3: …kind NETWORK, retryable", err?.kind == SendoraCloudAuthErrorKind.NETWORK && err.retryable)
            assertEquals("FS3: no guest minted while the read is failing", 0, server.mints)
            assertTrue("FS3: nothing was written while unreadable", device.secureDisk[AuthKeys.REFRESH] == R1)
            // The device unlocks and the read works at the next boot: the original account is the session.
            val recovered = FsRig(device.boot(), server, clock)
            assertEquals("FS3: after the read recovers the original account is the session", uA.id, recovered.auth.currentUser?.id)
        } else {
            // ⚠ Converted (s58.415, Batch C2 — Codex #3): an unlocked window used to be "permanent" and the verb MINTED over
            // the unreadable bytes. Ten seconds prove nothing about a guest's only credential: the verb now fails
            // STORAGE_UNAVAILABLE (retryable) with NOTHING sent and nothing written; the stored guest comes back on recovery.
            val err = queued?.exceptionOrNull() as? SendoraCloudAuthError
            assertEquals("FS3: refused after the window, never minted over", "STORAGE_UNAVAILABLE", err?.code)
            assertEquals("FS3: no mint", 0, server.mints); assertEquals("<no mint>", refreshAtMint)
            assertEquals("FS3: the unreadable token untouched", R1, device.secureDisk[AuthKeys.REFRESH])
            val recovered = FsRig(device.boot(), server, clock)
            assertEquals("FS3: after the read recovers the original account is the session", uA.id, recovered.auth.currentUser?.id)
        }
    }

    @Test
    fun `FS3 control - a readable store boots the stored guest and mints nothing`() = runBlocking { fs3(readFault = null) }

    @Test
    fun `FS3 - a decrypt failure on every read at hydrate, device locked - held, never minted over`() = runBlocking {
        fs3({ SecurityException("Could not decrypt value") }, locked = true)
    }

    @Test
    fun `FS3 - only the refresh-token read fails at hydrate, device locked - held, never minted over`() = runBlocking {
        fs3({ key -> if (key == AuthKeys.REFRESH) SecurityException("Could not decrypt value") else null }, locked = true)
    }

    @Test
    fun `FS3 - a decrypt failure lasting the whole window on an unlocked device - refused, never minted over, deletes nothing`() = runBlocking {
        fs3({ key -> if (key == AuthKeys.REFRESH) SecurityException("Could not decrypt value") else null })
    }

    // ─── FS4 — a held-guest slot that cannot be read / parsed ───────────────

    private val uC = user("cccccccc-0000-4000-8000-0000000000c3", anonymous = true)

    /** Slot 0 is occupied by something; the current guest is held by a sign-in; slot 0 must be untouched. */
    /** [held0] = slot 0's stored value; `null` = let [FaultyPrefs.corrupt] write garbage into it. */
    private suspend fun fs4(held0: String?, readFault: ((String?) -> Throwable?)? = null) {
        val clock = FakeClock()
        val server = FakeAuthServer(clock).apply { issue(uA, R1) }
        val device = Device().also { seedGuest(it.secureDisk, uA, R1, clock) }
        val k0 = AuthKeys.HELD_SLOT_KEYS[0]
        if (held0 != null) device.secureDisk[k0] = held0 else device.boot().also { device.secure.corrupt(k0) }
        val slot0 = device.secureDisk[k0]
        val rig = try {
            FsRig(device.boot { it.readFault = readFault }, server, clock, login = uB)
        } catch (e: SecurityException) {
            throw AssertionError("FS4: a read error on held slot 0 crashed init (SendoraCloudAuth constructor threw $e)")
        }
        check(rig.auth.signIn("b@x.io", "pw").isSuccess) { "harness: the sign-in failed" }
        assertEquals("FS4: slot 0 is not overwritten by the hold", slot0, device.secureDisk[k0])
        assertTrue("FS4: the replaced guest went to another slot", onDisk(device.secureDisk, R1))
        rig.auth.signOut()
        withTimeoutOrNull(1_000) { rig.auth.ensureSession() }
        assertEquals("FS4: slot 0 is never released", slot0, device.secureDisk[k0])
        assertTrue("FS4: no release names slot 0's guest: ${rig.events}",
            rig.events.filterIsInstance<AuthStateChange.GuestReleased>().none { it.userId == uC.id })
    }

    @Test
    fun `FS4 control - a readable held slot is kept while another guest is held`() = runBlocking {
        fs4(heldSlotJson(uC.id, "rC", heldAt = 1, autoRestore = false))
    }

    /** Expected to pass on Android (an unparseable slot is KEPT, never free) — a plain test, as on web. */
    @Test
    fun `FS4 - an unparseable held slot is not treated as free`() = runBlocking {
        fs4(held0 = null)
    }

    @Test
    fun `FS4 - a read error on a held slot reserves it`() = runBlocking {
        fs4(heldSlotJson(uC.id, "rC", heldAt = 1, autoRestore = false)) { key ->
            if (key == AuthKeys.HELD_SLOT_KEYS[0]) SecurityException("Could not decrypt value") else null
        }
    }

    // ─── FS5 — the refresh response is lost after the server committed ─────

    private suspend fun fs5(lose: Boolean) {
        val clock = FakeClock()
        val server = FakeAuthServer(clock).apply { issue(uA, R1) }
        val store = RecordingStore().apply { seed(uA, R1, clock) }
        val rig = FsRig(store, server, clock)
        server.loseNextRotationResponse = lose
        rig.auth.getAccessToken()
        check(server.liveTokenFor(uA.id) == "R2") { "harness: the server did not commit the rotation" }
        if (lose) assertNotNull("FS5: a lost answer keeps the INV-16 marker", store.plain[AuthKeys.REFRESH_INFLIGHT])
        // Time passes (the machine's own timers run), then the cron tick that follows lands past the grace.
        rig.scheduler.advance(GRACE_PLUS)
        val tick = rig.cron.tick ?: error("harness: the cron is not armed")
        tick()
        assertFs5(rig, server)
        if (lose) {
            assertEquals("FS5: the retry presented the SAME R1 at +2 s and got the grace replay — ${server.presented}",
                listOf("R1" to "rotated→R2 (response lost)", "R1" to "grace→R2"), server.presented)
            assertNull("FS5: the marker is removed once R2 confirmed", store.plain[AuthKeys.REFRESH_INFLIGHT])
        }
    }

    private fun assertFs5(rig: FsRig, server: FakeAuthServer) {
        assertTrue(
            "FS5: a refresh whose answer was lost must be retried with the same token inside the 60 s grace — " +
                "refreshes ${server.presented}; status ${rig.auth.status()}; events ${rig.eventNames}",
            rig.auth.status() != AuthStatus.SIGNED_OUT && "signed_out" !in rig.eventNames,
        )
        assertEquals("FS5: the SDK ends holding the server's live token", server.liveTokenFor(uA.id), rig.auth.getRefreshToken())
    }

    @Test
    fun `FS5 control - an answered refresh is installed and the next tick finds a live session`() = runBlocking { fs5(lose = false) }

    @Test
    fun `FS5 - transport fails after the server rotated, the grace retry recovers R2`() = runBlocking { fs5(lose = true) }

    /** FS5 through the REAL ApiClient: `withTimeoutOrNull(10_000)` discards an answer that completed at ~10.6 s. */
    private suspend fun fs5Timeout(drip: Boolean) {
        val clock = FakeClock()
        val server = FakeAuthServer(clock).apply { issue(uA, R1) }
        DripServer(server).use { http ->
            val store = RecordingStore().apply { seed(uA, R1, clock) }
            val rig = FsRig(store, server, clock, transport = ApiClient(http.baseUrl, "pk_test_fs5", clock = { clock.now }))
            http.dripNext = drip
            rig.auth.getAccessToken()
            check(server.liveTokenFor(uA.id) == "R2") { "harness: the server did not commit the rotation" }
            // A timeout is "outcome unknown", not "failed": the marker stays and the SAME token is retried in the grace.
            if (drip) assertNotNull("FS5: a timed-out refresh keeps the marker", store.plain[AuthKeys.REFRESH_INFLIGHT])
            rig.scheduler.advance(GRACE_PLUS)
            (rig.cron.tick ?: error("harness: the cron is not armed"))()
            assertFs5(rig, server)
        }
    }

    @Test
    fun `FS5 timeout control - an answer inside 10 s is installed`() = runBlocking { fs5Timeout(drip = false) }

    @Test
    fun `FS5 timeout - an answer completing after 10 s is discarded, the grace retry recovers R2`() = runBlocking { fs5Timeout(drip = true) }

    // ─── FS6 — `reuse` on the CURRENT guest session ─────────────────────────

    /** R1 was rotated to R2 two minutes ago and the answer never reached this device; R2 is live server-side. */
    private suspend fun fs6(u: SendoraCloudAuthUser, rotatedEarlier: Boolean): Pair<FsRig, RecordingStore> {
        val clock = FakeClock()
        val server = FakeAuthServer(clock).apply { issue(u, R1) }
        if (rotatedEarlier) server.rotatedEarlier(R1, to = "R2", at = clock.now - 120_000L)
        val store = RecordingStore().apply { seed(u, R1, clock) }
        val rig = FsRig(store, server, clock)
        rig.auth.getAccessToken()
        return rig to store
    }

    @Test
    fun `FS6 control - a live guest token refreshes normally`() = runBlocking {
        val (rig, _) = fs6(uA, rotatedEarlier = false)
        assertEquals(AuthStatus.ANONYMOUS, rig.auth.status())
        assertEquals("R2", rig.auth.getRefreshToken())
    }

    /** The boundary the spec draws: for an IDENTIFIED account clearing on `reuse` is correct. */
    @Test
    fun `FS6 boundary - reuse on an identified session clears it`() = runBlocking {
        val (rig, store) = fs6(uB, rotatedEarlier = true)
        assertEquals(AuthStatus.SIGNED_OUT, rig.auth.status())
        assertEquals("reuse", (rig.events.last() as AuthStateChange.SignedOut).endReason)
        assertTrue(!onDisk(store.secure, R1))
    }

    @Test
    fun `FS6 - reuse on the current guest quarantines its only credential`() = runBlocking {
        val (rig, store) = fs6(uA, rotatedEarlier = true)
        assertTrue(
            "FS6: reuse on the current GUEST must keep its credential on disk (held / quarantined) — status " +
                "${rig.auth.status()}, events ${rig.events}, R1 on disk: ${onDisk(store.secure, R1)}",
            onDisk(store.secure, R1),
        )
        val signedOut = rig.events.filterIsInstance<AuthStateChange.SignedOut>()
        assertTrue("FS6: signed_out fired with the credential gone", signedOut.isEmpty() || onDisk(store.secure, R1))
        // Decision D: quarantined (a quarantine slot, NOT held / not in T), then signed_out{session_expired, reuse}.
        assertEquals(listOf("guest_quarantined", "signed_out"), rig.eventNames)
        assertEquals(AuthSignedOutReason.SESSION_EXPIRED, signedOut.single().reason)
        assertEquals("reuse", signedOut.single().endReason)
        assertTrue(AuthKeys.QUARANTINE_SLOT_KEYS.any { (store.secure[it] as? String)?.contains("\"$R1\"") == true })
        assertEquals(listOf(uA.id), rig.auth.getQuarantinedGuests().map { it.userId })
        assertTrue(rig.auth.getHeldGuests().isEmpty())
        // Never auto-restored: the next ensureSession() mints a fresh guest and the quarantine slot survives.
        val fresh = rig.auth.ensureSession().getOrThrow()
        assertNotEquals(uA.id, fresh.id)
        assertEquals(listOf(uA.id), rig.auth.getQuarantinedGuests().map { it.userId })
    }
}
