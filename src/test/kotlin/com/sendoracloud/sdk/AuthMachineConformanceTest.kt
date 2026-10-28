package com.sendoracloud.sdk

import com.sendoracloud.sdk.internal.AuthKeys
import com.sendoracloud.sdk.internal.AuthMachineSets
import com.sendoracloud.sdk.internal.PROJECT_CLAIM
import com.sendoracloud.sdk.internal.ProjectVerdict
import com.sendoracloud.sdk.internal.projectVerdict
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
import org.junit.Assert.fail
import org.junit.Test

/**
 * ADR-033 INV-11 — "one table, four ports": this suite REPLAYS
 * `packages/shared/src/auth-machine/auth-transitions.conformance.json` against
 * the Kotlin machine. The fixture is located by walking up from the module
 * directory and is never copied (a copy drifts).
 *
 * For EVERY transition row there is a scenario below, keyed by the row's stable
 * `id`, that builds the machine in the row's `from` state with a recording
 * store + a scripted transport, fires the row's event through the PUBLIC verbs,
 * and asserts the resulting status, the emitted events (wire names, in order)
 * and the writes / no-writes the row prescribes. A fixture row with no scenario
 * fails the suite (totality, both directions), so a row added in
 * `packages/shared` turns this suite red until the port catches up — which is
 * the point of INV-11.
 *
 * Every `projectVerdictCases` entry drives the ported `projectVerdict()` with
 * the fixture's LITERAL JWT, and — when its `context` is not `verdict` — the
 * install path it names (hydrate / mint / restore).
 */
class AuthMachineConformanceTest {

    private val fixture: JSONObject by lazy {
        val f = repoFile("packages/shared/src/auth-machine/auth-transitions.conformance.json")
            ?: error("auth-transitions.conformance.json not found above ${System.getProperty("user.dir")} — the shared fixture is the spec; do not copy it")
        JSONObject(f.readText())
    }

    private fun JSONArray.strings(): List<String> = (0 until length()).map { getString(it) }
    private fun JSONArray.objects(): List<JSONObject> = (0 until length()).map { getJSONObject(it) }

    // ─── vocabularies ──────────────────────────────────────────────────────

    @Test
    fun `the closed vocabularies match the fixture`() {
        assertEquals(fixture.getJSONArray("states").strings(), AuthStatus.entries.map { it.wire })
        assertEquals(fixture.getInt("heldGuestSlots"), AuthKeys.HELD_SLOT_KEYS.size)
        assertEquals("the K slot names are the fixture's LITERAL names", fixture.getJSONArray("heldSlotKeys").strings(), AuthKeys.HELD_SLOT_KEYS)
        assertEquals(
            "the secure key set is EXACTLY the four frozen keys + auth_session + the fixture slots (+ the rev-3 quarantine slots)",
            (listOf("auth_access_token", "auth_refresh_token", "auth_access_expires", "auth_user", "auth_session") +
                fixture.getJSONArray("heldSlotKeys").strings() + fixture.getJSONArray("quarantineSlotKeys").strings()).toSet(),
            AuthKeys.SECURE_KEYS.toSet(),
        )
        // ADR-033 rev 3 §3.8 — the durability vocabularies.
        assertEquals("the Q quarantine slot names are the fixture's LITERAL names", fixture.getJSONArray("quarantineSlotKeys").strings(), AuthKeys.QUARANTINE_SLOT_KEYS)
        assertEquals("the INV-16 marker key", fixture.getString("refreshInflightKey"), AuthKeys.REFRESH_INFLIGHT)
        assertTrue("the marker is hydrated and PLAIN-tier (it carries no token)", AuthKeys.REFRESH_INFLIGHT in AuthKeys.HYDRATE_KEYS && AuthKeys.REFRESH_INFLIGHT !in AuthKeys.SECURE_KEYS)
        assertEquals("the grace-retry offsets", (0 until fixture.getJSONArray("refreshRetryOffsetsMs").length()).map { fixture.getJSONArray("refreshRetryOffsetsMs").getLong(it) }, AuthMachineSets.REFRESH_RETRY_OFFSETS_MS)
        assertEquals("the grace-retry deadline", fixture.getLong("refreshRetryDeadlineMs"), AuthMachineSets.REFRESH_RETRY_DEADLINE_MS)
        assertEquals("the STORAGE_UNAVAILABLE queue window", fixture.getLong("storageUnavailableQueueMs"), AuthMachineSets.STORAGE_UNAVAILABLE_QUEUE_MS)
        assertEquals("the SDK's DEAD_CODES equal the fixture's", fixture.getJSONArray("deadCodes").strings().toSet(), AuthMachineSets.DEAD_CODES)
        assertEquals("the SDK's release set equals the fixture's", fixture.getJSONArray("releaseHeldOnEndReasons").strings().toSet(), AuthMachineSets.RELEASE_HELD_ON_END_REASONS)
        assertEquals(fixture.getJSONArray("rejectedInWithheld").strings().toSet(), REJECTED_IN_WITHHELD_DRIVERS.keys)
        assertEquals(fixture.getJSONArray("acceptedInWithheld").strings().toSet(), setOf("HYDRATE", "DISCARD_WITHHELD", "SIGN_OUT"))
        assertEquals("the guard reads the fixture's claim name", fixture.getString("projectClaim"), PROJECT_CLAIM)
        assertEquals(fixture.getJSONArray("events").strings().size, 18)
    }

    @Test
    fun `the dead-code and release sets are enforced by behaviour, not only declared`() = runBlocking {
        // A refresh refused with a NON-dead code keeps the session (INV-6)…
        for (code in listOf("UNAUTHORIZED", "HTTP_401", "RATE_LIMIT_EXCEEDED", "INTERNAL")) {
            val rig = anonymousRig()
            rig.transport.enqueue("/auth-service/token/refresh", errorEnvelope(code, if (code == "RATE_LIMIT_EXCEEDED") 429 else 401))
            rig.auth.getAccessToken(forceRefresh = true)
            assertEquals("$code must not end the session", AuthStatus.ANONYMOUS, rig.auth.status())
        }
        // …and ONLY a server-confirmed `deleted` throws a held guest's token away. ⚠ Converted (s58.415, G1): before,
        // deleted|revoked|expired released the slot; now every other verdict MOVES the token to quarantine — so the
        // assertion is on the TOKEN (still on the device or not), not on the held slot alone.
        for (reason in listOf("deleted", "revoked", "expired", "reuse", "unknown", null)) {
            val rig = signedOutRig()
            rig.store.seedHeld(0, heldSlotJson("g1", "rG1", heldAt = 10))
            val r = Rig(store = rig.store)
            r.transport.enqueue("/auth-service/token/refresh", deadRefresh(reason))
            r.auth.restoreHeldGuest("g1")
            val released = fixture.getJSONArray("releaseHeldOnEndReasons").strings().contains(reason)
            val onDevice = (AuthKeys.HELD_SLOT_KEYS + AuthKeys.QUARANTINE_SLOT_KEYS).any { k -> (r.store.secure[k] as? String)?.contains("\"rG1\"") == true }
            assertEquals("endReason=$reason drops the token=$released", released, !onDevice)
        }
    }

    // ─── the transition rows ───────────────────────────────────────────────

    @Test
    fun `every transition row replays and every scenario names a row`() {
        val rows = fixture.getJSONArray("transitions").objects()
        val ids = rows.map { it.getString("id") }
        assertEquals("fixture ids are unique", ids.size, ids.toSet().size)
        val missing = ids.filter { it !in SCENARIOS }
        assertEquals("fixture rows with NO Kotlin scenario (a new ADR row must be ported before this suite is green)", emptyList<String>(), missing)
        val orphan = SCENARIOS.keys.filter { it !in ids }
        assertEquals("scenarios naming a row the fixture no longer has", emptyList<String>(), orphan)
        val failures = mutableListOf<String>()
        for (row in rows) {
            val id = row.getString("id")
            try {
                SCENARIOS.getValue(id).invoke(row)
            } catch (t: Throwable) {
                failures += "$id: ${t.message ?: t.javaClass.simpleName}"
            }
        }
        assertEquals("rows that failed to replay:\n  " + failures.joinToString("\n  "), 0, failures.size)
        assertEquals(45, rows.size)
    }

    @Test
    fun `unspecified pairs are neither covered nor invented`() {
        val unspecified = fixture.getJSONArray("unspecifiedByAdr").objects().map { it.getString("from") to it.getString("event") }
        // 8 since step-2 (decision C): `unknown | SIGN_OUT` is a row now (`sign_out.deferred_unreadable`).
        assertEquals(8, unspecified.size)
        // Each listed pair is a gap in the ADR; the port must not pretend a row exists for it.
        assertTrue(unspecified.none { (from, event) -> SCENARIOS.keys.any { it.startsWith("$from|$event") } })
    }

    // ─── projectVerdict cases ──────────────────────────────────────────────

    @Test
    fun `every projectVerdict case holds for the port and for the install path it names`() {
        val cases = fixture.getJSONArray("projectVerdictCases").objects()
        assertEquals(19, cases.size)
        val failures = mutableListOf<String>()
        for (c in cases) {
            val id = c.getString("id")
            try {
                val expected = if (c.isNull("expectedProjectId")) null else c.getString("expectedProjectId")
                val token = if (c.isNull("accessToken")) null else c.getString("accessToken")
                val verdict = ProjectVerdict.entries.first { it.wire == c.getString("verdict") }
                assertEquals("$id verdict", verdict, projectVerdict(expected, token))
                when (c.getString("context")) {
                    "verdict" -> Unit
                    "hydrate" -> verdictHydrate(c, expected!!, token!!)
                    "mint" -> verdictMint(c, expected!!, token!!)
                    "restore" -> verdictRestore(c, expected!!, token!!)
                    else -> fail("unknown context in $id")
                }
            } catch (t: Throwable) {
                failures += "$id: ${t.message ?: t.javaClass.simpleName}"
            }
        }
        assertEquals("verdict cases that failed:\n  " + failures.joinToString("\n  "), 0, failures.size)
    }

    private fun verdictHydrate(c: JSONObject, expected: String, token: String) {
        val store = RecordingStore()
        val u = user("9e8d7c6b-5a49-4382-9170-6f5e4d3c2b1a", anonymous = true, project = null).copy(projectKnown = false)
        store.seedLegacySession(u, token, "rt-stored", expiresAt = 2_000_000_000_000L)
        store.seedHeld(0, heldSlotJson("g-held", "rG", heldAt = 5))
        val before = store.snapshot()
        val rig = Rig(store = store, expectedProjectId = expected)
        assertEquals(c.getString("row"), when (c.getString("verdict")) { "mismatch" -> "hydrate.project_mismatch"; else -> "hydrate.gap_fill" })
        assertEquals("zero storage writes", emptyList<StoreWrite>(), store.writes)
        assertEquals("byte-identical disk", before, store.snapshot())
        if (c.getString("verdict") == "mismatch") {
            assertEquals(AuthStatus.WITHHELD, rig.auth.status())
            assertEquals(c.getString("errorCode"), "SESSION_WITHHELD")
            assertNotNull(rig.auth.withheld())
            assertEquals(1, rig.auth.heldGuests().size)
            runBlocking { assertEquals("SESSION_WITHHELD", rig.auth.signInAnonymously().exceptionOrNull()?.let { (it as SendoraCloudAuthError).code }) }
        } else {
            assertEquals(AuthStatus.UNKNOWN, rig.auth.status())
            assertEquals("the gap-fill cron is armed", 1, rig.cron.arms)
            assertEquals("never a mint", 0, rig.transport.count("/auth-service/anonymous"))
        }
    }

    private fun verdictMint(c: JSONObject, expected: String, token: String) = runBlocking {
        val rig = signedOutRig(expectedProjectId = expected)
        val minted = user("9e8d7c6b-5a49-4382-9170-6f5e4d3c2b1a", anonymous = true, project = PROJECT_B)
        rig.transport.enqueue("/auth-service/anonymous", sessionEnvelope(minted, token, "rt-minted"))
        val mark = rig.store.writes.size
        val r = rig.auth.signInAnonymously()
        val err = r.exceptionOrNull() as SendoraCloudAuthError
        assertEquals(c.getString("errorCode"), err.code)
        assertEquals(SendoraCloudAuthErrorKind.CONFIG, err.kind)
        assertEquals("status stays signed_out", AuthStatus.SIGNED_OUT, rig.auth.status())
        assertEquals("the minted refresh is revoked", "rt-minted", rig.transport.sent("/auth-service/token/revoke").single().body!!["refreshToken"])
        assertTrue("nothing installed", rig.writesSince(mark).none { it.key in AuthKeys.SECURE_KEYS })
        assertEquals(listOf<String>(), rig.eventNames)
        assertEquals(c.getString("row"), "mint.fresh")
    }

    private fun verdictRestore(c: JSONObject, expected: String, token: String) = runBlocking {
        val slotProject = if (c.isNull("slotProject")) null else c.getString("slotProject")
        val rig = signedOutRig(expectedProjectId = expected)
        rig.store.seedHeld(0, heldSlotJson("g1", "rG1", heldAt = 10, project = slotProject))
        val r = Rig(store = rig.store, expectedProjectId = expected)
        r.transport.enqueue("/auth-service/token/refresh", refreshEnvelope(user("g1", true, project = PROJECT_A), token, "rG1'"))
        val result = r.auth.restoreHeldGuest("g1")
        assertEquals(c.getString("row"), "restore.held_guest")
        if (c.getString("verdict") == "mismatch") {
            val err = result.exceptionOrNull() as SendoraCloudAuthError
            assertEquals("HELD_GUEST_PROJECT_MISMATCH", err.code)
            assertTrue(err is SendoraCloudAuthError.HeldGuestProjectMismatch)
            assertEquals("refused CLIENT-SIDE before any network", 0, r.transport.requests.size)
            assertNotNull("slot KEPT", r.store.secure[AuthKeys.HELD_SLOT_KEYS[0]])
            assertEquals(AuthStatus.SIGNED_OUT, r.auth.status())
            assertTrue("still counts toward T but is excluded from auto-restore", r.auth.heldGuests().size == 1)
            r.transport.enqueue("/auth-service/anonymous", sessionEnvelope(user("fresh", true), jwt("fresh", "sid-f"), "rF"))
            r.auth.signInAnonymously()
            assertEquals("auto-restore skipped the mismatching slot and minted", 1, r.transport.count("/auth-service/anonymous"))
        } else {
            assertTrue(result.isSuccess)
            assertEquals("g1", r.auth.currentUser?.id)
            assertNull("slot released", r.store.secure[AuthKeys.HELD_SLOT_KEYS[0]])
        }
    }

    // ─── rigs ──────────────────────────────────────────────────────────────

    private val uA = user("aaaaaaaa-0000-4000-8000-000000000001", anonymous = true)
    private val uB = user("bbbbbbbb-0000-4000-8000-000000000002", anonymous = false, email = "b@x.io")
    private val uC = user("cccccccc-0000-4000-8000-000000000003", anonymous = false, email = "c@x.io")
    private fun tokA(sid: String = "sid-A") = jwt(uA.id, sid, anonymous = true)
    private fun tokB(sid: String = "sid-B") = jwt(uB.id, sid, anonymous = false)

    private fun anonymousRig(expectedProjectId: String? = null, store: RecordingStore = RecordingStore()): Rig {
        store.seedLegacySession(uA, tokA(), "rA", expiresAt = 2_000_000_000_000L)
        return Rig(store = store, expectedProjectId = expectedProjectId).also { it.store.writes.clear(); it.transport.requests.clear() }
    }

    private fun identifiedRig(expectedProjectId: String? = null, store: RecordingStore = RecordingStore()): Rig {
        store.seedLegacySession(uB, tokB(), "rB", expiresAt = 2_000_000_000_000L)
        return Rig(store = store, expectedProjectId = expectedProjectId).also { it.store.writes.clear() }
    }

    private fun signedOutRig(expectedProjectId: String? = null, autoRestore: Boolean = true, store: RecordingStore = RecordingStore()): Rig =
        Rig(store = store, expectedProjectId = expectedProjectId, autoRestoreHeldGuest = autoRestore)

    /** LIMBO_A: a refresh token on disk, no readable user. */
    private fun limboRig(withHeldG1: Boolean = false): Rig {
        val store = RecordingStore()
        store.secure[AuthKeys.REFRESH] = "rA"
        store.secure[AuthKeys.USER] = "{not json"
        // Seeded BEFORE the constructor: hydrate is the only reader of the held slots.
        if (withHeldG1) store.seedHeld(0, heldSlotJson("g1", "rG1", heldAt = 10))
        return Rig(store = store)
    }

    private fun withheldRig(heldSlots: Int = 1): Rig {
        val store = RecordingStore()
        store.seedLegacySession(uA.copy(project = PROJECT_B), jwt(uA.id, "sid-A", project = PROJECT_B), "rA", expiresAt = 2_000_000_000_000L)
        for (i in 0 until heldSlots) store.seedHeld(i, heldSlotJson("g${i + 1}", "rG${i + 1}", heldAt = 10L + i))
        return Rig(store = store, expectedProjectId = PROJECT_A)
    }

    /** (s58.415) An IDENTIFIED account's session from another project — withheld; discard still clears + revokes it. */
    private fun identifiedWithheldRig(): Rig {
        val store = RecordingStore()
        store.seedLegacySession(uB.copy(project = PROJECT_B), jwt(uB.id, "sid-B", project = PROJECT_B, anonymous = false), "rB", expiresAt = 2_000_000_000_000L)
        return Rig(store = store, expectedProjectId = PROJECT_A).also { it.store.writes.clear() }
    }

    /** The event wire names a fixture row's `emits` prescribes, in order (`signed_in{cause:…} — note` → `signed_in`). */
    private fun emitNames(row: JSONObject): List<String> =
        row.getJSONArray("emits").strings().map { e -> e.substringBefore("{").substringBefore(" ").trim() }

    private fun Result<*>.code(): String? = (exceptionOrNull() as? SendoraCloudAuthError)?.code

    private val NO_HINT_FIELDS = setOf("prevAnonRefreshToken", "linkAnonymous", "onCredentialInUse")

    /** The verbs `withheld | <event>` must refuse, one driver per fixture event. */
    private val REJECTED_IN_WITHHELD_DRIVERS: Map<String, suspend (SendoraCloudAuth) -> Result<*>> = mapOf(
        "MINT" to { a -> a.signInAnonymously() },
        "SIGN_IN" to { a -> a.signIn("b@x.io", "pw") },
        "LINK" to { a -> a.link(Credential.Password("b@x.io", "pw")) },
        "CLAIM" to { a -> a.claimHeldGuest("g1") },
        "RESTORE" to { a -> a.restoreHeldGuest("g1") },
        "DISCARD" to { a -> a.discardHeldGuest("g1") },
        "DELETE" to { a -> a.deleteAccount() },
        "SESSION_VERB" to { a -> a.disableMfa().also { a.revokeSession("x"); a.enrollMfa(); runCatching { a.listMySessions() } } },
        "RECOVER_QUARANTINED" to { a -> a.recoverQuarantinedGuest("qg") },
        "DISCARD_QUARANTINED" to { a -> a.discardQuarantinedGuest("qg") },
    )

    // ─── one scenario per fixture row ──────────────────────────────────────

    private val SCENARIOS: Map<String, (JSONObject) -> Unit> = mapOf(
        "hydrate.coherent_match" to {
            val store = RecordingStore()
            store.seedLegacySession(uA, tokA(), "rA", expiresAt = 2_000_000_000_000L)
            val rig = Rig(store = store)
            assertEquals(AuthStatus.ANONYMOUS, rig.auth.status())
            assertEquals(uA.id, rig.auth.currentUser?.id)
            assertEquals("arm the proactive cron", 1, rig.cron.arms)
            assertNotNull("write-forward of auth_session from the four legacy keys", store.secure[AuthKeys.SESSION])
            assertEquals("schema_version → 2", "2", store.plain[AuthKeys.SCHEMA_VERSION])
            assertEquals("rA", store.secure[AuthKeys.REFRESH])
            val replay = mutableListOf<AuthStateChange>()
            rig.auth.onAuthStateChanged { replay += it }
            assertEquals("initial{status,user} once per subscriber", "initial", replay.first().event)
            assertEquals(AuthStatus.ANONYMOUS, (replay.first() as AuthStateChange.Initial).status)
            assertEquals(1, replay.count { it.event == "initial" })
            // Downgrade readability: a 4.25.0 reads the four frozen keys unchanged.
            assertEquals(tokA(), store.secure[AuthKeys.ACCESS])
            assertEquals(2_000_000_000_000L, store.secure[AuthKeys.EXPIRES])
        },
        "hydrate.project_mismatch" to {
            val rig = withheldRig()
            assertEquals(AuthStatus.WITHHELD, rig.auth.status())
            assertEquals("NOTHING on disk", emptyList<StoreWrite>(), rig.store.writes)
            assertNull("no auth_session write-forward", rig.store.secure[AuthKeys.SESSION])
            assertNull("no schema bump", rig.store.plain[AuthKeys.SCHEMA_VERSION])
            assertEquals("no cron", 0, rig.cron.arms)
            assertEquals("onIdentityWithheld()", 1, rig.withheldHooks)
            assertEquals(WithheldInfo(PROJECT_A, PROJECT_B, uA.id, true), rig.auth.withheld())
            assertNull(rig.auth.currentUser)
            val replay = mutableListOf<AuthStateChange>()
            rig.auth.onAuthStateChanged { replay += it }
            assertEquals(listOf("initial"), replay.map { it.event })
            assertEquals(AuthStatus.WITHHELD, (replay.single() as AuthStateChange.Initial).status)
            assertNotNull((replay.single() as AuthStateChange.Initial).withheld)
            assertTrue("never a replayed session_withheld", rig.events.none { it.event == "session_withheld" })
            assertEquals("project_mismatch", rig.auth.withheld()!!.reason)
            // (s58.415, G3) ORIGIN mismatch: a session written for another API origin (a staging build over prod, an env
            // switch) is WITHHELD with reason origin_mismatch — NO network, NOTHING on disk, no cron.
            val prodOrigin = "https://api.sendoracloud.com"
            val written = Rig(origin = prodOrigin)
            written.transport.enqueue("/auth-service/anonymous", sessionEnvelope(uA, tokA(), "rA"))
            runBlocking { written.auth.ensureSession().getOrThrow() }
            assertEquals(prodOrigin, JSONObject(written.store.secure[AuthKeys.SESSION] as String).getString("origin"))
            written.store.writes.clear()
            val before = written.store.snapshot()
            val other = Rig(store = written.store, origin = "https://api-dev.sendoracloud.com")
            assertEquals(AuthStatus.WITHHELD, other.auth.status())
            val info = other.auth.withheld()!!
            assertEquals("origin_mismatch", info.reason); assertEquals(uA.id, info.userId); assertTrue(info.isAnonymous)
            assertEquals(prodOrigin, info.actualOrigin); assertEquals("https://api-dev.sendoracloud.com", info.expectedOrigin)
            assertEquals("NOTHING on disk", before, written.store.snapshot()); assertEquals(emptyList<StoreWrite>(), written.store.writes)
            assertEquals("no cron", 0, other.cron.arms); assertEquals(1, other.withheldHooks)
            assertNull("its token is never served", runBlocking { other.auth.getAccessToken(forceRefresh = true) })
            assertEquals("never sent to the other host", 0, other.transport.requests.size)
            // The same bytes under the matching origin: the session, untouched.
            assertEquals(AuthStatus.ANONYMOUS, Rig(store = written.store, origin = prodOrigin).auth.status())
            // An absent origin (a record written before s58.415) matches.
            assertEquals(AuthStatus.ANONYMOUS, Rig(store = anonymousRig().store, origin = prodOrigin).auth.status())
        },
        "hydrate.gap_fill" to {
            val rig = limboRig()
            assertEquals(AuthStatus.UNKNOWN, rig.auth.status())
            assertEquals("stay unknown, keep the refresh token", "rA", rig.store.secure[AuthKeys.REFRESH])
            assertEquals("the ONE gap-fill cron is armed", 1, rig.cron.arms)
            assertEquals("no writes", emptyList<StoreWrite>(), rig.store.writes)
            val replay = mutableListOf<AuthStateChange>()
            rig.auth.onAuthStateChanged { replay += it }
            assertEquals(listOf("initial"), replay.map { it.event })
            assertEquals(AuthStatus.UNKNOWN, (replay.single() as AuthStateChange.Initial).status)
            // The unreadable-claim variant: user readable, claim KEY absent → unknown, not match.
            val store = RecordingStore()
            store.seedLegacySession(uA.copy(projectKnown = false, project = null), jwt(uA.id, "sid-A", projectPresent = false), "rA", 2_000_000_000_000L)
            val guarded = Rig(store = store, expectedProjectId = PROJECT_A)
            assertEquals("absent claim is UNKNOWN, never installed", AuthStatus.UNKNOWN, guarded.auth.status())
            assertEquals(emptyList<StoreWrite>(), store.writes)
            // The refresh result is re-judged BEFORE install: a mismatching claim withholds.
            runBlocking {
                guarded.transport.enqueue("/auth-service/token/refresh", refreshEnvelope(uA.copy(project = PROJECT_B), jwt(uA.id, "sid-A", project = PROJECT_B), "rA'"))
                guarded.auth.getAccessToken(forceRefresh = true)
                assertEquals(AuthStatus.WITHHELD, guarded.auth.status())
            }
        },
        "hydrate.stale_blob" to {
            val store = RecordingStore()
            store.seedLegacySession(uA, tokA(), refresh = null, expiresAt = 2_000_000_000_000L)
            val rig = Rig(store = store)
            assertEquals(AuthStatus.SIGNED_OUT, rig.auth.status())
            assertNull(store.secure[AuthKeys.USER]); assertNull(store.secure[AuthKeys.ACCESS])
            assertTrue("the refresh key is never written", store.writesTo(AuthKeys.REFRESH).isEmpty())
            assertNull(rig.auth.currentUser)
        },
        "unknown.queue" to {
            runBlocking {
                for (verb in listOf("MINT", "SIGN_IN", "LINK", "RESTORE")) {
                    val rig = limboRig(withHeldG1 = verb == "RESTORE")
                    val gate = Gate()
                    rig.transport.on("/auth-service/token/refresh") { req ->
                        if (req.body!!["refreshToken"] == "rA") { gate.await(); refreshEnvelope(uA, tokA(), "rA'") }
                        else refreshEnvelope(user("g1", true), jwt("g1", "sid-g1"), "rG1'")
                    }
                    rig.transport.enqueue("/auth-service/anonymous", sessionEnvelope(user("fresh", true), jwt("fresh", "s"), "rF"))
                    rig.transport.enqueue("/auth-service/login", sessionEnvelope(uB, tokB(), "rB"))
                    rig.transport.enqueue("/auth-service/me/link/email", mapOf("success" to true, "data" to mapOf("user" to userMap(uB), "alreadyLinked" to false)))
                    val job = async(Dispatchers.Default) {
                        when (verb) {
                            "MINT" -> rig.auth.signInAnonymously()
                            "SIGN_IN" -> rig.auth.signIn("b@x.io", "pw")
                            "LINK" -> rig.auth.link(Credential.Password("b@x.io", "pw"))
                            else -> rig.auth.restoreHeldGuest("g1")
                        }
                    }
                    withTimeout(5_000) { gate.opened.await() }
                    delay(50)
                    assertEquals("$verb: QUEUED — the only request so far is the gap-fill refresh", listOf("/auth-service/token/refresh"), rig.transport.requests.map { it.path }.distinct())
                    assertEquals(AuthStatus.UNKNOWN, rig.auth.status())
                    gate.release()
                    val result = withTimeout(5_000) { job.await() }
                    assertTrue("$verb succeeded once settled: $result", result.isSuccess)
                    // The verb's own request (RESTORE's is the HELD token on /token/refresh) comes after the gap-fill's.
                    val gapFill = rig.transport.requests.indexOfFirst { it.body?.get("refreshToken") == "rA" }
                    val own = rig.transport.requests.indexOfFirst { it.path != "/auth-service/token/refresh" || it.body?.get("refreshToken") == "rG1" }
                    assertTrue("$verb ran only after the status settled", verb == "MINT" || own > gapFill && gapFill >= 0)
                    if (verb == "MINT") assertEquals("the settled guest is returned, nothing minted", 0, rig.transport.count("/auth-service/anonymous"))
                }
            }
        },
        "mint.fresh" to {
            runBlocking {
                val rig = signedOutRig()
                val minted = user("fresh", true)
                rig.transport.enqueue("/auth-service/anonymous", sessionEnvelope(minted, jwt("fresh", "sid-f"), "rF"))
                val r = rig.auth.signInAnonymously()
                assertEquals("fresh", r.getOrThrow().id)
                val body = rig.transport.sent("/auth-service/anonymous").single().body!!
                val mintKey = body["mintKey"] as String
                assertTrue("mintKey 16–128 chars (B10)", mintKey.length in 16..128)
                assertTrue(body.keys.none { it in NO_HINT_FIELDS })
                assertEquals(listOf("signed_in"), rig.eventNames)
                assertEquals(AuthSignedInCause.MINT, (rig.events.single() as AuthStateChange.SignedIn).cause)
                assertEquals(AuthStatus.ANONYMOUS, rig.auth.status())
                assertEquals("dual-write: the four frozen keys + auth_session", AuthKeys.SLOT_KEYS.toSet(), rig.store.writes.filter { it.tier == "secure" && it.value != null }.map { it.key }.toSet())
                assertEquals("2", rig.store.plain[AuthKeys.SCHEMA_VERSION])
                assertNull("the mint key is dropped on MINT_OK", rig.store.plain[AuthKeys.MINT_KEY])
                assertEquals(1, rig.cron.arms)
            }
        },
        "mint.auto_restore" to {
            runBlocking {
                // newest eligible restored, VISIBLY, nothing minted
                val rig = signedOutRig()
                rig.store.seedHeld(0, heldSlotJson("old", "rOld", heldAt = 10))
                rig.store.seedHeld(1, heldSlotJson("new", "rNew", heldAt = 20))
                val r = Rig(store = rig.store)
                r.transport.enqueue("/auth-service/token/refresh", refreshEnvelope(user("new", true), jwt("new", "sid-new"), "rNew'"))
                assertEquals("new", r.auth.ensureSession().getOrThrow().id)
                // The order is read off the FIXTURE row (it was corrected in packages/shared
                // to install-then-release, the same as `restore.held_guest`), never restated here.
                assertEquals(emitNames(it), r.eventNames)
                assertEquals(listOf("signed_in", "guest_released"), r.eventNames)
                assertEquals(AuthSignedInCause.RESTORE, (r.events[0] as AuthStateChange.SignedIn).cause)
                assertEquals(GuestReleasedReason.RESTORED, (r.events[1] as AuthStateChange.GuestReleased).reason)
                assertEquals(0, r.transport.count("/auth-service/anonymous"))
                assertNull(r.store.secure[AuthKeys.HELD_SLOT_KEYS[1]]); assertNotNull(r.store.secure[AuthKeys.HELD_SLOT_KEYS[0]])
                assertEquals("rNew'", r.auth.getRefreshToken())
                // dead newest → released {dead} → next → none left → mint in the SAME call
                val s2 = RecordingStore(); s2.seedHeld(0, heldSlotJson("dead", "rDead", heldAt = 30))
                val r2 = Rig(store = s2)
                r2.transport.enqueue("/auth-service/token/refresh", deadRefresh("deleted"))
                r2.transport.enqueue("/auth-service/anonymous", sessionEnvelope(user("fresh", true), jwt("fresh", "s"), "rF"))
                assertEquals("ensureSession() must never resolve without a session because of a dead slot", "fresh", r2.auth.ensureSession().getOrThrow().id)
                assertEquals(listOf("guest_released", "signed_in"), r2.eventNames)
                assertEquals("deleted", (r2.events[0] as AuthStateChange.GuestReleased).endReason)
                assertEquals(AuthSignedInCause.MINT, (r2.events[1] as AuthStateChange.SignedIn).cause)
                // transient error → abort, state untouched
                val s3 = RecordingStore(); s3.seedHeld(0, heldSlotJson("g", "rG", heldAt = 30))
                val r3 = Rig(store = s3)
                r3.transport.enqueue("/auth-service/token/refresh", null)
                assertTrue(r3.auth.ensureSession().isFailure)
                assertEquals(AuthStatus.SIGNED_OUT, r3.auth.status()); assertNotNull(s3.secure[AuthKeys.HELD_SLOT_KEYS[0]])
                // autoRestoreHeldGuest=false → mint while T < K
                val s4 = RecordingStore(); s4.seedHeld(0, heldSlotJson("g", "rG", heldAt = 30))
                val r4 = Rig(store = s4, autoRestoreHeldGuest = false)
                r4.transport.enqueue("/auth-service/anonymous", sessionEnvelope(user("fresh", true), jwt("fresh", "s"), "rF"))
                assertEquals("fresh", r4.auth.ensureSession().getOrThrow().id)
                assertEquals(0, r4.transport.count("/auth-service/token/refresh"))
            }
        },
        "mint.cap_no_eligible" to {
            runBlocking {
                val store = RecordingStore()
                for (i in 0 until 5) store.seedHeld(i, heldSlotJson("g$i", "r$i", heldAt = i.toLong(), autoRestore = false))
                val rig = Rig(store = store)
                val mark = store.writes.size
                val r = rig.auth.ensureSession()
                assertTrue(r.exceptionOrNull() is SendoraCloudAuthError.HeldGuestLimit)
                assertEquals("nothing mutated", mark, store.writes.size)
                assertEquals("no network", 0, rig.transport.requests.size)
                assertEquals(AuthStatus.SIGNED_OUT, rig.auth.status())
            }
        },
        "mint.force_new_at_cap" to {
            runBlocking {
                // T == K from ANONYMOUS (4 held + the current guest) and from SIGNED_OUT (5 held)
                val s1 = RecordingStore(); for (i in 0 until 4) s1.seedHeld(i, heldSlotJson("g$i", "r$i", heldAt = i.toLong()))
                val r1 = anonymousRig(store = s1)
                val mark = s1.writes.size
                assertTrue(r1.auth.signInAnonymously(forceNew = true).exceptionOrNull() is SendoraCloudAuthError.HeldGuestLimit)
                assertEquals(mark, s1.writes.size); assertEquals(0, r1.transport.requests.size)
                assertEquals(uA.id, r1.auth.currentUser?.id)
                val s2 = RecordingStore(); for (i in 0 until 5) s2.seedHeld(i, heldSlotJson("g$i", "r$i", heldAt = i.toLong()))
                val r2 = Rig(store = s2)
                assertTrue(r2.auth.signInAnonymously(forceNew = true).exceptionOrNull() is SendoraCloudAuthError.HeldGuestLimit)
                assertEquals(0, r2.transport.requests.size)
            }
        },
        "mint.noop_over_session" to {
            runBlocking {
                for (rig in listOf(anonymousRig(), identifiedRig())) {
                    val before = rig.auth.currentUser
                    assertEquals(before, rig.auth.signInAnonymously().getOrThrow())
                    assertEquals("no network", 0, rig.transport.requests.size)
                    assertEquals(emptyList<String>(), rig.eventNames)
                    assertEquals(0, rig.store.writes.size)
                }
            }
        },
        "mint.force_new_holds_guest" to {
            runBlocking {
                val rig = anonymousRig()
                rig.transport.enqueue("/auth-service/anonymous", sessionEnvelope(user("fresh", true), jwt("fresh", "s"), "rF"))
                assertEquals("fresh", rig.auth.signInAnonymously(forceNew = true).getOrThrow().id)
                assertEquals(listOf("guest_held", "signed_in"), rig.eventNames)
                assertEquals(uA.id, (rig.events[0] as AuthStateChange.GuestHeld).userId)
                assertEquals(1, (rig.events[0] as AuthStateChange.GuestHeld).count)
                val slot = rig.store.heldJson(0)!!
                assertEquals(uA.id, slot.getString("userId")); assertEquals("rA", slot.getString("refreshToken")); assertEquals(PROJECT_A, slot.getString("project"))
                assertTrue("the slot lands under a LITERAL secure key — every written key is declared", rig.store.writes.filter { it.tier == "secure" }.all { it.key in AuthKeys.SECURE_KEYS })
                val heldWrite = rig.store.writes.indexOfFirst { it.key == AuthKeys.HELD_SLOT_KEYS[0] }
                val currentWrite = rig.store.writes.indexOfFirst { it.key == AuthKeys.REFRESH }
                assertTrue("the slot is written FIRST", heldWrite in 0 until currentWrite)
                assertEquals("B15 report is fire-and-forget after the hold", "rA", rig.transport.sent("/auth-service/guest/held").single().body!!["refreshToken"])
            }
        },
        "withheld.reject" to {
            runBlocking {
                for ((event, drive) in REJECTED_IN_WITHHELD_DRIVERS) {
                    val rig = withheldRig()
                    val r = drive(rig.auth)
                    val err = r.exceptionOrNull() as? SendoraCloudAuthError ?: throw AssertionError("$event did not fail")
                    assertEquals("$event rejects SESSION_WITHHELD", "SESSION_WITHHELD", err.code)
                    assertEquals(SendoraCloudAuthErrorKind.CONFIG, err.kind); assertFalse(err.retryable)
                    assertEquals("$event: NO network", 0, rig.transport.requests.size)
                    assertEquals("$event: NO write", emptyList<StoreWrite>(), rig.store.writes)
                    assertEquals(AuthStatus.WITHHELD, rig.auth.status())
                }
                val rig = withheldRig()
                assertNull("getAccessToken null in withheld", rig.auth.getAccessToken())
                assertNull(rig.auth.accessToken); assertNull(rig.auth.getRefreshToken())
                assertEquals("no refresh in withheld", 0, rig.transport.requests.size)
            }
        },
        "withheld.recompute" to {
            val rig = withheldRig()
            assertEquals(AuthStatus.WITHHELD, rig.auth.status())
            // Re-init with the matching key over the SAME untouched bytes → the coherent-match row.
            val again = Rig(store = rig.store, expectedProjectId = PROJECT_B)
            assertEquals("nothing was persisted, so nothing needs migrating", AuthStatus.ANONYMOUS, again.auth.status())
            assertEquals(uA.id, again.auth.currentUser?.id)
            // And with no key at all (rollback / guard off).
            assertEquals(AuthStatus.ANONYMOUS, Rig(store = withheldRig().store).auth.status())
        },
        "withheld.discard" to {
            runBlocking {
                // ⚠ Converted (s58.415, zero guest-loss G4): the withheld GUEST (another project's) used to be cleared and its
                // token revoked. It is now MOVED to a held slot {autoRestore:false, project, origin} — confirmed — and never
                // revoked; an IDENTIFIED withheld session keeps the old row (clear + revoke).
                for (viaSignOut in listOf(false, true)) {
                    val rig = withheldRig()
                    val before = rig.store.snapshot()
                    if (viaSignOut) rig.auth.signOut() else assertEquals(true, rig.auth.discardWithheld().getOrThrow())
                    assertEquals(AuthStatus.SIGNED_OUT, rig.auth.status())
                    assertEquals("clears EXACTLY the slot's keys (+ the ONE held slot it moved to)", (AuthKeys.SLOT_KEYS + AuthKeys.HELD_SLOT_KEYS[1]).toSet(), rig.store.writes.map { it.key }.toSet())
                    val held = rig.store.heldJson(1)!!
                    assertEquals("rA", held.getString("refreshToken")); assertEquals(uA.id, held.getString("userId"))
                    assertFalse("never auto-restored", held.getBoolean("autoRestore")); assertEquals(PROJECT_B, held.getString("project"))
                    assertEquals("its access token rides along (accessTokenHint)", jwt(uA.id, "sid-A", project = PROJECT_B), held.getString("accessToken"))
                    assertEquals("held slots KEPT", before["secure:" + AuthKeys.HELD_SLOT_KEYS[0]], rig.store.secure[AuthKeys.HELD_SLOT_KEYS[0]])
                    assertEquals("NEVER revoked, nothing sent", emptyList<SentRequest>(), rig.transport.requests)
                    assertEquals("(s58.415, C5) guest_held before signed_out", emitNames(it), rig.eventNames)
                    assertEquals(uA.id, (rig.events[0] as AuthStateChange.GuestHeld).userId)
                    assertEquals(AuthSignedOutReason.USER, (rig.events[1] as AuthStateChange.SignedOut).reason)
                    assertEquals("keeps user_id + queue (no parent wipe)", emptyList<AuthWipeEffects>(), rig.wipes)
                }
                // No free held slot → stays WITHHELD, HELD_GUEST_LIMIT, nothing written, nothing sent.
                val full = withheldRig(heldSlots = 5)
                val before = full.store.snapshot()
                assertEquals("HELD_GUEST_LIMIT", full.auth.discardWithheld().code())
                assertEquals(AuthStatus.WITHHELD, full.auth.status()); assertEquals(before, full.store.snapshot()); assertEquals(0, full.transport.requests.size)
                // A hold that does not reach the disk: STORAGE_UNAVAILABLE, still withheld, the slot rolled back.
                val torn = withheldRig(); torn.store.durable = { k -> !k.startsWith("auth_held_") }
                assertEquals("STORAGE_UNAVAILABLE", torn.auth.discardWithheld().code())
                assertEquals(AuthStatus.WITHHELD, torn.auth.status()); assertNull(torn.store.secure[AuthKeys.HELD_SLOT_KEYS[1]])
                // An IDENTIFIED withheld session: clear EXACTLY the slot's keys + fire-and-forget revoke (unchanged).
                val idw = identifiedWithheldRig()
                assertEquals(true, idw.auth.discardWithheld().getOrThrow())
                assertEquals(AuthKeys.SLOT_KEYS.toSet(), idw.store.writes.map { w -> w.key }.toSet())
                assertEquals("rB", idw.transport.sent("/auth-service/token/revoke").single().body!!["refreshToken"])
                assertEquals(listOf("signed_out"), idw.eventNames)
            }
        },
        "link.upgrade_from_anonymous" to {
            runBlocking {
                // typed link(): user_updated{link}, same sub, rotated pair installed
                val rig = anonymousRig()
                val promoted = uA.copy(isAnonymous = false, email = "a@x.io")
                rig.transport.enqueue("/auth-service/me/link/email", sessionEnvelope(promoted, jwt(uA.id, "sid-A", anonymous = false), "rA2", extra = mapOf("upgraded" to true, "alreadyLinked" to false, "linked" to mapOf("method" to "password"))))
                val r = rig.auth.link(Credential.Password("a@x.io", "pw")).getOrThrow() as LinkResult.Done
                assertTrue(r.upgraded); assertFalse(r.alreadyLinked)
                val req = rig.transport.sent("/auth-service/me/link/email").single()
                assertEquals("Bearer ${tokA()}", req.headers!!["Authorization"])
                assertTrue("INV-3: no guest hint", req.body!!.keys.none { it in NO_HINT_FIELDS })
                assertEquals(listOf("user_updated"), rig.eventNames)
                assertEquals(AuthStatus.IDENTIFIED, rig.auth.status()); assertEquals(uA.id, rig.auth.currentUser?.id)
                assertEquals("rA2", rig.auth.getRefreshToken())
                // legacy signature (signUp): ONE signed_in{link}, never both
                val rig2 = anonymousRig()
                rig2.transport.enqueue("/auth-service/me/link/email", sessionEnvelope(promoted, jwt(uA.id, "sid-A", anonymous = false), "rA2", extra = mapOf("upgraded" to true, "alreadyLinked" to false)))
                assertEquals(uA.id, rig2.auth.signUp("a@x.io", "pw").getOrThrow().id)
                assertEquals(listOf("signed_in"), rig2.eventNames)
                assertEquals(AuthSignedInCause.LINK, (rig2.events.single() as AuthStateChange.SignedIn).cause)
                assertEquals(0, rig2.transport.count("/auth-service/upgrade"))
                // 409 → typed credential_in_use, nothing mutated
                val rig3 = anonymousRig()
                rig3.transport.enqueue("/auth-service/me/link/email", errorEnvelope("CREDENTIAL_IN_USE", 409, details = mapOf("provider" to "password", "collision" to "email")))
                val cu = rig3.auth.link(Credential.Password("a@x.io", "pw")).getOrThrow() as LinkResult.CredentialInUse
                assertEquals("password", cu.provider); assertEquals(LinkCollision.EMAIL, cu.collision)
                assertEquals(0, rig3.store.writes.size); assertEquals(AuthStatus.ANONYMOUS, rig3.auth.status()); assertEquals(emptyList<String>(), rig3.eventNames)
            }
        },
        "link.over_identified" to {
            runBlocking {
                // alreadyLinked → no event, no write, no revoke
                val rig = identifiedRig()
                rig.transport.enqueue("/auth-service/me/link/play-games", okEnvelope(mapOf("user" to userMap(uB), "alreadyLinked" to true, "linked" to mapOf("method" to "playgames"))))
                val done = rig.auth.link(Credential.PlayGames("code")).getOrThrow() as LinkResult.Done
                assertTrue(done.alreadyLinked); assertFalse(done.upgraded)
                assertEquals(emptyList<String>(), rig.eventNames); assertEquals(0, rig.store.writes.size)
                assertEquals(listOf("/auth-service/me/link/play-games"), rig.transport.requests.map { it.path })
                // attached → user_updated{link}, user installed, NO token rotation
                val rig2 = identifiedRig()
                rig2.transport.enqueue("/auth-service/me/link/social", okEnvelope(mapOf("user" to userMap(uB.copy(name = "B")), "alreadyLinked" to false)))
                val r2 = rig2.auth.link(Credential.Social("google", idToken = "id")).getOrThrow() as LinkResult.Done
                assertFalse(r2.alreadyLinked); assertFalse(r2.upgraded)
                assertEquals(listOf("user_updated"), rig2.eventNames)
                assertEquals("rB", rig2.auth.getRefreshToken()); assertEquals("B", rig2.auth.currentUser?.name)
                // 409 → typed, nothing mutated; 403 → typed recent_auth_required, nothing mutated; NEVER /login
                val rig3 = identifiedRig()
                rig3.transport.enqueue("/auth-service/me/link/play-games", errorEnvelope("CREDENTIAL_IN_USE", 409, details = mapOf("provider" to "playgames", "collision" to "identity")))
                assertTrue(rig3.auth.link(Credential.PlayGames("code")).getOrThrow() is LinkResult.CredentialInUse)
                rig3.transport.enqueue("/auth-service/me/link/play-games", errorEnvelope("RECENT_AUTH_REQUIRED", 403))
                assertTrue(rig3.auth.link(Credential.PlayGames("code")).getOrThrow() is LinkResult.RecentAuthRequired)
                assertEquals(0, rig3.store.writes.size); assertEquals(emptyList<String>(), rig3.eventNames)
                assertTrue("INV-14: link never reaches a sign-in route", rig3.transport.requests.none { it.path.startsWith("/auth-service/login") })
                // the legacy wrapper with link = true over identified → the same LINK route, throws the typed kinds
                rig3.transport.enqueue("/auth-service/me/link/play-games", errorEnvelope("RECENT_AUTH_REQUIRED", 403))
                val legacy = rig3.auth.signInWithPlayGames("code", link = true)
                assertEquals(SendoraCloudAuthErrorKind.RECENT_AUTH_REQUIRED, (legacy.exceptionOrNull() as SendoraCloudAuthError).kind)
                assertTrue(rig3.transport.requests.none { it.path.startsWith("/auth-service/login") })
            }
        },
        "link.signed_out_is_sign_in" to {
            runBlocking {
                val rig = signedOutRig()
                rig.transport.enqueue("/auth-service/login/social", sessionEnvelope(uB, tokB(), "rB"))
                assertEquals(uB.id, rig.auth.loginSocial("google", idToken = "id", link = true).getOrThrow().id)
                val req = rig.transport.requests.single()
                assertEquals("/auth-service/login/social", req.path)
                assertNull("no Bearer — nothing to attach to", req.headers)
                assertTrue(req.body!!.keys.none { it in NO_HINT_FIELDS })
                assertEquals(listOf("signed_in"), rig.eventNames)
                assertEquals(AuthSignedInCause.SIGN_IN, (rig.events.single() as AuthStateChange.SignedIn).cause)
            }
        },
        "sign_in.switch" to {
            runBlocking {
                // from a guest: HOLD (post-refresh tokens) then ONE signed_in, no signed_out
                val rig = anonymousRig()
                rig.transport.enqueue("/auth-service/login", sessionEnvelope(uB, tokB(), "rB"))
                val r = rig.auth.signInWith(Credential.Password("b@x.io", "pw")).getOrThrow() as SignInResult.Done
                assertEquals(PreviousSession(uA.id, true, held = true), r.previous)
                assertEquals(mapOf("email" to "b@x.io", "password" to "pw"), rig.transport.sent("/auth-service/login").single().body)
                assertEquals(listOf("guest_held", "signed_in"), rig.eventNames)
                assertEquals(AuthSignedInCause.SIGN_IN, (rig.events[1] as AuthStateChange.SignedIn).cause)
                assertEquals("rA", rig.store.heldJson(0)!!.getString("refreshToken"))
                assertEquals(AuthStatus.IDENTIFIED, rig.auth.status())
                // identified → different identified: revoke of the previous refresh, nothing held
                val rig2 = identifiedRig()
                rig2.transport.enqueue("/auth-service/login", sessionEnvelope(uC, jwt(uC.id, "sid-C", anonymous = false), "rC"))
                val r2 = rig2.auth.signInWith(Credential.Password("c@x.io", "pw")).getOrThrow() as SignInResult.Done
                assertEquals(PreviousSession(uB.id, false, held = false), r2.previous)
                assertEquals("rB", rig2.transport.sent("/auth-service/token/revoke").single().body!!["refreshToken"])
                assertEquals(listOf("signed_in"), rig2.eventNames)
                assertEquals(0, rig2.auth.heldGuests().size)
                // mfaRequired → state unchanged
                val rig3 = anonymousRig()
                rig3.transport.enqueue("/auth-service/login", okEnvelope(mapOf("mfaRequired" to true, "mfaChallengeToken" to "ch", "user" to mapOf("id" to uB.id))))
                val mfa = rig3.auth.signInWith(Credential.Password("b@x.io", "pw")).getOrThrow() as SignInResult.MfaRequired
                assertEquals("ch", mfa.challengeToken); assertEquals(AuthStatus.ANONYMOUS, rig3.auth.status()); assertEquals(0, rig3.store.writes.size)
                rig3.transport.enqueue("/auth-service/mfa/challenge", sessionEnvelope(uB, tokB(), "rB"))
                assertTrue(mfa.verify("123456").getOrThrow() is SignInResult.Done)
                assertEquals(mapOf("challengeToken" to "ch", "code" to "123456"), rig3.transport.sent("/auth-service/mfa/challenge").single().body)
                // any failure → nothing changes
                val rig4 = anonymousRig()
                rig4.transport.enqueue("/auth-service/login", errorEnvelope("INVALID_CREDENTIALS", 401))
                assertTrue(rig4.auth.signIn("b@x.io", "bad").isFailure)
                assertEquals(0, rig4.store.writes.size); assertEquals(AuthStatus.ANONYMOUS, rig4.auth.status()); assertEquals(emptyList<String>(), rig4.eventNames)
                // interleaving: a refresh in flight during the sign-in → the HOLD records the POST-refresh token
                interleavingProbe()
            }
        },
        "sign_in.cas_mismatch" to {
            runBlocking {
                val rig = anonymousRig()
                val gate = Gate()
                rig.transport.on("/auth-service/login") { gate.await(); sessionEnvelope(uB, tokB(), "rB") }
                // ⚠ Converted (s58.415, G1): `deleted` — the one verdict that still clears a GUEST outright (any other is
                // quarantined first, `refresh_dead.current_guest_quarantine`).
                rig.transport.enqueue("/auth-service/token/refresh", deadRefresh("deleted"))
                val signIn = async(Dispatchers.Default) { rig.auth.signIn("b@x.io", "pw") }
                withTimeout(5_000) { gate.opened.await() }
                // the guest's refresh dies in the background while /login is in flight
                rig.auth.getAccessToken(forceRefresh = true)
                assertEquals(AuthStatus.SIGNED_OUT, rig.auth.status())
                gate.release()
                val r = withTimeout(5_000) { signIn.await() }
                assertTrue("the result is DROPPED", r.exceptionOrNull() is SendoraCloudAuthError.Superseded)
                assertEquals(AuthStatus.SIGNED_OUT, rig.auth.status())
                assertEquals("server session B is revoked, not left live", "rB", rig.transport.sent("/auth-service/token/revoke").single().body!!["refreshToken"])
                assertEquals(listOf("signed_out"), rig.eventNames)
            }
        },
        "refresh_ok.current_match" to {
            runBlocking {
                val rig = anonymousRig()
                rig.transport.enqueue("/auth-service/token/refresh", refreshEnvelope(uA, tokA(), "rA'"))
                assertEquals(tokA(), rig.auth.getAccessToken(forceRefresh = true))
                assertEquals("rA'", rig.store.secure[AuthKeys.REFRESH]); assertEquals("rA'", rig.auth.getRefreshToken())
                assertEquals("a rotation is not a transition", emptyList<String>(), rig.eventNames)
                // gap-fill from UNKNOWN: recovering an identity the SDK had none of is
                // the 4.12.0 SignedIn with NO cause (RN `recover` parity, 1.29.0) — not
                // user_updated, which is reserved for a user object that changed
                // under a session that already had one.
                val limbo = limboRig()
                limbo.transport.enqueue("/auth-service/token/refresh", refreshEnvelope(uA, tokA(), "rA'"))
                limbo.auth.getAccessToken()
                assertEquals(AuthStatus.ANONYMOUS, limbo.auth.status())
                assertEquals(listOf("signed_in"), limbo.eventNames)
                assertNull((limbo.events.single() as AuthStateChange.SignedIn).cause)
                assertEquals(listOf(uA.id), limbo.identityChanges)
                // the user object changed under a live session → user_updated{refresh}
                val live = anonymousRig()
                live.transport.enqueue("/auth-service/token/refresh", refreshEnvelope(uA.copy(email = "new@x.io"), tokA(), "rA'"))
                live.auth.getAccessToken(forceRefresh = true)
                assertEquals(listOf("user_updated"), live.eventNames)
                assertEquals(AuthUserUpdatedCause.REFRESH, (live.events.single() as AuthStateChange.UserUpdated).cause)
            }
        },
        "refresh_ok.current_mismatch_withhold" to {
            runBlocking {
                val rig = anonymousRig(expectedProjectId = PROJECT_A)
                rig.transport.enqueue("/auth-service/token/refresh", refreshEnvelope(uA.copy(project = PROJECT_B), jwt(uA.id, "sid-A", project = PROJECT_B), "rA'"))
                assertNull(rig.auth.getAccessToken(forceRefresh = true))
                assertEquals(AuthStatus.WITHHELD, rig.auth.status())
                // rev 3: the INV-16 refresh marker is part of the refresh (written before, removed once the pair confirmed).
                assertEquals("persist the rotated pair and NOTHING else", setOf(AuthKeys.ACCESS, AuthKeys.REFRESH, AuthKeys.EXPIRES, AuthKeys.SESSION, AuthKeys.REFRESH_INFLIGHT), rig.store.writes.map { it.key }.toSet())
                assertNull("the marker is gone once the rotated pair confirmed", rig.store.plain[AuthKeys.REFRESH_INFLIGHT])
                assertEquals("rA'", rig.store.secure[AuthKeys.REFRESH])
                assertNull("in-memory user uninstalled", rig.auth.currentUser)
                assertEquals("stop the cron", 1, rig.cron.disarms)
                assertEquals(1, rig.withheldHooks)
                assertEquals(listOf("session_withheld"), rig.eventNames)
                val e = rig.events.single() as AuthStateChange.SessionWithheld
                assertEquals(PROJECT_A, e.expectedProjectId); assertEquals(PROJECT_B, e.actualProjectId); assertEquals(uA.id, e.userId)
                assertEquals("no user_id removal", emptyList<AuthWipeEffects>(), rig.wipes)
            }
        },
        "refresh_ok.held_slot" to {
            runBlocking {
                val rig = identifiedRig()
                rig.store.seedHeld(0, heldSlotJson("g1", "rG1", heldAt = 10))
                val r = Rig(store = rig.store)
                r.transport.on("/auth-service/token/refresh") { req ->
                    assertEquals("the held token is the one presented", "rG1", req.body!!["refreshToken"])
                    // CAS PER SLOT: at this moment the slot still holds rG1
                    assertEquals("rG1", r.store.heldJson(0)!!.getString("refreshToken"))
                    refreshEnvelope(user("g1", true), jwt("g1", "sid-g1"), "rG1'")
                }
                r.transport.on("/auth-service/merge") { req ->
                    assertEquals("the rotation is PERSISTED into the slot BEFORE /merge", "rG1'", r.store.heldJson(0)!!.getString("refreshToken"))
                    assertEquals("rG1'", req.body!!["anonymousRefreshToken"]); assertEquals("rB", req.body!!["targetRefreshToken"])
                    okEnvelope(mapOf("mergedUserId" to uB.id, "deletedAnonymousId" to "g1", "eventsReassigned" to 3, "tokens" to mapOf("accessToken" to tokB("sid-B2"), "refreshToken" to "rB2", "expiresIn" to 900)))
                }
                val claim = r.auth.claimHeldGuest("g1").getOrThrow()
                assertEquals(3, claim.stats.eventsReassigned)
                assertEquals("the proactive cron never refreshes a held guest", listOf("/auth-service/token/refresh", "/auth-service/merge"), r.transport.requests.map { it.path })
                // a rotation whose `sent` matches a held slot after its slot moved on → DROPPED
                assertNull(r.store.secure[AuthKeys.HELD_SLOT_KEYS[0]])
            }
        },
        "refresh_ok.unrouted_drop" to {
            runBlocking {
                // ⚠ Pin converted back (step-2, decision C): a GUEST again too. Under J.1 a guest's signOut() held it, so its
                // late rotation was ROUTED to the held slot; now its token is dropped, so the late rotation is DROPPED.
                for (rig in listOf(identifiedRig(), anonymousRig())) {
                    val gate = Gate()
                    val u = rig.auth.currentUser!!
                    rig.transport.on("/auth-service/token/refresh") { gate.await(); refreshEnvelope(u, if (u.isAnonymous) tokA() else tokB(), "late'") }
                    val refresh = async(Dispatchers.Default) { rig.auth.getAccessToken(forceRefresh = true) }
                    withTimeout(5_000) { gate.opened.await() }
                    rig.auth.signOut()
                    assertEquals(AuthStatus.SIGNED_OUT, rig.auth.status())
                    val mark = rig.store.writes.size
                    gate.release()
                    assertNull(withTimeout(5_000) { refresh.await() })
                    assertEquals("a refresh that landed after signOut installs NOTHING (P16)", mark, rig.store.writes.size)
                    assertEquals(AuthStatus.SIGNED_OUT, rig.auth.status()); assertNull(rig.store.secure[AuthKeys.REFRESH])
                    assertTrue("nothing held", rig.auth.getHeldGuests().isEmpty())
                }
            }
        },
        "refresh_dead.current" to {
            runBlocking {
                // 4.26.1: `reason` is SESSION_EXPIRED for EVERY dead verdict (4.25.0's value — a listener
                // matching it must still see "deleted elsewhere" / "revoked"); the server's detail is the
                // separate `endReason`, null iff the server sent none.
                // ⚠ Pin converted (rev 3, decision D; s58.415, G1): a GUEST on anything but a server-confirmed `deleted` is
                // refresh_dead.current_guest_quarantine — those verdicts drive an IDENTIFIED account here; a guest is driven
                // only with `deleted` (+ the guest `deleted` case runs once more below with the hint asserted).
                for ((endReason, expected) in listOf("revoked" to AuthSignedOutReason.SESSION_EXPIRED, "deleted" to AuthSignedOutReason.SESSION_EXPIRED, "evicted" to AuthSignedOutReason.SESSION_EXPIRED, "expired" to AuthSignedOutReason.SESSION_EXPIRED, "reuse" to AuthSignedOutReason.SESSION_EXPIRED, "unknown" to AuthSignedOutReason.SESSION_EXPIRED, null to AuthSignedOutReason.SESSION_EXPIRED)) {
                    val rig = if (endReason == "deleted") anonymousRig() else identifiedRig()
                    rig.transport.enqueue("/auth-service/token/refresh", deadRefresh(endReason))
                    assertNull(rig.auth.getAccessToken(forceRefresh = true))
                    assertEquals(AuthStatus.SIGNED_OUT, rig.auth.status())
                    assertEquals(listOf("signed_out"), rig.eventNames)
                    assertEquals("endReason=$endReason", expected, (rig.events.single() as AuthStateChange.SignedOut).reason)
                    assertEquals("SignedOut.endReason carries the server's verdict", endReason, (rig.events.single() as AuthStateChange.SignedOut).endReason)
                    assertEquals("stop the cron", 1, rig.cron.disarms)
                    assertFalse("no anon-id rotation", rig.wipes.single().rotateDeviceId)
                    assertNull(rig.store.secure[AuthKeys.REFRESH]); assertNull(rig.store.secure[AuthKeys.SESSION])
                }
                // (s58.415, G2) the guest's refresh carried its access token as accessTokenHint.
                val hinted = anonymousRig(); hinted.transport.enqueue("/auth-service/token/refresh", deadRefresh("deleted"))
                hinted.auth.getAccessToken(forceRefresh = true)
                assertEquals(tokA(), hinted.transport.sent("/auth-service/token/refresh").single().body!!["accessTokenHint"])
                assertNull("deleted → nothing kept", hinted.store.secure[AuthKeys.QUARANTINE_SLOT_KEYS[0]])
                // from UNKNOWN: the gap-fill died → signed_out, never a mint
                val limbo = limboRig()
                limbo.transport.enqueue("/auth-service/token/refresh", deadRefresh("deleted"))
                assertTrue(limbo.auth.ensureSession().isSuccess.not() || limbo.transport.count("/auth-service/anonymous") <= 1)
                assertEquals(listOf("signed_out"), limbo.eventNames.filter { it == "signed_out" })
            }
        },
        "refresh_dead.held_slot" to {
            runBlocking {
                // ⚠ Converted (s58.415, G1): `revoked` / `expired` released the slot before; ONLY `deleted` does now, and every
                // other verdict MOVES the token to a free quarantine slot (confirmed), then releases the held slot by occupant.
                for ((endReason, released) in listOf("deleted" to true, "revoked" to false, "expired" to false, "reuse" to false, "unknown" to false, null to false)) {
                    val store = RecordingStore(); store.seedHeld(0, heldSlotJson("g1", "rG1", heldAt = 10, accessToken = "at-g1"))
                    val rig = Rig(store = store)
                    rig.transport.enqueue("/auth-service/token/refresh", deadRefresh(endReason))
                    val r = rig.auth.restoreHeldGuest("g1")
                    assertEquals("(G2) the slot's access token rides as accessTokenHint", "at-g1", rig.transport.sent("/auth-service/token/refresh").single().body!!["accessTokenHint"])
                    assertNull(store.secure[AuthKeys.HELD_SLOT_KEYS[0]])
                    if (released) {
                        assertTrue("$endReason releases", r.exceptionOrNull() is SendoraCloudAuthError.HeldGuestGone)
                        assertEquals(listOf("guest_released"), rig.eventNames)
                        val e = rig.events.single() as AuthStateChange.GuestReleased
                        assertEquals(GuestReleasedReason.DEAD, e.reason); assertEquals(endReason, e.endReason); assertEquals("g1", e.userId)
                        assertNull(store.secure[AuthKeys.QUARANTINE_SLOT_KEYS[0]])
                    } else {
                        val err = r.exceptionOrNull() as SendoraCloudAuthError
                        assertTrue("$endReason: retryable restore_failed", err is SendoraCloudAuthError.RestoreFailed && err.retryable)
                        // (s58.415, Batch C5) guest_released{quarantined, endReason} THEN guest_quarantined{userId, endReason}.
                        assertEquals(listOf("guest_released", "guest_quarantined"), rig.eventNames)
                        val rel = rig.events[0] as AuthStateChange.GuestReleased
                        assertEquals(GuestReleasedReason.QUARANTINED, rel.reason); assertEquals(endReason, rel.endReason)
                        assertEquals(endReason ?: "unknown", (rig.events[1] as AuthStateChange.GuestQuarantined).endReason)
                        val q = JSONObject(store.secure[AuthKeys.QUARANTINE_SLOT_KEYS[0]] as String)
                        assertEquals("rG1", q.getString("refreshToken")); assertEquals("g1", q.getString("userId")); assertEquals("at-g1", q.getString("accessToken"))
                        assertEquals(listOf("g1"), rig.auth.getQuarantinedGuests().map { g -> g.userId })
                        val qIdx = store.writes.indexOfFirst { w -> w.key == AuthKeys.QUARANTINE_SLOT_KEYS[0] && w.value != null }
                        val relIdx = store.writes.indexOfFirst { w -> w.key == AuthKeys.HELD_SLOT_KEYS[0] && w.value == null }
                        assertTrue("quarantined FIRST, then the held slot released", qIdx in 0 until relIdx)
                    }
                }
                // No free quarantine slot → the held slot is KEPT with autoRestore:false (confirmed); never presented again by
                // auto-restore / ensureSession().
                val store = RecordingStore(); store.seedHeld(0, heldSlotJson("g1", "rG1", heldAt = 10))
                for (i in 0 until 3) store.secure[AuthKeys.QUARANTINE_SLOT_KEYS[i]] = qrec("q$i", "rq$i", at = i.toLong())
                val rig = Rig(store = store)
                rig.transport.enqueue("/auth-service/token/refresh", deadRefresh("revoked"))
                assertTrue(rig.auth.restoreHeldGuest("g1").exceptionOrNull() is SendoraCloudAuthError.RestoreFailed)
                assertFalse(store.heldJson(0)!!.getBoolean("autoRestore")); assertEquals("rG1", store.heldJson(0)!!.getString("refreshToken"))
                assertEquals("the full quarantine is untouched", listOf("q0", "q1", "q2"), (0 until 3).map { i -> JSONObject(store.secure[AuthKeys.QUARANTINE_SLOT_KEYS[i]] as String).getString("userId") })
                assertEquals(emptyList<String>(), rig.eventNames)
                rig.transport.enqueue("/auth-service/anonymous", sessionEnvelope(user("fresh", true), jwt("fresh", "s"), "rF"))
                assertEquals("ensureSession() mints — the kept slot is never presented again", "fresh", rig.auth.ensureSession().getOrThrow().id)
                assertEquals(1, rig.transport.count("/auth-service/token/refresh"))
            }
        },
        "refresh_transient.backoff" to {
            runBlocking {
                for (response in listOf(null, errorEnvelope("RATE_LIMIT_EXCEEDED", 429), errorEnvelope("INTERNAL", 500), errorEnvelope("UNAUTHORIZED", 401))) {
                    val rig = anonymousRig()
                    rig.transport.enqueue("/auth-service/token/refresh", response)
                    assertNull(rig.auth.getAccessToken(forceRefresh = true))
                    assertEquals("NO identity change", AuthStatus.ANONYMOUS, rig.auth.status())
                    // rev 3: the only write is the INV-16 marker, and it is KEPT (the server may have rotated); a grace
                    // retry with the SAME token is armed.
                    assertEquals("rA", rig.auth.getRefreshToken()); assertEquals(emptyList<String>(), rig.eventNames)
                    assertEquals(emptyList<StoreWrite>(), rig.store.writes.filter { it.key != AuthKeys.REFRESH_INFLIGHT })
                    assertNotNull(rig.store.plain[AuthKeys.REFRESH_INFLIGHT]); assertEquals(1, rig.scheduler.pending)
                }
            }
        },
        "sign_out.local_first" to {
            runBlocking {
                // ⚠ Pin converted back (step-2, operator decision C 2026-10-26, replaces J.1): a GUEST and an ACCOUNT sign
                // out the same way — the guest's token is dropped (clear + revoke), never held. Rev 3 had narrowed this row
                // to identified (the guest went to the removed `sign_out.guest_holds`).
                for ((who, rig) in listOf("guest" to anonymousRig(), "account" to identifiedRig())) {
                    val sent = rig.auth.getRefreshToken()!!
                    rig.store.seedHeld(0, heldSlotJson("g1", "rG1", heldAt = 10))
                    val r = Rig(store = rig.store)
                    r.transport.on("/auth-service/token/revoke") { null } // the revoke hangs/fails — the user is still out
                    r.auth.signOut()
                    assertEquals(AuthStatus.SIGNED_OUT, r.auth.status())
                    assertNull("$who: cleared immediately (local-first)", r.store.secure[AuthKeys.REFRESH]); assertNull(r.store.secure[AuthKeys.SESSION])
                    assertEquals("$who: signed_out{reason:'user'} ONLY (no guest_held)", emitNames(it), r.eventNames)
                    assertEquals(AuthSignedOutReason.USER, (r.events.single() as AuthStateChange.SignedOut).reason)
                    assertEquals("$who: fire-and-forget revoke of ITS token", sent, r.transport.sent("/auth-service/token/revoke").single().body!!["refreshToken"])
                    assertEquals("$who: a plain signOut() never erases server-side", 0, r.transport.count("/auth-service/guest/discard"))
                    assertEquals(AuthWipeEffects(rotateDeviceId = true, clearQueue = false, clearUserId = true), r.wipes.single())
                    assertNotNull("KEEP held slots", r.store.secure[AuthKeys.HELD_SLOT_KEYS[0]])
                    assertEquals("$who: nothing new is held", listOf("g1"), r.auth.getHeldGuests().map { g -> g.userId })
                    assertTrue(r.store.writes.none { w -> w.key.startsWith("auth_held_") })
                }
                // RESET on a guest is the same sign-out row (+ the queue): dropped and revoked, never held.
                val r3 = anonymousRig(); r3.auth.resetSession(includeHeldGuests = false)
                assertNull(r3.store.heldJson(0)); assertEquals("rA", r3.transport.sent("/auth-service/token/revoke").single().body!!["refreshToken"])
            }
        },
        "delete.account" to {
            runBlocking {
                val rig = identifiedRig()
                rig.store.seedHeld(0, heldSlotJson("g1", "rG1", heldAt = 10))
                val r = Rig(store = rig.store)
                r.transport.enqueue("/auth-service/me", okEnvelope(mapOf("status" to "purged", "graceDays" to 0)))
                val res = r.auth.deleteAccount().getOrThrow()
                assertEquals("purged", res.status); assertEquals("result carries heldGuests: n", 1, res.heldGuests)
                assertEquals(AuthStatus.SIGNED_OUT, r.auth.status())
                assertEquals(listOf("signed_out"), r.eventNames); assertEquals(AuthSignedOutReason.ACCOUNT_DELETED, (r.events.single() as AuthStateChange.SignedOut).reason)
                assertEquals(AuthWipeEffects(rotateDeviceId = true, clearQueue = true, clearUserId = true), r.wipes.single())
                assertFalse("stamp autoRestore:false", r.store.heldJson(0)!!.getBoolean("autoRestore"))
                assertEquals("never touches a held guest server-side by default", 0, r.transport.count("/auth-service/guest/discard"))
                // integrator test 9: the next boot mints fresh — no auto-restore after account_deleted
                val next = Rig(store = r.store)
                next.transport.enqueue("/auth-service/anonymous", sessionEnvelope(user("fresh", true), jwt("fresh", "s"), "rF"))
                assertEquals("fresh", next.auth.ensureSession().getOrThrow().id)
                assertEquals(0, next.transport.count("/auth-service/token/refresh"))
                assertEquals("still held, explicit restore only", 1, next.auth.heldGuests().size)
                // alsoDiscardHeldGuests: DISCARD per slot AFTER the 2xx; a failed slot stays held and is reported
                val s2 = RecordingStore(); s2.seedLegacySession(uB, tokB(), "rB", 2_000_000_000_000L)
                s2.seedHeld(0, heldSlotJson("ok", "rOk", heldAt = 1)); s2.seedHeld(1, heldSlotJson("bad", "rBad", heldAt = 2))
                val r2 = Rig(store = s2)
                r2.transport.enqueue("/auth-service/me", okEnvelope(mapOf("status" to "purged")))
                r2.transport.on("/auth-service/guest/discard") { req -> if (req.body!!["refreshToken"] == "rOk") okEnvelope(mapOf("status" to "purged")) else null }
                val res2 = r2.auth.deleteAccount(alsoDiscardHeldGuests = true).getOrThrow()
                assertEquals(listOf("bad"), res2.heldGuestDiscardFailures); assertEquals(1, res2.heldGuests)
                assertTrue(r2.transport.requests.indexOfFirst { it.path == "/auth-service/me" } < r2.transport.requests.indexOfFirst { it.path == "/auth-service/guest/discard" })
            }
        },
        "claim.held_guest" to {
            runBlocking {
                val rig = identifiedRig()
                rig.store.seedHeld(0, heldSlotJson("g1", "rG1", heldAt = 10))
                val r = Rig(store = rig.store)
                r.transport.enqueue("/auth-service/token/refresh", refreshEnvelope(user("g1", true), jwt("g1", "sid-g1"), "rG1'"))
                r.transport.enqueue("/auth-service/merge", okEnvelope(mapOf("mergedUserId" to uB.id, "deletedAnonymousId" to "g1", "tokens" to mapOf("accessToken" to tokB("sid-B"), "refreshToken" to "rB2", "expiresIn" to 900))))
                val claim = r.auth.claimHeldGuest().getOrThrow()
                assertEquals(uB.id, claim.user.id); assertEquals("g1", claim.stats.deletedAnonymousId)
                assertEquals(listOf("user_updated", "guest_released"), r.eventNames)
                assertEquals(AuthUserUpdatedCause.MERGE, (r.events[0] as AuthStateChange.UserUpdated).cause)
                assertEquals(GuestReleasedReason.CLAIMED, (r.events[1] as AuthStateChange.GuestReleased).reason)
                assertEquals("install the rotated target pair", "rB2", r.auth.getRefreshToken())
                assertNull(r.store.secure[AuthKeys.HELD_SLOT_KEYS[0]])
                // dead held → release {dead}, abort before /merge
                val s2 = RecordingStore(); s2.seedLegacySession(uB, tokB(), "rB", 2_000_000_000_000L); s2.seedHeld(0, heldSlotJson("g1", "rG1", heldAt = 10))
                val r2 = Rig(store = s2)
                r2.transport.enqueue("/auth-service/token/refresh", deadRefresh("deleted"))
                assertTrue(r2.auth.claimHeldGuest("g1").exceptionOrNull() is SendoraCloudAuthError.HeldGuestGone)
                assertEquals(0, r2.transport.count("/auth-service/merge")); assertEquals(listOf("guest_released"), r2.eventNames)
                // no-arg with two held → AMBIGUOUS_HELD_GUEST, nothing mutated
                val s3 = RecordingStore(); s3.seedLegacySession(uB, tokB(), "rB", 2_000_000_000_000L)
                s3.seedHeld(0, heldSlotJson("g1", "rG1", heldAt = 10)); s3.seedHeld(1, heldSlotJson("g2", "rG2", heldAt = 20))
                val r3 = Rig(store = s3)
                val m3 = s3.writes.size // the boot write-forward of the legacy seed is not the verb's
                val amb = r3.auth.claimHeldGuest().exceptionOrNull() as SendoraCloudAuthError
                assertEquals("AMBIGUOUS_HELD_GUEST", amb.code); assertEquals(0, r3.transport.requests.size); assertEquals("no-arg destructive verb with 2 held mutates nothing", m3, s3.writes.size)
            }
        },
        "restore.held_guest" to {
            runBlocking {
                // from SIGNED_OUT: signed_in{restore} then guest_released{restored}; current installed BEFORE the slot is removed
                val store = RecordingStore(); store.seedHeld(0, heldSlotJson("g1", "rG1", heldAt = 10))
                val rig = Rig(store = store)
                rig.transport.enqueue("/auth-service/token/refresh", refreshEnvelope(user("g1", true), jwt("g1", "sid-g1"), "rG1'"))
                assertEquals("g1", rig.auth.restoreHeldGuest().getOrThrow().id)
                assertEquals(emitNames(it), rig.eventNames)
                assertEquals(listOf("signed_in", "guest_released"), rig.eventNames)
                assertEquals(AuthSignedInCause.RESTORE, (rig.events[0] as AuthStateChange.SignedIn).cause)
                val installIdx = store.writes.indexOfFirst { it.key == AuthKeys.REFRESH && it.value == "rG1'" }
                val removeIdx = store.writes.indexOfLast { it.key == AuthKeys.HELD_SLOT_KEYS[0] && it.value == null }
                assertTrue("install the held record as current BEFORE removing the slot", installIdx in 0 until removeIdx)
                assertEquals(AuthStatus.ANONYMOUS, rig.auth.status())
                // from IDENTIFIED: the identified session is revoked fire-and-forget
                val s2 = RecordingStore(); s2.seedLegacySession(uB, tokB(), "rB", 2_000_000_000_000L); s2.seedHeld(0, heldSlotJson("g1", "rG1", heldAt = 10))
                val r2 = Rig(store = s2)
                r2.transport.enqueue("/auth-service/token/refresh", refreshEnvelope(user("g1", true), jwt("g1", "sid-g1"), "rG1'"))
                assertEquals("g1", r2.auth.restoreHeldGuest("g1").getOrThrow().id)
                assertEquals("rB", r2.transport.sent("/auth-service/token/revoke").single().body!!["refreshToken"])
                assertEquals(0, r2.auth.heldGuests().size)
                // project check FIRST (client-side) → HeldGuestProjectMismatch, no network, slot kept
                val s3 = RecordingStore(); s3.seedHeld(0, heldSlotJson("g1", "rG1", heldAt = 10, project = PROJECT_B))
                val r3 = Rig(store = s3, projectId = PROJECT_A)
                assertTrue(r3.auth.restoreHeldGuest("g1").exceptionOrNull() is SendoraCloudAuthError.HeldGuestProjectMismatch)
                assertEquals(0, r3.transport.requests.size); assertNotNull(s3.secure[AuthKeys.HELD_SLOT_KEYS[0]])
            }
        },
        "restore.over_anonymous_holds_current" to {
            runBlocking {
                val rig = anonymousRig()
                rig.store.seedHeld(1, heldSlotJson("g1", "rG1", heldAt = 10))
                val r = Rig(store = rig.store)
                r.transport.enqueue("/auth-service/token/refresh", refreshEnvelope(user("g1", true), jwt("g1", "sid-g1"), "rG1'"))
                assertEquals("g1", r.auth.restoreHeldGuest("g1").getOrThrow().id)
                assertEquals(listOf("guest_held", "signed_in", "guest_released"), r.eventNames)
                val holdIdx = r.store.writes.indexOfFirst { it.key == AuthKeys.HELD_SLOT_KEYS[0] && it.value != null }
                val installIdx = r.store.writes.indexOfFirst { it.key == AuthKeys.REFRESH && it.value == "rG1'" }
                val releaseIdx = r.store.writes.indexOfLast { it.key == AuthKeys.HELD_SLOT_KEYS[1] && it.value == null }
                assertTrue("HOLD the current guest FIRST, then install, then release — T unchanged", holdIdx in 0 until installIdx && installIdx < releaseIdx)
                assertEquals(uA.id, r.store.heldJson(0)!!.getString("userId"))
                assertEquals(1, r.auth.heldGuests().size)
            }
        },
        "discard.held_guest" to {
            runBlocking {
                for ((response, released) in listOf(okEnvelope(mapOf("userId" to "g1", "status" to "purged")) to true, errorEnvelope("NOT_FOUND", 404) to true, errorEnvelope("INTERNAL", 500) to false, null to false)) {
                    val store = RecordingStore(); store.seedHeld(0, heldSlotJson("g1", "rG1", heldAt = 10))
                    val rig = Rig(store = store)
                    rig.transport.enqueue("/auth-service/guest/discard", response)
                    val r = rig.auth.discardHeldGuest()
                    assertEquals("rG1", rig.transport.sent("/auth-service/guest/discard").single().body!!["refreshToken"])
                    assertEquals(released, r.isSuccess)
                    assertEquals("released=$released", released, store.secure[AuthKeys.HELD_SLOT_KEYS[0]] == null)
                    assertEquals(if (released) listOf("guest_released") else emptyList(), rig.eventNames)
                }
                val s2 = RecordingStore(); s2.seedHeld(0, heldSlotJson("g1", "rG1", heldAt = 10)); s2.seedHeld(1, heldSlotJson("g2", "rG2", heldAt = 20))
                val r2 = Rig(store = s2)
                assertEquals("AMBIGUOUS_HELD_GUEST", r2.auth.discardHeldGuest().code()); assertEquals(0, r2.transport.requests.size)
            }
        },
        "reset.keeps_held" to {
            runBlocking {
                val s = RecordingStore(); s.seedLegacySession(uB, tokB(), "rB", 2_000_000_000_000L)
                s.seedHeld(0, heldSlotJson("g1", "rG1", heldAt = 10)); s.seedHeld(1, heldSlotJson("g2", "rG2", heldAt = 20))
                val rig = Rig(store = s)
                rig.auth.resetSession(includeHeldGuests = false)
                assertEquals(AuthStatus.SIGNED_OUT, rig.auth.status())
                assertEquals(2, rig.auth.heldGuests().size)
                assertEquals(AuthWipeEffects(rotateDeviceId = true, clearQueue = true, clearUserId = true), rig.wipes.single())
                assertEquals(listOf("signed_out"), rig.eventNames)
                rig.auth.resetSession(includeHeldGuests = true)
                assertEquals(0, rig.auth.heldGuests().size)
                assertEquals(listOf("guest_released", "guest_released"), rig.eventNames.drop(1))
                assertTrue(rig.events.drop(1).all { (it as AuthStateChange.GuestReleased).reason == GuestReleasedReason.RESET })
                assertEquals("NO server delete", 0, rig.transport.count("/auth-service/guest/discard"))
                // in withheld: RESET = DISCARD_WITHHELD + queue clear
                // ⚠ Converted (s58.415, G4): the withheld GUEST is moved to a held slot (never revoked) — 1 + 1 held now.
                val w = withheldRig()
                w.auth.resetSession(includeHeldGuests = false)
                assertEquals(AuthStatus.SIGNED_OUT, w.auth.status()); assertTrue(w.wipes.single().clearQueue); assertEquals(2, w.auth.heldGuests().size)
                assertEquals(0, w.transport.count("/auth-service/token/revoke"))
            }
        },
        // ── ADR-033 rev 3 §3.8 — durability ────────────────────────────────────
        "hydrate.read_error" to {
            runBlocking {
                // INV-17: the refresh token's READ errors (a value the encrypted store cannot decrypt right now). It IS on disk.
                val store = RecordingStore(); store.seedLegacySession(uA, tokA(), "rA", 2_000_000_000_000L)
                store.readErrors += AuthKeys.REFRESH
                val before = store.snapshot()
                val rig = Rig(store = store)
                assertEquals("a read error → UNKNOWN, never SIGNED_OUT", AuthStatus.UNKNOWN, rig.auth.status())
                val replay = mutableListOf<AuthStateChange>()
                rig.auth.onAuthStateChanged { replay += it }
                assertEquals(emitNames(it), replay.map { e -> e.event })
                val initial = replay.single() as AuthStateChange.Initial
                assertTrue("initial{status:'unknown', storageUnavailable:true}", initial.status == AuthStatus.UNKNOWN && initial.storageUnavailable)
                assertEquals("NOTHING written or removed (no stale-blob clear, no write-forward)", emptyList<StoreWrite>(), store.writes)
                assertEquals(before, store.snapshot())
                assertEquals("no cron", 0, rig.cron.arms)
                // A queued MINT while the device is LOCKED waits the window, then rejects STORAGE_UNAVAILABLE — never a mint
                // over the unreadable session. (step-2 T2: only a LOCKED device keeps the hold; see the permanent case below.)
                rig.unlocked = false
                rig.transport.enqueue("/auth-service/anonymous", sessionEnvelope(user("fresh", true), jwt("fresh", "s"), "rF"))
                val t0 = rig.now
                val err = rig.auth.signInAnonymously().exceptionOrNull() as SendoraCloudAuthError
                assertEquals("STORAGE_UNAVAILABLE", err.code); assertEquals(SendoraCloudAuthErrorKind.NETWORK, err.kind); assertTrue(err.retryable)
                assertTrue("it waited the fixture's queue window", rig.now - t0 >= fixture.getLong("storageUnavailableQueueMs"))
                assertEquals(0, rig.transport.count("/auth-service/anonymous")); assertEquals(emptyList<StoreWrite>(), store.writes)
                // Every other session-installing verb queues the same way.
                assertEquals("STORAGE_UNAVAILABLE", rig.auth.signIn("b@x.io", "pw").code()); assertEquals(0, rig.transport.requests.size)
                rig.unlocked = true
                // The device unlocks: the next verb re-reads and the ORIGINAL guest is the session, nothing minted.
                store.readErrors.clear()
                assertEquals(uA.id, rig.auth.ensureSession().getOrThrow().id)
                assertEquals(AuthStatus.ANONYMOUS, rig.auth.status()); assertEquals(0, rig.transport.count("/auth-service/anonymous"))
                assertEquals("rA", store.secure[AuthKeys.REFRESH])
                // (step-2 T2) The same read failing for the WHOLE window while the device is UNLOCKED is given up (read as
                // absent). ⚠ Converted (s58.415, Batch C2): the verb no longer proceeds over it — STORAGE_UNAVAILABLE, nothing
                // sent, nothing written (Codex #3: ten seconds do not prove the bytes are not a guest's only credential).
                val sp = RecordingStore(); sp.seedLegacySession(uA, tokA(), "rA-perm", 2_000_000_000_000L); sp.readErrors += AuthKeys.REFRESH
                val rp = Rig(store = sp)
                rp.transport.enqueue("/auth-service/anonymous", sessionEnvelope(user("after-permanent", true), jwt("after-permanent", "s"), "rP"))
                val tp = rp.now
                assertEquals("STORAGE_UNAVAILABLE", rp.auth.signInAnonymously().code())
                assertTrue(rp.now - tp >= fixture.getLong("storageUnavailableQueueMs")); assertEquals(0, rp.transport.count("/auth-service/anonymous"))
                assertEquals("the unreadable token untouched", "rA-perm", sp.secure[AuthKeys.REFRESH])
                // A held slot whose read errors is RESERVED: not listed, never handed to a new hold, byte-identical.
                val s2 = RecordingStore(); s2.seedLegacySession(uA, tokA(), "rA", 2_000_000_000_000L)
                s2.seedHeld(0, heldSlotJson("x", "rX", heldAt = 1)); s2.readErrors += AuthKeys.HELD_SLOT_KEYS[0]
                val r2 = Rig(store = s2)
                assertEquals(AuthStatus.ANONYMOUS, r2.auth.status()); assertTrue(r2.auth.getHeldGuests().isEmpty())
                r2.transport.enqueue("/auth-service/anonymous", sessionEnvelope(user("g2", true), jwt("g2", "s2"), "rG2"))
                r2.auth.signInAnonymously(forceNew = true).getOrThrow()
                assertEquals(heldSlotJson("x", "rX", heldAt = 1), s2.secure[AuthKeys.HELD_SLOT_KEYS[0]])
                assertEquals("the hold skipped the unreadable slot 0", uA.id, s2.heldJson(1)!!.getString("userId"))
                // …and it counts toward T: 2 more holds fill the cap (reserved + 3 held + current = K).
                for (i in 3..4) {
                    r2.transport.enqueue("/auth-service/anonymous", sessionEnvelope(user("g$i", true), jwt("g$i", "s$i"), "rG$i"))
                    r2.auth.signInAnonymously(forceNew = true).getOrThrow()
                }
                assertTrue("T counts the reserved slot", r2.auth.signInAnonymously(forceNew = true).exceptionOrNull() is SendoraCloudAuthError.HeldGuestLimit)
                assertEquals(heldSlotJson("x", "rX", heldAt = 1), s2.secure[AuthKeys.HELD_SLOT_KEYS[0]])
            }
        },
        "hydrate.refresh_inflight" to {
            runBlocking {
                val store = RecordingStore(); store.seedLegacySession(uA, tokA(), "rA", 2_000_000_000_000L)
                store.plain[AuthKeys.REFRESH_INFLIGHT] = """{"v":1,"sid":"sid-A","startedAt":1}"""
                val rig = Rig(store = store)
                assertEquals("installed as hydrate.coherent_match does", AuthStatus.ANONYMOUS, rig.auth.status())
                val replay = mutableListOf<AuthStateChange>()
                rig.auth.onAuthStateChanged { replay += it }
                assertEquals("initial", replay.first().event)
                rig.transport.on("/auth-service/token/refresh") { req -> refreshEnvelope(uA, tokA(), "${req.body!!["refreshToken"]}-rot") }
                assertEquals("a refresh is scheduled AT ONCE (not left to the cron)", listOf(rig.now), rig.scheduler.dueTimes)
                rig.scheduler.runDue()
                assertEquals("refreshed with the token on disk", listOf("rA"), rig.transport.sent("/auth-service/token/refresh").map { r -> r.body!!["refreshToken"] })
                assertEquals("rA-rot", store.secure[AuthKeys.REFRESH])
                assertNull("the marker is removed once the rotated pair confirmed", store.plain[AuthKeys.REFRESH_INFLIGHT])
                // No marker → no hydrate-time refresh (the cron decides).
                val s2 = RecordingStore(); s2.seedLegacySession(uA, tokA(), "rA", 2_000_000_000_000L)
                assertEquals(0, Rig(store = s2).scheduler.pending)
                // A marker with no session left is dropped.
                val s3 = RecordingStore(); s3.plain[AuthKeys.REFRESH_INFLIGHT] = "{}"
                Rig(store = s3); assertNull(s3.plain[AuthKeys.REFRESH_INFLIGHT])
            }
        },
        "refresh_ok.write_failed" to {
            runBlocking {
                val rig = anonymousRig()
                rig.transport.on("/auth-service/token/refresh") { req -> refreshEnvelope(uA, tokA(), "${req.body!!["refreshToken"]}-rot") }
                // The secure session record never confirms (disk full mid-rotation); the plain-tier marker does.
                rig.store.durable = { it == AuthKeys.REFRESH_INFLIGHT }
                assertNotNull("the session keeps working on the in-memory pending commit", rig.auth.getAccessToken(forceRefresh = true))
                assertEquals(AuthStatus.ANONYMOUS, rig.auth.status()); assertEquals("rA-rot", rig.auth.getRefreshToken())
                assertNotNull("the marker is KEPT while the write is unconfirmed", rig.store.plain[AuthKeys.REFRESH_INFLIGHT])
                assertEquals(emitNames(it), rig.eventNames)
                // The store recovers: the next tick retries the WRITE — never a second rotation.
                rig.store.durable = { true }
                (rig.cron.tick ?: error("cron not armed"))()
                assertNull("the retried write confirmed → marker removed", rig.store.plain[AuthKeys.REFRESH_INFLIGHT])
                assertEquals("rA-rot", rig.store.secure[AuthKeys.REFRESH])
                assertEquals("exactly ONE /token/refresh", 1, rig.transport.count("/auth-service/token/refresh"))
                // …and an identity verb lands a pending commit BEFORE it builds on the session.
                val r2 = anonymousRig()
                r2.transport.on("/auth-service/token/refresh") { req -> refreshEnvelope(uA, tokA(), "${req.body!!["refreshToken"]}-rot") }
                r2.store.durable = { it == AuthKeys.REFRESH_INFLIGHT }
                r2.auth.getAccessToken(forceRefresh = true)
                r2.store.durable = { true }
                r2.transport.enqueue("/auth-service/login", sessionEnvelope(uB, tokB(), "rB"))
                r2.auth.signIn("b@x.io", "pw").getOrThrow()
                assertEquals("the held guest carries R2, which reached the disk first", "rA-rot", r2.store.heldJson(0)!!.getString("refreshToken"))
                assertNull(r2.store.plain[AuthKeys.REFRESH_INFLIGHT])
                // A marker that cannot be written ABORTS the refresh: nothing is sent.
                val r3 = anonymousRig(); r3.store.durable = { it != AuthKeys.REFRESH_INFLIGHT }
                assertNull(r3.auth.getAccessToken(forceRefresh = true)); assertEquals(0, r3.transport.count("/auth-service/token/refresh"))
            }
        },
        "refresh_outcome_unknown.retry" to {
            runBlocking {
                val offsets = (0 until fixture.getJSONArray("refreshRetryOffsetsMs").length()).map { i -> fixture.getJSONArray("refreshRetryOffsetsMs").getLong(i) }
                // The answer is lost after the server rotated: the SAME token is retried at the first offset.
                val rig = anonymousRig()
                var n = 0
                rig.transport.on("/auth-service/token/refresh") { if (++n == 1) null else refreshEnvelope(uA, tokA(), "rA-rot") }
                val t0 = rig.now
                assertNull(rig.auth.getAccessToken(forceRefresh = true))
                assertEquals("NO identity change", AuthStatus.ANONYMOUS, rig.auth.status()); assertEquals("rA", rig.auth.getRefreshToken())
                assertNotNull("a lost answer keeps the marker", rig.store.plain[AuthKeys.REFRESH_INFLIGHT])
                assertEquals(listOf(t0 + offsets[0]), rig.scheduler.dueTimes)
                rig.scheduler.advance(offsets[0])
                assertEquals(listOf("rA", "rA"), rig.transport.sent("/auth-service/token/refresh").map { r -> r.body!!["refreshToken"] })
                assertEquals("rA-rot", rig.store.secure[AuthKeys.REFRESH]); assertNull(rig.store.plain[AuthKeys.REFRESH_INFLIGHT])
                assertEquals(emitNames(it), rig.eventNames)
                // Every attempt lost: one per offset FROM THE FIRST ATTEMPT, inside the deadline, then the cron.
                val r2 = anonymousRig()
                val at = mutableListOf<Long>()
                r2.transport.on("/auth-service/token/refresh") { at += r2.now; null }
                val s0 = r2.now
                r2.auth.getAccessToken(forceRefresh = true)
                r2.scheduler.advance(10 * 60_000L)
                assertEquals(listOf(0L) + offsets, at.map { t -> t - s0 })
                assertTrue(offsets.last() <= fixture.getLong("refreshRetryDeadlineMs"))
                assertEquals(AuthStatus.ANONYMOUS, r2.auth.status()); assertEquals(0, r2.scheduler.pending)
            }
        },
        "refresh_dead.current_guest_quarantine" to {
            runBlocking {
                val rig = anonymousRig()
                rig.transport.enqueue("/auth-service/token/refresh", deadRefresh("reuse"))
                assertNull(rig.auth.getAccessToken(forceRefresh = true))
                assertEquals(AuthStatus.SIGNED_OUT, rig.auth.status())
                assertEquals(emitNames(it), rig.eventNames)
                assertEquals(listOf("guest_quarantined", "signed_out"), rig.eventNames)
                val q = rig.events[0] as AuthStateChange.GuestQuarantined
                assertEquals(uA.id, q.userId); assertEquals("reuse", q.endReason)
                val so = rig.events[1] as AuthStateChange.SignedOut
                assertEquals(AuthSignedOutReason.SESSION_EXPIRED, so.reason); assertEquals("reuse", so.endReason)
                val slot = JSONObject(rig.store.secure[AuthKeys.QUARANTINE_SLOT_KEYS[0]] as String)
                assertEquals(1, slot.getInt("v")); assertEquals(uA.id, slot.getString("userId")); assertEquals("rA", slot.getString("refreshToken")); assertEquals(PROJECT_A, slot.getString("project"))
                val qIdx = rig.store.writes.indexOfFirst { w -> w.key == AuthKeys.QUARANTINE_SLOT_KEYS[0] && w.value != null }
                val clearIdx = rig.store.writes.indexOfFirst { w -> w.key == AuthKeys.REFRESH && w.value == null }
                assertTrue("the quarantine slot is written FIRST, then the session clears", qIdx in 0 until clearIdx)
                assertEquals("stop the cron", 1, rig.cron.disarms); assertFalse("no anon-id rotation", rig.wipes.single().rotateDeviceId)
                assertTrue("NOT held — not counted in T", rig.auth.getHeldGuests().isEmpty())
                assertEquals(listOf(uA.id), rig.auth.getQuarantinedGuests().map { g -> g.userId })
                // Never auto-restored, never refreshed in the background: the next ensureSession() mints fresh.
                rig.transport.enqueue("/auth-service/anonymous", sessionEnvelope(user("fresh", true), jwt("fresh", "s"), "rF"))
                assertEquals("fresh", rig.auth.ensureSession().getOrThrow().id)
                assertEquals(1, rig.transport.count("/auth-service/token/refresh")); assertNotNull(rig.store.secure[AuthKeys.QUARANTINE_SLOT_KEYS[0]])
                // Not in T: a current guest + 3 held + 3 quarantined is T = 4 < K — a forceNew mint (which needs a free
                // held slot for the current guest) still goes through.
                val s2 = RecordingStore(); s2.seedLegacySession(uA, tokA(), "rA", 2_000_000_000_000L)
                for (i in 0 until 3) s2.secure[AuthKeys.QUARANTINE_SLOT_KEYS[i]] = qrec("q$i", "rq$i", at = i.toLong())
                for (i in 0 until 3) s2.seedHeld(i, heldSlotJson("h$i", "rh$i", heldAt = i.toLong(), autoRestore = false))
                val r2 = Rig(store = s2)
                r2.transport.enqueue("/auth-service/anonymous", sessionEnvelope(user("m", true), jwt("m", "s"), "rM"))
                assertEquals("quarantine slots are not counted in T", "m", r2.auth.signInAnonymously(forceNew = true).getOrThrow().id)
                // A quarantine write that does not confirm clears NOTHING.
                val r3 = anonymousRig(); r3.store.durable = { k -> !k.startsWith("auth_quarantine_") }
                r3.transport.enqueue("/auth-service/token/refresh", deadRefresh("reuse"))
                r3.auth.getAccessToken(forceRefresh = true)
                assertEquals(AuthStatus.ANONYMOUS, r3.auth.status()); assertEquals("rA", r3.store.secure[AuthKeys.REFRESH]); assertEquals(emptyList<String>(), r3.eventNames)
                // ⚠ Converted (s58.415): all Q full → NOTHING is overwritten (the oldest may still be recoverable, ADR-036
                // amended) — it used to overwrite the oldest readable slot. The session is KEPT and the refresh backs off (T6);
                // a torn (reserved) slot is never touched either.
                val s4 = RecordingStore(); s4.seedLegacySession(uA, tokA(), "rA", 2_000_000_000_000L)
                s4.secure[AuthKeys.QUARANTINE_SLOT_KEYS[0]] = "{ torn"
                s4.secure[AuthKeys.QUARANTINE_SLOT_KEYS[1]] = qrec("old", "rOld", at = 1)
                s4.secure[AuthKeys.QUARANTINE_SLOT_KEYS[2]] = qrec("new", "rNew", at = 9)
                val before4 = s4.snapshot()
                val r4 = Rig(store = s4)
                r4.transport.enqueue("/auth-service/token/refresh", deadRefresh("reuse"))
                r4.auth.getAccessToken(forceRefresh = true)
                assertEquals(AuthStatus.ANONYMOUS, r4.auth.status()); assertEquals("rA", s4.secure[AuthKeys.REFRESH])
                for (k in AuthKeys.QUARANTINE_SLOT_KEYS) assertEquals("$k untouched", before4["secure:$k"], s4.secure[k])
                assertEquals(emptyList<String>(), r4.eventNames)
                assertNull("…and it backs off (no immediate re-send)", r4.auth.getAccessToken(forceRefresh = true)); assertEquals(1, r4.transport.count("/auth-service/token/refresh"))
                // (s58.415, G1) EVERY dead verdict but `deleted` quarantines a guest — with its endReason in both events.
                for (reason in listOf("revoked", "expired", "unknown", null)) {
                    val g = anonymousRig()
                    g.transport.enqueue("/auth-service/token/refresh", deadRefresh(reason))
                    g.auth.getAccessToken(forceRefresh = true)
                    assertEquals("$reason", listOf("guest_quarantined", "signed_out"), g.eventNames)
                    assertEquals(reason ?: "unknown", (g.events[0] as AuthStateChange.GuestQuarantined).endReason)
                    assertEquals(reason, (g.events[1] as AuthStateChange.SignedOut).endReason)
                    val q = JSONObject(g.store.secure[AuthKeys.QUARANTINE_SLOT_KEYS[0]] as String)
                    assertEquals("rA", q.getString("refreshToken")); assertEquals("(G2) the access token is kept with it", tokA(), q.getString("accessToken"))
                }
                // (s58.415) An owner the SDK cannot determine (UNKNOWN: no readable user, no access token) is treated as a
                // guest: quarantined under `unknown:<16 hex of sha256(refreshToken)>`.
                val limbo = limboRig()
                limbo.transport.enqueue("/auth-service/token/refresh", deadRefresh("reuse"))
                limbo.auth.ensureSession()
                val lq = JSONObject(limbo.store.secure[AuthKeys.QUARANTINE_SLOT_KEYS[0]] as String)
                assertEquals("rA", lq.getString("refreshToken"))
                assertEquals(com.sendoracloud.sdk.internal.unknownOccupant("rA"), lq.getString("userId"))
                assertTrue(lq.getString("userId").matches(Regex("unknown:[0-9a-f]{16}")))
                // An IDENTIFIED account (readable claim says so) on reuse still clears (FS6 boundary).
                val idr = identifiedRig(); idr.transport.enqueue("/auth-service/token/refresh", deadRefresh("reuse"))
                idr.auth.getAccessToken(forceRefresh = true)
                assertEquals(listOf("signed_out"), idr.eventNames); assertNull(idr.store.secure[AuthKeys.QUARANTINE_SLOT_KEYS[0]])
            }
        },
        // ⚠ `sign_out.guest_holds` was REMOVED from the fixture (operator decision C, 2026-10-26): a guest's plain
        // signOut() drops its token like an account's (`sign_out.local_first` drives both). Its J.1 assertions (held with
        // autoRestore:false, no revoke, a hold that does not confirm throws STORAGE_UNAVAILABLE) are gone with it.
        "sign_out.deferred_unreadable" to {
            runBlocking {
                // T9: storage unreadable → delete NOTHING, never throw, run the sign-out once storage is readable.
                val store = RecordingStore(); store.seedLegacySession(uA, tokA(), "rA", 2_000_000_000_000L)
                store.readErrors += AuthKeys.REFRESH
                val rig = Rig(store = store)
                assertEquals("precondition: unknown{storageUnavailable}", AuthStatus.UNKNOWN, rig.auth.status())
                val before = store.snapshot()
                rig.auth.signOut() // must not throw
                assertEquals("signOut() deletes NOTHING while unreadable", before, store.snapshot())
                assertEquals("…sends nothing", 0, rig.transport.requests.size); assertEquals("…emits nothing", emptyList<String>(), rig.eventNames)
                assertTrue("…and wipes nothing", rig.wipes.isEmpty())
                // The device unlocks; the next re-read runs the deferred sign-out.
                store.readErrors.clear()
                assertTrue(rig.auth.recoverStorage())
                rig.scheduler.runDue()
                assertEquals(AuthStatus.SIGNED_OUT, rig.auth.status()); assertNull(store.secure[AuthKeys.REFRESH])
                assertEquals("rA", rig.transport.sent("/auth-service/token/revoke").single().body!!["refreshToken"])
                assertEquals("ONE signed_out{reason:'user'} — no signed_in for the recovered session first", listOf("signed_out"), rig.eventNames)
                assertEquals(AuthSignedOutReason.USER, (rig.events.single() as AuthStateChange.SignedOut).reason)
                // signOut(discardGuest = true) while unreadable: an erasure is never deferred silently — typed, nothing changed.
                val s2 = RecordingStore(); s2.seedLegacySession(uA, tokA(), "rA", 2_000_000_000_000L); s2.readErrors += AuthKeys.REFRESH
                val r2 = Rig(store = s2)
                val before2 = s2.snapshot()
                assertEquals("STORAGE_UNAVAILABLE", (runCatching { r2.auth.signOut(discardGuest = true) }.exceptionOrNull() as? SendoraCloudAuthError)?.code)
                assertEquals(before2, s2.snapshot()); assertEquals(0, r2.transport.requests.size)
                // LIMBO_A (a readable token, an unreadable user): cleared + revoked at once.
                val limbo = limboRig()
                limbo.auth.signOut()
                assertEquals(AuthStatus.SIGNED_OUT, limbo.auth.status()); assertNull(limbo.store.secure[AuthKeys.REFRESH])
                assertEquals("rA", limbo.transport.sent("/auth-service/token/revoke").single().body!!["refreshToken"])
                assertEquals(listOf("signed_out"), limbo.eventNames)
            }
        },
        "sign_out.discard_guest" to {
            runBlocking {
                for (response in listOf(okEnvelope(mapOf("userId" to uA.id, "status" to "purged")), errorEnvelope("NOT_FOUND", 404))) {
                    val rig = anonymousRig()
                    rig.transport.enqueue("/auth-service/guest/discard", response)
                    rig.auth.signOut(discardGuest = true)
                    assertEquals("rA", rig.transport.sent("/auth-service/guest/discard").single().body!!["refreshToken"])
                    assertTrue("nothing held", rig.auth.getHeldGuests().isEmpty() && rig.store.heldJson(0) == null)
                    assertEquals("erased → nothing to revoke", 0, rig.transport.count("/auth-service/token/revoke"))
                    assertEquals(emitNames(it), rig.eventNames); assertEquals(AuthSignedOutReason.USER, (rig.events.single() as AuthStateChange.SignedOut).reason)
                    assertEquals(AuthStatus.SIGNED_OUT, rig.auth.status())
                }
                // A refused discard still clears locally, revokes, then throws.
                val r2 = anonymousRig()
                r2.transport.enqueue("/auth-service/guest/discard", errorEnvelope("INTERNAL", 500))
                val e = runCatching { r2.auth.signOut(discardGuest = true) }.exceptionOrNull()
                assertTrue(e is SendoraCloudAuthError); assertEquals(AuthStatus.SIGNED_OUT, r2.auth.status())
                assertEquals("rA", r2.transport.sent("/auth-service/token/revoke").single().body!!["refreshToken"])
                // A plain signOut() never reaches /guest/discard; over an identified session the flag changes nothing.
                val r3 = identifiedRig(); r3.auth.signOut(discardGuest = true)
                assertEquals(0, r3.transport.count("/auth-service/guest/discard")); assertEquals("rB", r3.transport.sent("/auth-service/token/revoke").single().body!!["refreshToken"])
            }
        },
        "recover_quarantined.as_restore" to {
            runBlocking {
                // OK → installed like a restore, then the slot released (install BEFORE release).
                val s = RecordingStore(); s.secure[AuthKeys.QUARANTINE_SLOT_KEYS[0]] = qrec("qg", "q-rt")
                val rig = Rig(store = s)
                rig.transport.on("/auth-service/token/refresh") { req -> refreshEnvelope(user("qg", true), jwt("qg", "sid-qg"), "${req.body!!["refreshToken"]}-rot") }
                assertEquals(listOf("qg"), rig.auth.getQuarantinedGuests().map { g -> g.userId })
                assertEquals("qg", rig.auth.recoverQuarantinedGuest("qg").getOrThrow().id)
                assertEquals(AuthStatus.ANONYMOUS, rig.auth.status()); assertEquals("q-rt-rot", s.secure[AuthKeys.REFRESH])
                assertEquals(listOf("signed_in", "guest_released"), rig.eventNames)
                assertEquals(AuthSignedInCause.RESTORE, (rig.events[0] as AuthStateChange.SignedIn).cause)
                assertEquals(GuestReleasedReason.RESTORED, (rig.events[1] as AuthStateChange.GuestReleased).reason)
                val installIdx = s.writes.indexOfFirst { w -> w.key == AuthKeys.REFRESH && w.value == "q-rt-rot" }
                val releaseIdx = s.writes.indexOfLast { w -> w.key == AuthKeys.QUARANTINE_SLOT_KEYS[0] && w.value == null }
                assertTrue("install BEFORE release", installIdx in 0 until releaseIdx)
                assertTrue(rig.auth.getQuarantinedGuests().isEmpty())
                // Over a current guest: the current guest is HELD first.
                val s1 = RecordingStore(); s1.seedLegacySession(uA, tokA(), "rA", 2_000_000_000_000L); s1.secure[AuthKeys.QUARANTINE_SLOT_KEYS[0]] = qrec("qg", "q-rt")
                val r1 = Rig(store = s1)
                r1.transport.on("/auth-service/token/refresh") { refreshEnvelope(user("qg", true), jwt("qg", "sid-qg"), "q-rt-rot") }
                r1.auth.recoverQuarantinedGuest("qg").getOrThrow()
                assertEquals(listOf("guest_held", "signed_in", "guest_released"), r1.eventNames); assertEquals(uA.id, s1.heldJson(0)!!.getString("userId"))
                // reuse → KEPT, retryable QUARANTINE_UNRECOVERABLE, no event.
                val s2 = RecordingStore(); s2.secure[AuthKeys.QUARANTINE_SLOT_KEYS[0]] = qrec("qg", "q-rt")
                val r2 = Rig(store = s2); r2.transport.enqueue("/auth-service/token/refresh", deadRefresh("reuse"))
                val e2 = r2.auth.recoverQuarantinedGuest("qg").exceptionOrNull() as SendoraCloudAuthError
                assertEquals("QUARANTINE_UNRECOVERABLE", e2.code); assertTrue(e2.retryable); assertEquals(SendoraCloudAuthErrorKind.SERVER, e2.kind)
                assertNotNull(s2.secure[AuthKeys.QUARANTINE_SLOT_KEYS[0]]); assertEquals(emptyList<String>(), r2.eventNames)
                // deleted → released {dead}, held_guest_gone.
                val s3 = RecordingStore(); s3.secure[AuthKeys.QUARANTINE_SLOT_KEYS[0]] = qrec("qg", "q-rt")
                val r3 = Rig(store = s3); r3.transport.enqueue("/auth-service/token/refresh", deadRefresh("deleted"))
                assertTrue(r3.auth.recoverQuarantinedGuest("qg").exceptionOrNull() is SendoraCloudAuthError.HeldGuestGone)
                assertNull(s3.secure[AuthKeys.QUARANTINE_SLOT_KEYS[0]])
                assertEquals(GuestReleasedReason.DEAD, (r3.events.single() as AuthStateChange.GuestReleased).reason)
                // Unknown id → typed refusal, no network.
                assertEquals("QUARANTINED_GUEST_NOT_FOUND", r3.auth.recoverQuarantinedGuest("nope").code()); assertEquals(1, r3.transport.requests.size)
                // (s58.415, G2) the slot's access token rides as accessTokenHint; (G3) a slot of another origin is never
                // presented — kept, QUARANTINE_UNRECOVERABLE; (G5) a slot naming the CURRENT user → SLOT_IS_CURRENT.
                val s5 = RecordingStore()
                s5.secure[AuthKeys.QUARANTINE_SLOT_KEYS[0]] = JSONObject(qrec("qg", "q-rt")).put("accessToken", "at-q").toString()
                s5.secure[AuthKeys.QUARANTINE_SLOT_KEYS[1]] = JSONObject(qrec("qo", "q-other")).put("origin", "https://elsewhere.example").toString()
                val r5 = Rig(store = s5, origin = "https://api.sendoracloud.com"); r5.transport.enqueue("/auth-service/token/refresh", deadRefresh("reuse"))
                r5.auth.recoverQuarantinedGuest("qg")
                assertEquals("at-q", r5.transport.sent("/auth-service/token/refresh").single().body!!["accessTokenHint"])
                assertEquals("QUARANTINE_UNRECOVERABLE", r5.auth.recoverQuarantinedGuest("qo").code()); assertEquals(1, r5.transport.count("/auth-service/token/refresh"))
                assertNotNull(s5.secure[AuthKeys.QUARANTINE_SLOT_KEYS[1]]); assertEquals(listOf("qg"), r5.auth.getQuarantinedGuests().map { g -> g.userId })
                val s6 = RecordingStore(); s6.seedLegacySession(uA, tokA(), "rA", 2_000_000_000_000L); s6.secure[AuthKeys.QUARANTINE_SLOT_KEYS[0]] = qrec(uA.id, "rA-old")
                val r6 = Rig(store = s6)
                assertEquals("SLOT_IS_CURRENT", r6.auth.recoverQuarantinedGuest(uA.id).code()); assertEquals(0, r6.transport.requests.size)
            }
        },
        "discard_quarantined.slot" to {
            runBlocking {
                for ((response, released) in listOf(okEnvelope(mapOf("status" to "purged")) to true, errorEnvelope("NOT_FOUND", 404) to true, errorEnvelope("INTERNAL", 500) to false, null to false)) {
                    val s = RecordingStore(); s.secure[AuthKeys.QUARANTINE_SLOT_KEYS[0]] = qrec("qg", "q-rt")
                    val rig = Rig(store = s)
                    rig.transport.enqueue("/auth-service/guest/discard", response)
                    val r = rig.auth.discardQuarantinedGuest("qg")
                    assertEquals("q-rt", rig.transport.sent("/auth-service/guest/discard").single().body!!["refreshToken"])
                    assertEquals(released, r.isSuccess)
                    assertEquals("released=$released", released, s.secure[AuthKeys.QUARANTINE_SLOT_KEYS[0]] == null)
                    if (released) {
                        assertEquals(emitNames(it), rig.eventNames)
                        assertEquals(GuestReleasedReason.DISCARDED, (rig.events.single() as AuthStateChange.GuestReleased).reason)
                    } else assertEquals(emptyList<String>(), rig.eventNames)
                }
                n4OccupantCheck()
            }
        },
        "discard_withheld.precondition_false" to {
            runBlocking {
                for (rig in listOf(anonymousRig(), identifiedRig(), signedOutRig(), limboRig())) {
                    val before = rig.store.snapshot()
                    assertEquals(false, rig.auth.discardWithheld().getOrThrow())
                    assertEquals(before, rig.store.snapshot()); assertEquals(0, rig.transport.requests.size)
                }
            }
        },
        "claim.identified_only" to {
            runBlocking {
                for (rig in listOf(anonymousRig(), signedOutRig())) {
                    rig.store.seedHeld(0, heldSlotJson("g1", "rG1", heldAt = 10))
                    val r = Rig(store = rig.store)
                    val mark = r.store.writes.size
                    assertTrue(r.auth.claimHeldGuest("g1").isFailure)
                    assertEquals("never reaches /merge", 0, r.transport.requests.size); assertEquals("nothing mutated", mark, r.store.writes.size)
                }
            }
        },
        "session_verb.pass_through" to {
            runBlocking {
                val rig = anonymousRig()
                rig.transport.enqueue("/auth-service/mfa/disable", errorEnvelope("RECENT_AUTH_REQUIRED", 403))
                val r = rig.auth.disableMfa()
                assertEquals("a refusal surfaces through the Outcome", SendoraCloudAuthErrorKind.RECENT_AUTH_REQUIRED, (r.exceptionOrNull() as SendoraCloudAuthError).kind)
                // Built from the id, exactly as revokeSession() builds it, so the
                // ADR-023 golden's route auto-discovery sees `/sessions/me/<param>`
                // and not a fake literal path.
                val sessionId = "2f9c1d4e-0000-4000-8000-000000000009"
                rig.transport.enqueue("/auth-service/sessions/me/$sessionId", errorEnvelope("NOT_FOUND", 404))
                assertTrue(rig.auth.revokeSession(sessionId).isFailure)
                assertEquals("not a transition", emptyList<String>(), rig.eventNames); assertEquals(AuthStatus.ANONYMOUS, rig.auth.status())
                assertEquals("Bearer ${tokA()}", rig.transport.requests.first().headers!!["Authorization"])
            }
        },
    )

    /** A quarantine slot as persisted (`auth_quarantine_<i>`). */
    private fun qrec(userId: String, refresh: String, at: Long = 5L): String =
        JSONObject().put("v", 1).put("userId", userId).put("sid", "sid-$userId").put("refreshToken", refresh).put("quarantinedAt", at).put("project", PROJECT_A).toString()

    /**
     * N4 (rev 3) — release BY OCCUPANT. Quarantine, behaviourally: a discard is in flight for the OLDEST slot when a
     * `reuse` on the current guest overwrites that very slot; the late 2xx must not empty it. Held, through the
     * commit funnel itself (no public verb can move a held occupant while a mutex-serialized discard is in flight).
     */
    private suspend fun n4OccupantCheck() {
        // ⚠ Converted (s58.415): a full quarantine is never overwritten any more, so a `reuse` can no longer land in the
        // slot a discard is in flight for. The race now shows the other half: the quarantine takes a FREE slot (never the
        // one being discarded), and the late release empties exactly the slot it named. The occupant check itself is
        // driven through the commit funnel below (QuarantineRelease + Release, mismatching occupants dropped).
        val s = RecordingStore(); s.seedLegacySession(uA, tokA(), "rA", 2_000_000_000_000L)
        s.secure[AuthKeys.QUARANTINE_SLOT_KEYS[0]] = qrec("oldest", "rO", at = 1)
        val rig = Rig(store = s)
        val gate = Gate()
        rig.transport.on("/auth-service/guest/discard") { gate.await(); okEnvelope() }
        rig.transport.enqueue("/auth-service/token/refresh", deadRefresh("reuse"))
        val discard = kotlinx.coroutines.CoroutineScope(Dispatchers.Default).async { rig.auth.discardQuarantinedGuest("oldest") }
        withTimeout(5_000) { gate.opened.await() }
        rig.auth.getAccessToken(forceRefresh = true) // reuse on the current guest → a FREE slot (1), never slot 0
        assertEquals("oldest", JSONObject(s.secure[AuthKeys.QUARANTINE_SLOT_KEYS[0]] as String).getString("userId"))
        assertEquals(uA.id, JSONObject(s.secure[AuthKeys.QUARANTINE_SLOT_KEYS[1]] as String).getString("userId"))
        gate.release()
        withTimeout(5_000) { discard.await() }
        assertNull("the discard released exactly the slot it named", s.secure[AuthKeys.QUARANTINE_SLOT_KEYS[0]])
        assertEquals(uA.id, JSONObject(s.secure[AuthKeys.QUARANTINE_SLOT_KEYS[1]] as String).getString("userId"))
        assertEquals(listOf("oldest"), rig.events.filterIsInstance<AuthStateChange.GuestReleased>().map { e -> e.userId })
        // Quarantine: AuthTx.QuarantineRelease names its occupant (userId + quarantinedAt); a mismatch is DROPPED.
        val qTx = Class.forName("com.sendoracloud.sdk.SendoraCloudAuth\$AuthTx\$QuarantineRelease")
        val qCtor = qTx.declaredConstructors.single { c -> c.parameterCount == 6 }.also { c -> c.isAccessible = true }
        val qCommit = SendoraCloudAuth::class.java.declaredMethods.single { m -> m.name == "commit" && m.parameterTypes.singleOrNull() == qTx }.also { m -> m.isAccessible = true }
        qCommit.invoke(rig.auth, qCtor.newInstance(1, "oldest", GuestReleasedReason.DISCARDED, null, null, false))
        assertNotNull("quarantine release by occupant: a mismatching userId is DROPPED", s.secure[AuthKeys.QUARANTINE_SLOT_KEYS[1]])
        // Held: AuthTx.Release names its occupant; a mismatching userId is DROPPED (slot + events untouched).
        val hs = RecordingStore(); hs.seedHeld(0, heldSlotJson("now-here", "rN", heldAt = 1))
        val hr = Rig(store = hs)
        val auth = hr.auth
        val txClass = Class.forName("com.sendoracloud.sdk.SendoraCloudAuth\$AuthTx\$Release")
        // (step-2 T14) 6 parameters: the occupant is named by userId AND heldAt (`null` = userId only).
        val ctor = txClass.declaredConstructors.single { c -> c.parameterCount == 6 }.also { c -> c.isAccessible = true }
        val tx = ctor.newInstance(0, "was-here", GuestReleasedReason.DISCARDED, null, false, null)
        val commit = SendoraCloudAuth::class.java.declaredMethods.single { m -> m.name == "commit" && m.parameterTypes.singleOrNull() == txClass }.also { m -> m.isAccessible = true }
        commit.invoke(auth, tx)
        assertNotNull("held release by occupant: a mismatching userId is DROPPED", hs.secure[AuthKeys.HELD_SLOT_KEYS[0]])
        assertEquals(emptyList<String>(), hr.eventNames)
        val ok = ctor.newInstance(0, "now-here", GuestReleasedReason.DISCARDED, null, false, 1L)
        commit.invoke(auth, ok)
        assertNull("…and the matching occupant IS released", hs.secure[AuthKeys.HELD_SLOT_KEYS[0]])
    }

    /**
     * §3.3 interleaving: a refresh of the guest is in flight when the sign-in
     * starts. The attempt awaits it at START (the `/login` POST is sent only
     * after the rotation landed) and the HOLD records the POST-refresh token.
     */
    private suspend fun interleavingProbe() {
        val rig = anonymousRig()
        val gate = Gate()
        rig.transport.on("/auth-service/token/refresh") { gate.await(); refreshEnvelope(uA, tokA(), "rA'") }
        rig.transport.enqueue("/auth-service/login", sessionEnvelope(uB, tokB(), "rB"))
        val refresh = kotlinx.coroutines.CoroutineScope(Dispatchers.Default).async { rig.auth.getAccessToken(forceRefresh = true) }
        withTimeout(5_000) { gate.opened.await() }
        val signIn = kotlinx.coroutines.CoroutineScope(Dispatchers.Default).async { rig.auth.signIn("b@x.io", "pw") }
        delay(100)
        assertEquals("the sign-in awaits the in-flight refresh at START", 0, rig.transport.count("/auth-service/login"))
        gate.release()
        withTimeout(5_000) { refresh.await(); signIn.await().getOrThrow() }
        val held = rig.store.heldJson(0)!!
        assertEquals("the HOLD carries the post-refresh token", "rA'", held.getString("refreshToken"))
        assertEquals("rA'", held.getString("tokenAtHold"))
        val paths = rig.transport.requests.map { it.path }
        assertTrue(paths.indexOf("/auth-service/token/refresh") < paths.indexOf("/auth-service/login"))
    }

    // ─── s58.360 — a held-slot refresh must come back for the held GUEST ────
    //
    // Before the server fix `/token/refresh` preferred the `sd_rt` cookie over the body, so
    // wherever a cookie jar replayed the signed-in ACCOUNT's cookie the held guest's refresh came
    // back for the ACCOUNT, and committing it overwrote the guest's only token (TapMap, RN on iOS).
    // Parity RN 1.41.2 / web 3.24.2 / iOS 5.4.2: refuse BEFORE the slot write.
    // Mutation that must turn these red: delete the `user.id != guest.userId` early return.

    @Test
    fun s58_360_claimAnsweredForAnotherUser_isRefused_slotKept() = runBlocking {
        val rig = identifiedRig()
        rig.store.seedHeld(0, heldSlotJson("g1", "rG1", heldAt = 10))
        val r = Rig(store = rig.store)
        r.transport.on("/auth-service/token/refresh") { refreshEnvelope(uB, tokB("sid-B-cookie"), "rB-by-cookie") }
        r.transport.on("/auth-service/merge") {
            okEnvelope(mapOf("mergedUserId" to uB.id, "deletedAnonymousId" to "g1", "tokens" to mapOf("accessToken" to tokB("sid-B2"), "refreshToken" to "rB2", "expiresIn" to 900)))
        }
        val res = r.auth.claimHeldGuest("g1")
        assertEquals("HELD_GUEST_IDENTITY_MISMATCH", res.code())
        assertEquals("the guest's slot was overwritten with the account's token", "rG1", r.store.heldJson(0)!!.getString("refreshToken"))
        assertEquals("no /merge after a refused refresh", 0, r.transport.count("/auth-service/merge"))
        assertEquals("the current account session is untouched", "rB", r.store.secure[AuthKeys.REFRESH])
        assertFalse(r.eventNames.contains("guest_released"))
    }

    @Test
    fun s58_360_restoreAnsweredForAnotherUser_isRefused_accountKept() = runBlocking {
        val rig = identifiedRig()
        rig.store.seedHeld(0, heldSlotJson("g1", "rG1", heldAt = 10))
        val r = Rig(store = rig.store)
        r.transport.on("/auth-service/token/refresh") { refreshEnvelope(uB, tokB("sid-B-cookie"), "rB-by-cookie") }
        r.transport.on("/auth-service/token/revoke") { okEnvelope(emptyMap<String, Any?>()) }
        val res = r.auth.restoreHeldGuest("g1")
        assertEquals("HELD_GUEST_IDENTITY_MISMATCH", res.code())
        assertEquals("the slot is KEPT", "rG1", r.store.heldJson(0)!!.getString("refreshToken"))
        assertEquals(AuthStatus.IDENTIFIED, r.auth.status())
        assertEquals("rB", r.store.secure[AuthKeys.REFRESH])
        assertEquals("the account was not revoked", 0, r.transport.count("/auth-service/token/revoke"))
    }
}
