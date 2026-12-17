package com.sendoracloud.sdk

import com.sendoracloud.sdk.internal.ApiClient
import com.sendoracloud.sdk.internal.AuthKeys
import com.sendoracloud.sdk.internal.AuthTransport
import com.sendoracloud.sdk.internal.DeviceBinding
import com.sendoracloud.sdk.internal.DeviceProofs
import com.sendoracloud.sdk.internal.SoftwareDeviceKeys
import kotlinx.coroutines.runBlocking
import org.json.JSONObject
import org.junit.After
import org.junit.Assume.assumeTrue
import org.junit.Before
import org.junit.Test
import java.net.CookieHandler
import java.util.UUID

/**
 * ADR-039 (4.34.0) — device-bound sessions against the REAL staging server (`auth.pop` = enforce there). Port of iOS
 * `LiveDeviceBoundTests`. The real `SendoraCloudAuth` over the real `ApiClient` + `DeviceBinding`, software P-256 keys
 * (the JVM has no Android Keystore — the wire format is the same). Steps `DB1`–`DB6` are extra evidence in the
 * live-run file, not contract steps.
 */
class LiveDeviceBoundTest {
    private val suite = "LiveDeviceBoundTest"
    private var previousCookies: CookieHandler? = null

    @Before
    fun setUp() {
        assumeTrue("live run: set SENDORA_LIVE=1", LiveEnv.enabled)
        LiveEnv.api; LiveEnv.key
        // No cookie jar: this suite is about what the SDK sends, and the SDK always presents the token in the body.
        previousCookies = CookieHandler.getDefault()
        CookieHandler.setDefault(null)
    }

    @After
    fun tearDown() { if (LiveEnv.enabled) CookieHandler.setDefault(previousCookies) }

    /** Status of every SDK call, as the machine saw it (2xx → 200, refusal → its stamped status, no answer → 0). */
    private class Spy(private val d: AuthTransport) : AuthTransport {
        val seen = java.util.Collections.synchronizedList(mutableListOf<Pair<String, Int>>())
        private fun st(r: Map<String, Any?>?) = when {
            r == null -> 0
            r["success"] == true -> 200
            else -> ((r["error"] as? Map<*, *>)?.get("status") as? Number)?.toInt() ?: -1
        }
        override suspend fun post(path: String, body: Map<String, Any?>, extraHeaders: Map<String, String>?) = d.post(path, body, extraHeaders).also { seen += path to st(it) }
        override suspend fun get(path: String, extraHeaders: Map<String, String>?) = d.get(path, extraHeaders).also { seen += path to st(it) }
        override suspend fun delete(path: String, extraHeaders: Map<String, String>?) = d.delete(path, extraHeaders).also { seen += path to st(it) }
        fun to(path: String) = seen.filter { it.first == path }.map { it.second }
    }

    /** One phone: its disk, its key store, its client. */
    private class Phone(val store: RecordingStore = RecordingStore()) {
        val proofs = DeviceProofs(store, SoftwareDeviceKeys())
        val spy = Spy(ApiClient(LiveEnv.api, LiveEnv.key, deviceBinding = DeviceBinding(proofs)))
        val events = java.util.Collections.synchronizedList(mutableListOf<AuthStateChange>())
        val auth = SendoraCloudAuth(
            client = spy, storage = store, onIdentityChange = {}, onAnonymousWipe = {},
            machine = AuthMachineConfig(), cron = RecordingCron(),
            background = { b -> runBlocking { runCatching { b() } } },
            eventSink = { events += it },
        )
        val access get() = store.secure[AuthKeys.ACCESS] as? String
        val refresh get() = store.secure[AuthKeys.REFRESH] as? String
        val boundKey get() = access?.let(DeviceProofs::boundKey)
        val keys get() = (store.secure[AuthKeys.DEVICE_BINDING] as? String)?.let(DeviceProofs::decode)?.first ?: emptyList()
        val nonce get() = (store.secure[AuthKeys.DEVICE_BINDING] as? String)?.let(DeviceProofs::decode)?.second
    }

    private val notes = mutableListOf<String>()
    private var failures = mutableListOf<String>()
    private var stopped = false
    private fun ok(c: Boolean, m: String) { if (c) notes += m else failures += m }
    private fun step(id: String, body: suspend () -> Unit) {
        if (stopped) return
        notes.clear(); failures = mutableListOf()
        runCatching { runBlocking { body() } }.exceptionOrNull()?.let { failures += "threw ${it.javaClass.simpleName}: ${it.message}" }
        val pass = failures.isEmpty()
        LiveReport.record(id, pass, if (pass) notes.joinToString("; ") else "✗ ${failures.joinToString("; ")} | ✓ ${notes.joinToString("; ")}", suite)
        if (!pass) stopped = true
    }

    /** What a COPY of the token can do: a request made by hand, with no proof. */
    private fun copyRefresh(token: String) = LiveHttp.call("POST", "/auth-service/token/refresh", JSONObject().put("refreshToken", token))

    @Test
    fun live_deviceBoundSessions() {
        val email = "and-pop-${UUID.randomUUID().toString().take(8)}@example.com"
        val password = "Pw-${UUID.randomUUID()}"
        val phone = Phone()
        var cleanup: String? = null
        try {
            step("DB1") {
                val r = phone.auth.signUp(email, password)
                ok(r.isSuccess, "signed up as an account (${r.exceptionOrNull()?.message ?: "ok"})")
                cleanup = phone.access
                ok(phone.boundKey != null, "the server BOUND the session: the access token names a key (cnf.jkt)")
                ok(phone.keys.map { it.jkt } == listOf(phone.boundKey) && phone.keys.single().pending.not(), "that key is the one this phone kept")
                ok((phone.nonce ?: "").length > 20, "the sign-up's answer delivered the server nonce (DPoP-Nonce header)")
            }
            step("DB2") {
                val before = phone.refresh
                val t = phone.auth.getAccessToken(forceRefresh = true)
                ok(t != null && phone.spy.to("/auth-service/token/refresh").lastOrNull() == 200, "refresh with the proof → ${phone.spy.to("/auth-service/token/refresh").lastOrNull()}")
                ok(phone.refresh != null && phone.refresh != before, "the token rotated")
                ok(phone.boundKey == phone.keys.single().jkt, "still bound to the same key")
                cleanup = phone.access
            }
            step("DB3") {
                val copy = copyRefresh(phone.refresh!!)
                ok(copy.status == 403 && LiveHttp.err(copy).optString("code") == "POP_REQUIRED", "a COPY of the live token, no proof → ${copy.status} ${LiveHttp.err(copy).optString("code")}")
                ok(phone.auth.getAccessToken(forceRefresh = true) != null, "…and the refusal cost the real phone nothing: it still refreshes")
                cleanup = phone.access
            }
            step("DB4") {
                // The stored nonce goes stale (the server rotated it): the SDK must repair it in one retry, invisibly.
                phone.proofs.noteNonce("0.stale-nonce-that-the-server-never-issued-0000000")
                val t = phone.auth.getAccessToken(forceRefresh = true)
                ok(t != null, "a stale nonce was repaired: the caller saw a normal refresh")
                ok(phone.events.none { it is AuthStateChange.SignedOut }, "no sign-out")
                ok(phone.nonce != "0.stale-nonce-that-the-server-never-issued-0000000", "the server's nonce replaced the stale one")
                cleanup = phone.access
            }
            step("DB5") {
                // A backup restored onto ANOTHER phone: the session's tokens are there, the key is not.
                val copied = RecordingStore()
                phone.store.secure.filterKeys { it != AuthKeys.DEVICE_BINDING }.forEach { (k, v) -> copied.secure[k] = v }
                phone.store.plain.forEach { (k, v) -> copied.plain[k] = v }
                val other = Phone(copied)
                ok(other.auth.status() == AuthStatus.IDENTIFIED, "the restored phone boots signed in")
                val t = other.auth.getAccessToken(forceRefresh = true)
                ok(t == null && other.auth.status() == AuthStatus.SIGNED_OUT, "it has no key to prove → signed out, not left hanging")
                val out = other.events.filterIsInstance<AuthStateChange.SignedOut>().lastOrNull()
                ok(out?.reason == AuthSignedOutReason.SESSION_EXPIRED && out.endReason == "revoked", "as a session that ended (${out?.reason?.wire} / ${out?.endReason})")
                ok(phone.auth.getAccessToken(forceRefresh = true) != null, "the ORIGINAL phone still refreshes — the server revoked nothing")
                cleanup = phone.access
            }
            step("DB6") {
                val token = phone.refresh!!
                phone.auth.signOut()
                ok(phone.spy.to("/auth-service/token/revoke").lastOrNull() == 200, "sign-out's revoke carried the proof → ${phone.spy.to("/auth-service/token/revoke").lastOrNull()}")
                ok(phone.keys.isEmpty(), "the key is forgotten with the session")
                val after = copyRefresh(token)
                ok(after.status == 401 && LiveHttp.err(after).optString("code") == "INVALID_REFRESH_TOKEN", "the ended session answers ${after.status} ${LiveHttp.err(after).optString("code")} (not 403)")
            }
        } finally {
            // The account is deleted whatever happened (a JWT outlives its session's revoke).
            cleanup?.let { LiveHttp.call("DELETE", "/auth-service/me", bearer = it) }
        }
        check(!stopped) { "a device-bound step failed — see the LIVE FAIL line" }
    }
}
