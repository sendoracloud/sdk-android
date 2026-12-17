package com.sendoracloud.sdk

import com.sendoracloud.sdk.internal.AuthKeys
import com.sendoracloud.sdk.internal.AuthTransport
import com.sendoracloud.sdk.internal.BoundReply
import com.sendoracloud.sdk.internal.DeviceBinding
import com.sendoracloud.sdk.internal.DeviceKeyMaterial
import com.sendoracloud.sdk.internal.DeviceKeyProvider
import com.sendoracloud.sdk.internal.DeviceProofs
import com.sendoracloud.sdk.internal.SoftwareDeviceKeys
import com.sendoracloud.sdk.internal.withErrorStatus
import kotlinx.coroutines.runBlocking
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.math.BigInteger
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec
import java.util.Base64

/**
 * ADR-039 (4.34.0) — device-bound sessions, the SDK half. Port of iOS `DeviceBoundSessionTests`.
 *
 * BEHAVIOURAL: the real machine and the real [DeviceBinding] over a scripted server; real P-256 keys (software — the
 * JVM has no Android Keystore); every proof is VERIFIED here the way the server verifies it (signature over the
 * embedded JWK, an independent RFC 7638 thumbprint, `htm` / `htu` / `ath` / `nonce`).
 */
class DeviceBoundSessionTest {

    // ── the server's view of a proof ───────────────────────────────────────────────────────────────

    private class Proof(jws: String) {
        val header: JSONObject
        val payload: JSONObject
        val jkt: String
        val signatureValid: Boolean
        val signatureBytes: Int

        init {
            val parts = jws.split(".")
            require(parts.size == 3)
            val dec = Base64.getUrlDecoder()
            header = JSONObject(String(dec.decode(parts[0])))
            payload = JSONObject(String(dec.decode(parts[1])))
            val sig = dec.decode(parts[2])
            signatureBytes = sig.size
            val jwk = header.getJSONObject("jwk")
            val xs = jwk.getString("x")
            val ys = jwk.getString("y")
            val canonical = "{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"$xs\",\"y\":\"$ys\"}"
            jkt = Base64.getUrlEncoder().withoutPadding().encodeToString(MessageDigest.getInstance("SHA-256").digest(canonical.toByteArray()))
            signatureValid = runCatching {
                val params = AlgorithmParameters.getInstance("EC").apply { init(ECGenParameterSpec("secp256r1")) }
                    .getParameterSpec(ECParameterSpec::class.java)
                val pub = KeyFactory.getInstance("EC").generatePublic(
                    ECPublicKeySpec(ECPoint(BigInteger(1, dec.decode(xs)), BigInteger(1, dec.decode(ys))), params))
                Signature.getInstance("SHA256withECDSA").run {
                    initVerify(pub); update("${parts[0]}.${parts[1]}".toByteArray()); verify(rawToDer(sig))
                }
            }.getOrDefault(false)
        }
        val ath: String? get() = payload.optString("ath").takeIf { payload.has("ath") }
        val nonce: String? get() = payload.optString("nonce").takeIf { payload.has("nonce") }
        val iat: Long get() = payload.optLong("iat")
        val jti: String get() = payload.optString("jti")

        private fun rawToDer(raw: ByteArray): ByteArray {
            fun int(b: ByteArray): ByteArray {
                var v = b.dropWhile { it.toInt() == 0 }.toByteArray()
                if (v.isEmpty()) v = byteArrayOf(0)
                if (v[0].toInt() and 0x80 != 0) v = byteArrayOf(0) + v
                return byteArrayOf(0x02, v.size.toByte()) + v
            }
            val body = int(raw.copyOfRange(0, 32)) + int(raw.copyOfRange(32, 64))
            return byteArrayOf(0x30, body.size.toByte()) + body
        }
    }

    private fun hash(token: String) =
        Base64.getUrlEncoder().withoutPadding().encodeToString(MessageDigest.getInstance("SHA-256").digest(token.toByteArray()))

    // ── a scripted server behind the real binding ──────────────────────────────────────────────────

    private class Sent(val method: String, val path: String, val body: Map<String, Any?>?, val dpop: String?)
    private class Answer(val status: Int, val body: Map<String, Any?>?, val nonce: String? = null)

    /** The binding wraps every call exactly as `ApiClient.exchange` does; the reply is converted as `ApiClient.request` does. */
    private class Server(val binding: DeviceBinding?) : AuthTransport {
        val sent = mutableListOf<Sent>()
        val routes = mutableMapOf<String, (Sent) -> Answer>()
        fun on(path: String, h: (Sent) -> Answer) { routes[path] = h }
        fun to(path: String) = sent.filter { it.path == path }
        private fun call(method: String, path: String, body: Map<String, Any?>?, headers: Map<String, String>?): Map<String, Any?>? {
            val once = { dpop: String? ->
                val s = Sent(method, path, body, dpop)
                synchronized(sent) { sent += s }
                val a = routes[path]?.invoke(s) ?: Answer(599, mapOf("success" to false, "error" to mapOf("code" to "UNSTUBBED")))
                BoundReply(a.status, a.body, a.nonce)
            }
            val reply = binding?.around(method, path, "https://api.test/api/v1$path", body, headers, once) ?: once(null)
            return when {
                reply.status == 0 -> null
                reply.status in 200..299 -> reply.body
                else -> reply.body?.withErrorStatus(reply.status)
            }
        }
        override suspend fun post(path: String, body: Map<String, Any?>, extraHeaders: Map<String, String>?) = call("POST", path, body, extraHeaders)
        override suspend fun get(path: String, extraHeaders: Map<String, String>?) = call("GET", path, null, extraHeaders)
        override suspend fun delete(path: String, extraHeaders: Map<String, String>?) = call("DELETE", path, null, extraHeaders)
    }

    private class FaultyKeys : DeviceKeyProvider {
        var canCreate = true
        var canSign = true
        var created = 0
        val deleted = mutableListOf<DeviceKeyMaterial>()
        private val real = SoftwareDeviceKeys()
        override fun create(): DeviceKeyMaterial? = if (!canCreate) null else real.create().also { created++ }
        override fun publicCoordinates(key: DeviceKeyMaterial) = real.publicCoordinates(key)
        override fun sign(key: DeviceKeyMaterial, message: ByteArray) = if (canSign) real.sign(key, message) else null
        override fun delete(key: DeviceKeyMaterial) { deleted += key }
    }

    private val account = user("22222222-2222-4222-8222-222222222222", anonymous = false, email = "p@example.com")
    private val guest = user("11111111-1111-4111-8111-111111111111", anonymous = true)

    private class Phone(val rig: Rig, val server: Server, val proofs: DeviceProofs?, val keys: FaultyKeys)

    /** A phone with device keys (or without, [withKeys] = false), on a [store] (fresh = signed out). */
    private fun phone(store: RecordingStore = RecordingStore(), withKeys: Boolean = true, keys: FaultyKeys = FaultyKeys()): Phone {
        val proofs = if (withKeys) DeviceProofs(store, keys) else null
        val server = Server(proofs?.let { DeviceBinding(it) })
        return Phone(Rig(store = store, client = server), server, proofs, keys)
    }

    private fun record(store: RecordingStore) =
        (store.secure[AuthKeys.DEVICE_BINDING] as? String)?.let { DeviceProofs.decode(it) } ?: (emptyList<DeviceProofs.Entry>() to null)

    private fun loginAnswer(bind: Boolean = true, refresh: String = "rt-acct-1", nonce: String? = "nonce-1"): (Sent) -> Answer = { s ->
        val jkt = if (bind) s.dpop?.let { Proof(it).jkt } else null
        Answer(200, sessionEnvelope(account, jwt(account.id, "sid-acct", anonymous = false, jkt = jkt), refresh), nonce)
    }

    private fun refreshAnswer(jkt: String?, refresh: String = "rt-acct-2", nonce: String? = null): (Sent) -> Answer = {
        Answer(200, refreshEnvelope(account, jwt(account.id, "sid-acct", anonymous = false, jkt = jkt), refresh), nonce)
    }

    /** Signed in as a BOUND account. */
    private fun bound(keys: FaultyKeys = FaultyKeys()): Pair<Phone, String> = runBlocking {
        val p = phone(keys = keys)
        p.server.on("/auth-service/login", loginAnswer())
        assertTrue(p.rig.auth.signIn("p@example.com", "pw").isSuccess)
        val jkt = DeviceProofs.boundKey(p.rig.store.secure[AuthKeys.ACCESS] as String)
        assertNotNull("the session must be bound", jkt)
        p to jkt!!
    }

    private fun Phone.access() = rig.store.secure[AuthKeys.ACCESS] as? String
    private fun Phone.refreshToken() = rig.store.secure[AuthKeys.REFRESH] as? String

    // ── the proof ─────────────────────────────────────────────────────────────────────────────────

    @Test
    fun `the sign-in proof is a valid DPoP proof and the session is bound to its key`() = runBlocking {
        val p = phone()
        p.server.on("/auth-service/login", loginAnswer())
        assertTrue(p.rig.auth.signIn("p@example.com", "pw").isSuccess)
        val proof = Proof(p.server.to("/auth-service/login").single().dpop ?: error("the sign-in carried no proof"))
        assertEquals("dpop+jwt", proof.header.getString("typ"))
        assertEquals("ES256", proof.header.getString("alg"))
        assertEquals("P-256", proof.header.getJSONObject("jwk").getString("crv"))
        assertFalse("a private key must never be in a proof", proof.header.getJSONObject("jwk").has("d"))
        assertEquals("POST", proof.payload.getString("htm"))
        assertEquals("https://api.test/api/v1/auth-service/login", proof.payload.getString("htu"))
        assertTrue("the signature must verify against the embedded key", proof.signatureValid)
        assertEquals("a JWS carries raw r‖s, never DER", 64, proof.signatureBytes)
        assertNull("a sign-in presents no token to name", proof.ath)
        assertTrue(Math.abs(proof.iat - System.currentTimeMillis() / 1000) < 5)
        val (entries, nonce) = record(p.rig.store)
        assertEquals(listOf(proof.jkt), entries.map { it.jkt })
        assertFalse(entries.single().pending)
        assertEquals(hash("rt-acct-1"), entries.single().rt)
        assertEquals("the sign-in's answer delivers the first nonce", "nonce-1", nonce)
        assertEquals(proof.jkt, DeviceProofs.boundKey(p.access()!!))
    }

    @Test
    fun `two proofs never share a jti`() = runBlocking {
        val (p, jkt) = bound()
        p.server.on("/auth-service/token/refresh", refreshAnswer(jkt))
        assertNotNull(p.rig.auth.getAccessToken(forceRefresh = true))
        val a = Proof(p.server.to("/auth-service/login").single().dpop!!).jti
        val b = Proof(p.server.to("/auth-service/token/refresh").last().dpop!!).jti
        assertNotEquals(a, b)
    }

    // ── binding ───────────────────────────────────────────────────────────────────────────────────

    @Test
    fun `a server that does not bind leaves no key behind`() = runBlocking {
        val p = phone()
        p.server.on("/auth-service/login", loginAnswer(bind = false))
        assertTrue(p.rig.auth.signIn("p@example.com", "pw").isSuccess)
        assertNotNull("the proof was offered", p.server.to("/auth-service/login").single().dpop)
        assertTrue("an unbound session keeps no key", record(p.rig.store).first.isEmpty())
        assertEquals(1, p.keys.deleted.size)
        assertEquals(AuthStatus.IDENTIFIED, p.rig.auth.status())
    }

    @Test
    fun `a refused sign-in leaves no key, an unanswered one keeps its key pending`() = runBlocking {
        val p = phone()
        p.server.on("/auth-service/login") { Answer(401, errorEnvelope("UNAUTHORIZED", 401, "Invalid email or password")) }
        assertTrue(p.rig.auth.signIn("p@example.com", "pw").isFailure)
        assertTrue("a wrong password must not leave a key", record(p.rig.store).first.isEmpty())
        p.server.on("/auth-service/login") { Answer(0, null) }
        assertTrue(p.rig.auth.signIn("p@example.com", "pw").isFailure)
        assertEquals("no answer: the server may have bound it", listOf(true), record(p.rig.store).first.map { it.pending })
    }

    @Test
    fun `a sign-in never fails because of the key store`() = runBlocking {
        val keys = FaultyKeys().apply { canCreate = false }
        val p = phone(keys = keys)
        p.server.on("/auth-service/login", loginAnswer())
        assertTrue("a keystore fault must not fail the sign-in", p.rig.auth.signIn("p@example.com", "pw").isSuccess)
        assertNull("no key → no proof", p.server.to("/auth-service/login").single().dpop)
        assertNull(DeviceProofs.boundKey(p.access()!!))
        assertEquals(AuthStatus.IDENTIFIED, p.rig.auth.status())
    }

    @Test
    fun `a sign-in is never retried over its proof`() = runBlocking {
        val p = phone()
        p.server.on("/auth-service/login") { Answer(403, errorEnvelope("POP_INVALID", 403, details = mapOf("reason" to "nonce", "nonce" to "n"))) }
        assertTrue(p.rig.auth.signIn("p@example.com", "pw").isFailure)
        assertEquals(1, p.server.to("/auth-service/login").size)
        assertEquals(1, p.keys.created)
        assertTrue(record(p.rig.store).first.isEmpty())
    }

    @Test
    fun `a guest is never given a key`() = runBlocking {
        val p = phone()
        p.server.on("/auth-service/anonymous") { Answer(201, sessionEnvelope(guest, jwt(guest.id, "sid-anon"), "rt-anon")) }
        p.server.on("/auth-service/token/refresh") { Answer(200, refreshEnvelope(guest, jwt(guest.id, "sid-anon"), "rt-anon-2")) }
        assertTrue(p.rig.auth.signInAnonymously().isSuccess)
        assertNotNull(p.rig.auth.getAccessToken(forceRefresh = true))
        assertNull(p.server.to("/auth-service/anonymous").single().dpop)
        assertNull(p.server.to("/auth-service/token/refresh").last().dpop)
        assertEquals("no key is ever made for a guest", 0, p.keys.created)
        assertNull("and nothing is written", p.rig.store.secure[AuthKeys.DEVICE_BINDING])
    }

    @Test
    fun `a guest becoming an account is bound, an account adding a credential makes no key`() = runBlocking {
        val store = RecordingStore()
        store.seedLegacySession(guest, jwt(guest.id, "sid-anon"), "rt-anon", 4_000_000_000_000L)
        val p = phone(store = store)
        p.server.on("/auth-service/me/link/email") { s ->
            val jkt = s.dpop?.let { Proof(it).jkt }
            val promoted = guest.copy(isAnonymous = false, email = "p@example.com")
            Answer(200, sessionEnvelope(promoted, jwt(guest.id, "sid-anon", anonymous = false, jkt = jkt), "rt-promoted", extra = mapOf("upgraded" to true)))
        }
        val up = p.rig.auth.signUp("p@example.com", "pw-12345678")
        assertTrue("promotion failed: $up", up.isSuccess)
        val proof = Proof(p.server.to("/auth-service/me/link/email").last().dpop ?: error("a guest's link is a birth: it carries a proof"))
        assertEquals(listOf(proof.jkt), record(store).first.map { it.jkt })
        assertEquals(hash("rt-promoted"), record(store).first.single().rt)
        // An ACCOUNT linking a second credential: no session is born, no key is made.
        val made = p.keys.created
        p.server.on("/auth-service/me/link/email") { Answer(200, okEnvelope(mapOf("alreadyLinked" to true, "user" to userMap(account)))) }
        p.rig.auth.linkEmailPassword("p@example.com", "pw-12345678")
        assertNull(p.server.to("/auth-service/me/link/email").last().dpop)
        assertEquals(made, p.keys.created)
    }

    // ── refresh ───────────────────────────────────────────────────────────────────────────────────

    @Test
    fun `a bound session's refresh names its token and carries the nonce`() = runBlocking {
        val (p, jkt) = bound()
        p.server.on("/auth-service/token/refresh", refreshAnswer(jkt, nonce = "nonce-2"))
        assertNotNull(p.rig.auth.getAccessToken(forceRefresh = true))
        val proof = Proof(p.server.to("/auth-service/token/refresh").last().dpop ?: error("the refresh carried no proof"))
        assertTrue(proof.signatureValid)
        assertEquals("signed by the key the session is bound to", jkt, proof.jkt)
        assertEquals("https://api.test/api/v1/auth-service/token/refresh", proof.payload.getString("htu"))
        assertEquals("the proof names the refresh token it rides beside", hash("rt-acct-1"), proof.ath)
        assertEquals("nonce-1", proof.nonce)
        assertEquals(hash("rt-acct-2"), record(p.rig.store).first.single().rt)
        assertEquals("nonce-2", record(p.rig.store).second)
        assertEquals("rt-acct-2", p.refreshToken())
    }

    @Test
    fun `an unbound account session sends no proof`() = runBlocking {
        val store = RecordingStore()
        store.seedLegacySession(account, jwt(account.id, "sid-acct", anonymous = false), "rt-old", 4_000_000_000_000L)
        val p = phone(store = store)
        p.server.on("/auth-service/token/refresh", refreshAnswer(null))
        assertNotNull(p.rig.auth.getAccessToken(forceRefresh = true))
        assertNull(p.server.to("/auth-service/token/refresh").last().dpop)
        assertNull(store.secure[AuthKeys.DEVICE_BINDING])
    }

    @Test
    fun `a stale nonce is repaired once with the nonce the server gave`() = runBlocking {
        val (p, jkt) = bound()
        p.server.on("/auth-service/token/refresh") { s ->
            if (Proof(s.dpop!!).nonce != "nonce-fresh") {
                Answer(403, errorEnvelope("POP_INVALID", 403, details = mapOf("reason" to "nonce", "nonce" to "nonce-fresh")), "nonce-fresh")
            } else refreshAnswer(jkt)(s)
        }
        assertNotNull("the device repairs a stale nonce by itself", p.rig.auth.getAccessToken(forceRefresh = true))
        val sent = p.server.to("/auth-service/token/refresh").map { Proof(it.dpop!!) }
        assertEquals("exactly one retry", listOf("nonce-1", "nonce-fresh"), sent.map { it.nonce })
        assertNotEquals("a NEW proof, not the same one", sent[0].jti, sent[1].jti)
        assertEquals(AuthStatus.IDENTIFIED, p.rig.auth.status())
        assertEquals("rt-acct-2", p.refreshToken())
    }

    @Test
    fun `a nonce refusal is retried only once and never ends the session`() = runBlocking {
        val (p, _) = bound()
        p.server.on("/auth-service/token/refresh") { Answer(403, errorEnvelope("POP_INVALID", 403, details = mapOf("reason" to "nonce", "nonce" to "n-x"))) }
        p.rig.auth.getAccessToken(forceRefresh = true)
        assertEquals("one retry, not a loop", 2, p.server.to("/auth-service/token/refresh").size)
        assertEquals("a proof refusal is never a sign-out", AuthStatus.IDENTIFIED, p.rig.auth.status())
        assertEquals("rt-acct-1", p.refreshToken())
        assertFalse(p.rig.eventNames.contains("signed_out"))
    }

    @Test
    fun `a wrong clock is repaired once with the server's time`() = runBlocking {
        val (p, jkt) = bound()
        val serverNow = System.currentTimeMillis() / 1000 + 7_200
        p.server.on("/auth-service/token/refresh") { s ->
            if (Math.abs(Proof(s.dpop!!).iat - serverNow) > 300) {
                Answer(403, errorEnvelope("POP_INVALID", 403, details = mapOf("reason" to "clock", "serverTime" to serverNow)))
            } else refreshAnswer(jkt)(s)
        }
        assertNotNull(p.rig.auth.getAccessToken(forceRefresh = true))
        val iats = p.server.to("/auth-service/token/refresh").map { Proof(it.dpop!!).iat }
        assertEquals(2, iats.size)
        assertTrue("the second proof is stamped with the server's time", Math.abs(iats.last() - serverNow) < 5)
    }

    // ── the key is gone, or cannot be used ────────────────────────────────────────────────────────

    @Test
    fun `a restored phone without the key is signed out, not left hanging`() = runBlocking {
        val store = RecordingStore()
        store.seedLegacySession(account, jwt(account.id, "sid-acct", anonymous = false, jkt = "jkt-on-the-old-phone"), "rt-acct-1", 4_000_000_000_000L)
        val p = phone(store = store)
        p.server.on("/auth-service/token/refresh") { Answer(403, errorEnvelope("POP_REQUIRED", 403, details = mapOf("reason" to "missing"))) }
        assertNull(p.rig.auth.getAccessToken(forceRefresh = true))
        assertNull("no key → no proof", p.server.to("/auth-service/token/refresh").last().dpop)
        assertEquals("the session is over for this device", AuthStatus.SIGNED_OUT, p.rig.auth.status())
        val out = p.rig.events.filterIsInstance<AuthStateChange.SignedOut>().last()
        assertEquals(AuthSignedOutReason.SESSION_EXPIRED, out.reason)
        assertEquals("revoked", out.endReason)
        assertNull(store.secure[AuthKeys.REFRESH])
        assertEquals("it does not keep asking", 1, p.server.to("/auth-service/token/refresh").size)
    }

    @Test
    fun `a server that still accepts a keyless refresh keeps the session`() = runBlocking {
        val store = RecordingStore()
        store.seedLegacySession(account, jwt(account.id, "sid-acct", anonymous = false, jkt = "jkt-lost"), "rt-acct-1", 4_000_000_000_000L)
        val p = phone(store = store)
        p.server.on("/auth-service/token/refresh", refreshAnswer("jkt-lost"))
        assertNotNull(p.rig.auth.getAccessToken(forceRefresh = true))
        assertEquals(AuthStatus.IDENTIFIED, p.rig.auth.status())
    }

    @Test
    fun `a key record that cannot be read is not a lost key`() = runBlocking {
        val (first, jkt) = bound()
        val store = first.rig.store
        store.readErrors += AuthKeys.DEVICE_BINDING
        val p = phone(store = store) // a new process: nothing cached
        p.server.on("/auth-service/token/refresh") { Answer(403, errorEnvelope("POP_REQUIRED", 403, details = mapOf("reason" to "missing"))) }
        p.rig.auth.getAccessToken(forceRefresh = true)
        assertEquals("an unreadable record must not end the session", AuthStatus.IDENTIFIED, p.rig.auth.status())
        assertEquals("rt-acct-1", p.refreshToken())
        assertFalse(p.rig.eventNames.contains("signed_out"))
        // The device unlocks: the same session refreshes with its key.
        store.readErrors.clear()
        val q = phone(store = store)
        q.server.on("/auth-service/token/refresh", refreshAnswer(jkt))
        assertNotNull(q.rig.auth.getAccessToken(forceRefresh = true))
        assertEquals(jkt, Proof(q.server.to("/auth-service/token/refresh").last().dpop!!).jkt)
    }

    @Test
    fun `a key that cannot sign right now keeps the session`() = runBlocking {
        val keys = FaultyKeys()
        val (p, _) = bound(keys)
        keys.canSign = false
        p.server.on("/auth-service/token/refresh") { Answer(403, errorEnvelope("POP_REQUIRED", 403, details = mapOf("reason" to "missing"))) }
        p.rig.auth.getAccessToken(forceRefresh = true)
        assertEquals("the key exists: this is not a lost key", AuthStatus.IDENTIFIED, p.rig.auth.status())
        assertEquals("rt-acct-1", p.refreshToken())
    }

    @Test
    fun `a key record that cannot be written still serves this process`() = runBlocking {
        val p = phone()
        p.rig.store.durable = { it != AuthKeys.DEVICE_BINDING }
        p.server.on("/auth-service/login", loginAnswer())
        assertTrue(p.rig.auth.signIn("p@example.com", "pw").isSuccess)
        val jkt = DeviceProofs.boundKey(p.access()!!)!!
        p.server.on("/auth-service/token/refresh", refreshAnswer(jkt))
        assertNotNull(p.rig.auth.getAccessToken(forceRefresh = true))
        assertEquals("the key made in this process still signs", jkt, Proof(p.server.to("/auth-service/token/refresh").last().dpop!!).jkt)
    }

    // ── the session ends ──────────────────────────────────────────────────────────────────────────

    @Test
    fun `sign-out proves the key on the revoke, then forgets it`() = runBlocking {
        val keys = FaultyKeys()
        val (p, jkt) = bound(keys)
        p.server.on("/auth-service/token/revoke") { Answer(200, okEnvelope()) }
        p.rig.auth.signOut()
        val revoke = p.server.to("/auth-service/token/revoke").lastOrNull() ?: error("no revoke was sent")
        val proof = Proof(revoke.dpop ?: error("the revoke carried no proof — the server would refuse it and the session would linger"))
        assertEquals(jkt, proof.jkt)
        assertEquals(hash("rt-acct-1"), proof.ath)
        assertTrue(proof.signatureValid)
        assertTrue("the key goes with the session", record(p.rig.store).first.isEmpty())
        assertEquals("and its Keystore entry is deleted", 1, keys.deleted.size)
    }

    @Test
    fun `a dead session's key is forgotten`() = runBlocking {
        val (p, _) = bound()
        p.server.on("/auth-service/token/refresh") { Answer(401, deadRefresh("revoked")) }
        assertNull(p.rig.auth.getAccessToken(forceRefresh = true))
        assertEquals(AuthStatus.SIGNED_OUT, p.rig.auth.status())
        assertTrue(record(p.rig.store).first.isEmpty())
    }

    // ── the record ────────────────────────────────────────────────────────────────────────────────

    @Test
    fun `the key record is a device secret, never a session slot key`() {
        assertTrue(AuthKeys.DEVICE_BINDING in AuthKeys.DEVICE_SECRET_KEYS)
        assertFalse("the machine must never clear it with a session", AuthKeys.DEVICE_BINDING in AuthKeys.SECURE_KEYS)
        assertFalse(AuthKeys.DEVICE_BINDING in AuthKeys.SLOT_KEYS)
    }

    @Test
    fun `the record holds at most four keys and stale candidates go first`() {
        val store = RecordingStore()
        val keys = FaultyKeys()
        var clock = 1_800_000_000_000L
        val proofs = DeviceProofs(store, keys, now = { clock })
        val made = mutableListOf<String>()
        repeat(3) { made += proofs.makeCandidate()!!.jkt; clock += 1000 }
        proofs.promote(made[2], "rt")
        clock += 1000
        repeat(3) { made += proofs.makeCandidate()!!.jkt; clock += 1000 }
        val kept = record(store).first
        assertEquals(DeviceProofs.MAX_KEYS, kept.size)
        assertTrue("a bound session's key outlives candidates", kept.any { it.jkt == made[2] && !it.pending })
        assertEquals("every pruned key is deleted from the Keystore", 2, keys.deleted.size)
        clock += 2 * 24 * 3600 * 1000
        proofs.makeCandidate()
        assertEquals(1, record(store).first.count { it.pending })
        assertTrue(record(store).first.any { it.jkt == made[2] })
    }

    @Test
    fun `without device keys the client is exactly the pre-4_34 client`() = runBlocking {
        val p = phone(withKeys = false)
        p.server.on("/auth-service/login", loginAnswer())
        assertTrue(p.rig.auth.signIn("p@example.com", "pw").isSuccess)
        assertNull(p.server.to("/auth-service/login").single().dpop)
        assertNull(p.rig.store.secure[AuthKeys.DEVICE_BINDING])
    }

    @Test
    fun `the software key signs in the raw form a JWS needs`() {
        val keys = SoftwareDeviceKeys()
        val k = keys.create()!!
        val (x, y) = keys.publicCoordinates(k)!!
        assertEquals(32, x.size); assertEquals(32, y.size)
        repeat(20) { // DER integers are 31–33 bytes; the raw form is always 64
            assertEquals(64, keys.sign(k, "m$it".toByteArray())!!.size)
        }
    }
}
