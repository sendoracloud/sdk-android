package com.sendoracloud.sdk.internal

import org.json.JSONArray
import org.json.JSONObject
import java.security.MessageDigest
import java.util.Base64
import java.util.UUID

// ADR-039 (4.34.0) — device-bound sessions, the SDK half: which keys this device holds, and the proofs they sign.
// Port of iOS 5.11.0 `DeviceProofs.swift`; same record, same rules.
//
//   - the KEYS, in ONE secure-tier entry (`auth_pop`): `{ v:1, keys:[{ jkt, kind, key, at, pending, rt }], nonce }`;
//   - the server NONCE (RFC 9449 §8), from the `DPoP-Nonce` response header, put in every proof;
//   - the PROOF: a compact JWS, ES256, the public JWK in the header.
//
// ⚠ A key is found by the session's OWN claim (`cnf.jkt` in its access token), else by the hash of its current refresh
// token (`rt`) — never by "the current session": held guests, an account being switched away from and the current
// account all refresh through the same client.

internal class DeviceProofs(
    private val store: AuthStore,
    private val keys: DeviceKeyProvider,
    /** Test seams. */
    var now: () -> Long = System::currentTimeMillis,
    var makeJti: () -> String = { UUID.randomUUID().toString() },
) {
    data class Entry(
        val jkt: String,
        val key: DeviceKeyMaterial,
        val at: Long,
        val pending: Boolean,
        /** base64url SHA-256 of the session's CURRENT refresh token. */
        val rt: String?,
    )

    /** Whether this device holds the key a session says it is bound to. */
    sealed class Presence {
        data class Have(val entry: Entry) : Presence()
        /** The record was READ and has no such key (a restore onto another phone: tokens travel, keys do not). */
        object Lost : Presence()
        /** The record could not be read right now (locked device, Keystore fault). Never treated as lost. */
        object Unknown : Presence()
    }

    private val lock = Any()
    private var entries: MutableList<Entry>? = null
    private var nonce: String? = null
    /** A write that did not land: the record is still served from memory and written again on the next change. */
    private var dirty = false
    /** Server clock minus ours, in seconds — set when the server refuses a proof for its `iat`. */
    @Volatile private var clockOffsetS = 0L

    // ── record ──────────────────────────────────────────────────────────────────────────────────────

    /** Under [lock]. `false` = the store could not be read now and nothing is cached. */
    private fun load(): Boolean {
        if (entries != null) return true
        if (!store.isSecureAvailable) return false
        val raw = try { store.secureRead(AuthKeys.DEVICE_BINDING) } catch (_: StorageReadException) { return false }
        // An unreadable record is treated as EMPTY: its keys cannot be recovered either way.
        val decoded = raw?.let { decode(it) }
        entries = decoded?.first?.toMutableList() ?: mutableListOf()
        nonce = decoded?.second
        return true
    }

    /** Under [lock]. */
    private fun save() {
        val list = entries ?: return
        dirty = !store.secureCommit(listOf(AuthKeys.DEVICE_BINDING to encode(list, nonce)))
    }

    // ── keys ────────────────────────────────────────────────────────────────────────────────────────

    /**
     * A key for a sign-in that is about to be sent, stored `pending` BEFORE the request leaves: if the app dies between
     * the server binding the session and the answer arriving, the key is still here at the next launch.
     * `null` = no key can be made right now; the sign-in goes out without a proof and is not bound.
     */
    fun makeCandidate(): Entry? = synchronized(lock) {
        if (!load()) return null
        val material = keys.create() ?: return null
        val jkt = thumbprint(material) ?: run { keys.delete(material); return null }
        val e = Entry(jkt, material, now(), pending = true, rt = null)
        entries!!.add(e)
        prune()
        save()
        e
    }

    /** The sign-in's answer named this key: the session is bound to it. */
    fun promote(jkt: String, refreshToken: String?) = synchronized(lock) {
        if (!load()) return
        val i = entries!!.indexOfFirst { it.jkt == jkt }.takeIf { it >= 0 } ?: return
        entries!![i] = entries!![i].copy(pending = false, rt = refreshToken?.let(::tokenHash))
        prune()
        save()
    }

    /** The session rotated: remember its new refresh token. */
    fun noteRotation(jkt: String, refreshToken: String) = synchronized(lock) {
        if (!load()) return
        val i = entries!!.indexOfFirst { it.jkt == jkt }.takeIf { it >= 0 } ?: return
        val rt = tokenHash(refreshToken)
        if (entries!![i].rt == rt && !entries!![i].pending) return
        entries!![i] = entries!![i].copy(rt = rt, pending = false)
        save()
    }

    /** The key is no longer needed: its session ended, or the sign-in it was made for did not bind it. */
    fun drop(jkt: String) = synchronized(lock) {
        if (!load()) return
        val gone = entries!!.filter { it.jkt == jkt }
        entries!!.removeAll { it.jkt == jkt }
        if (gone.isNotEmpty() || dirty) save()
        gone.forEach { keys.delete(it.key) }
    }

    fun presence(jkt: String): Presence = synchronized(lock) {
        if (!load()) return Presence.Unknown
        if (dirty) save()
        entries!!.firstOrNull { it.jkt == jkt }?.let { Presence.Have(it) } ?: Presence.Lost
    }

    /** The key of the session whose current refresh token is [token], when the request names no access token. */
    fun entryForRefreshToken(token: String): Entry? = synchronized(lock) {
        if (!load()) return null
        val rt = tokenHash(token)
        entries!!.firstOrNull { !it.pending && it.rt == rt }
    }

    /** Under [lock]. Bounded: stale candidates go first, then the oldest (candidates before bound keys). */
    private fun prune() {
        val list = entries!!
        val cutoff = now() - PENDING_MAX_AGE_MS
        val stale = list.filter { it.pending && it.at < cutoff }
        list.removeAll(stale)
        stale.forEach { keys.delete(it.key) }
        while (list.size > MAX_KEYS) {
            val victim = list.minWith(compareBy<Entry>({ if (it.pending) 0 else 1 }, { it.at }))
            list.remove(victim)
            keys.delete(victim.key)
        }
    }

    // ── nonce and clock ─────────────────────────────────────────────────────────────────────────────

    /** From the `DPoP-Nonce` response header, or a `nonce` refusal's `details.nonce`. */
    fun noteNonce(value: String) {
        if (value.isEmpty() || value.length > 256) return
        synchronized(lock) {
            if (!load() || nonce == value) return
            nonce = value
            save()
        }
    }

    /** From a `clock` refusal's `details.serverTime` (epoch seconds). */
    fun noteServerTime(serverTimeS: Long) {
        clockOffsetS = serverTimeS - now() / 1000
    }

    // ── proof ───────────────────────────────────────────────────────────────────────────────────────

    /**
     * A proof for ONE request. [token] = the refresh token the request presents (named in `ath`); `null` for a sign-in.
     * `null` result = the key could not sign right now.
     */
    fun proof(entry: Entry, method: String, url: String, token: String?): String? {
        val currentNonce = synchronized(lock) { nonce }
        val (x, y) = keys.publicCoordinates(entry.key) ?: return null
        val header = JSONObject()
            .put("alg", "ES256")
            .put("jwk", JSONObject().put("crv", "P-256").put("kty", "EC").put("x", b64u(x)).put("y", b64u(y)))
            .put("typ", "dpop+jwt")
        val payload = JSONObject()
            .put("htm", method.uppercase())
            .put("htu", url)
            .put("iat", now() / 1000 + clockOffsetS)
            .put("jti", makeJti())
        token?.let { payload.put("ath", tokenHash(it)) }
        currentNonce?.let { payload.put("nonce", it) }
        val input = b64u(header.toString().toByteArray()) + "." + b64u(payload.toString().toByteArray())
        val signature = keys.sign(entry.key, input.toByteArray()) ?: return null
        if (signature.size != 64) return null
        return input + "." + b64u(signature)
    }

    private fun thumbprint(key: DeviceKeyMaterial): String? {
        val (x, y) = keys.publicCoordinates(key) ?: return null
        return thumbprint(x, y)
    }

    companion object {
        const val MAX_KEYS = 4
        const val PENDING_MAX_AGE_MS = 24L * 60 * 60 * 1000

        /** RFC 7638: SHA-256 over the canonical JWK — members in this exact order, no whitespace. */
        fun thumbprint(x: ByteArray, y: ByteArray): String {
            val canonical = "{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"${b64u(x)}\",\"y\":\"${b64u(y)}\"}"
            return b64u(MessageDigest.getInstance("SHA-256").digest(canonical.toByteArray()))
        }

        fun tokenHash(token: String): String = b64u(MessageDigest.getInstance("SHA-256").digest(token.toByteArray()))

        fun b64u(bytes: ByteArray): String = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)

        /** The claims of a JWT, unverified — only ever to read what the SERVER wrote into a token it gave us. */
        fun claims(jwt: String): JSONObject? = runCatching {
            val parts = jwt.split(".")
            require(parts.size == 3)
            JSONObject(String(Base64.getUrlDecoder().decode(parts[1].trimEnd('=')), Charsets.UTF_8))
        }.getOrNull()

        /** The key a session says it is bound to (`cnf.jkt`), from its access token. `null` = not bound. */
        fun boundKey(accessToken: String): String? =
            claims(accessToken)?.optJSONObject("cnf")?.optString("jkt")?.takeIf { it.isNotEmpty() }

        fun encode(entries: List<Entry>, nonce: String?): String {
            val list = JSONArray()
            entries.forEach { e ->
                list.put(JSONObject().put("jkt", e.jkt).put("kind", e.key.kind).put("key", e.key.handle)
                    .put("at", e.at).put("pending", e.pending).apply { e.rt?.let { put("rt", it) } })
            }
            return JSONObject().put("v", 1).put("keys", list).apply { nonce?.let { put("nonce", it) } }.toString()
        }

        fun decode(raw: String): Pair<List<Entry>, String?>? = runCatching {
            val o = JSONObject(raw)
            require(o.optInt("v") == 1)
            val list = o.getJSONArray("keys")
            val out = (0 until list.length()).mapNotNull { i ->
                val e = list.optJSONObject(i) ?: return@mapNotNull null
                val jkt = e.optString("jkt").takeIf { it.isNotEmpty() } ?: return@mapNotNull null
                val kind = e.optString("kind").takeIf { it == "ks" || it == "soft" } ?: return@mapNotNull null
                val handle = e.optString("key").takeIf { it.isNotEmpty() } ?: return@mapNotNull null
                Entry(jkt, DeviceKeyMaterial(kind, handle), e.optLong("at"), e.optBoolean("pending"),
                    if (e.has("rt")) e.optString("rt") else null)
            }
            out to (if (o.has("nonce")) o.optString("nonce") else null)
        }.getOrNull()
    }
}
