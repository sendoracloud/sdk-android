package com.sendoracloud.sdk.internal

// ADR-039 (4.34.0) — where proofs meet requests. Port of iOS 5.11.0 `DeviceBoundTransport.swift`.
//
// [around] wraps ONE HTTP exchange. It is the only place that decides which request carries a proof and what a
// proof-related answer means, so the auth machine is not touched: it still sends the same bodies and reads the same
// answers.
//
//   SIGN-IN (a session may be born)   → a NEW key, `pending`, proof without `ath`. The answer's access token names
//                                        the key (`cnf.jkt`) → kept; anything else → dropped; no answer → kept pending.
//   REFRESH / REVOKE / MERGE          → the session's own key, proof naming that token (`ath`).
//   `POP_INVALID` nonce | clock       → take what the server said, sign again, send ONCE more (token routes only).
//   refresh `POP_REQUIRED`, key LOST  → answered to the machine as a dead session (below).
//
// ⚠ A guest is never bound (the server's rule), so `/anonymous` and every guest refresh pass through untouched.

/** One answer, as [DeviceBinding.around] sees it. [nonce] = the `DPoP-Nonce` response header. */
internal class BoundReply(val status: Int, val body: Map<String, Any?>?, val nonce: String?)

internal class DeviceBinding(val proofs: DeviceProofs) {

    private sealed class Role {
        object SignIn : Role()
        class Token(val path: String, val token: String, val sessionJkt: String?) : Role()
        class DeleteAccount(val jkt: String) : Role()
        object None : Role()
    }

    /**
     * Run one exchange. [send] performs it with the given `DPoP` header value (`null` = none) and is called at most
     * twice. The reply returned is either one [send] produced or, for a lost key, a synthesized dead-session answer.
     */
    fun around(
        method: String,
        path: String,
        url: String,
        body: Map<String, Any?>?,
        headers: Map<String, String>?,
        send: (dpop: String?) -> BoundReply,
    ): BoundReply {
        val role = roleOf(method.uppercase(), path, body, headers)
        if (role is Role.None) return send(null)
        val signedUrl = url.substringBefore('?').substringBefore('#')

        val made: DeviceProofs.Entry? = if (role is Role.SignIn) proofs.makeCandidate() else null
        var presence: DeviceProofs.Presence = DeviceProofs.Presence.Unknown
        val signer: DeviceProofs.Entry? = when (role) {
            is Role.SignIn -> made
            is Role.Token -> {
                if (role.sessionJkt != null) {
                    presence = proofs.presence(role.sessionJkt)
                    (presence as? DeviceProofs.Presence.Have)?.entry
                } else {
                    proofs.entryForRefreshToken(role.token)?.also { presence = DeviceProofs.Presence.Have(it) }
                }
            }
            else -> null
        }
        val proofToken = (role as? Role.Token)?.token

        fun attempt(): Pair<BoundReply, Boolean> {
            val proof = signer?.let { proofs.proof(it, method, signedUrl, proofToken) }
            val reply = send(proof)
            reply.nonce?.let { proofs.noteNonce(it) }
            return reply to (proof != null)
        }

        var (reply, sentProof) = attempt()
        // The two refusals the device repairs by itself — once, and only for a session's own token: the server never
        // refuses a SIGN-IN over its proof (a proof it cannot accept just leaves that session unbound).
        if (role is Role.Token && sentProof && reply.status == 403 && code(reply) == "POP_INVALID") {
            val details = details(reply)
            val repaired = when (details?.get("reason")) {
                "nonce" -> (details["nonce"] as? String)?.takeIf { it.isNotEmpty() }?.let { proofs.noteNonce(it); true } ?: false
                "clock" -> (details["serverTime"] as? Number)?.let { proofs.noteServerTime(it.toLong()); true } ?: false
                else -> false
            }
            if (repaired) {
                val second = attempt()
                reply = second.first
                sentProof = second.second
            }
        }

        val ok = reply.status in 200..299
        val issued = issuedTokens(reply.body)
        when (role) {
            is Role.SignIn -> if (made != null) {
                when {
                    // Bound only when the SERVER says so, in the token it just signed.
                    ok && issued?.first?.let(DeviceProofs::boundKey) == made.jkt -> proofs.promote(made.jkt, issued.second)
                    // No answer at all: the server may have bound the session. The key stays pending (pruned in a day).
                    reply.status == 0 -> {}
                    else -> proofs.drop(made.jkt)
                }
            }
            is Role.Token -> {
                (presence as? DeviceProofs.Presence.Have)?.entry?.let { e ->
                    when {
                        role.path == REVOKE -> proofs.drop(e.jkt) // signed out: gone from this device either way
                        ok && issued?.second != null -> proofs.noteRotation(e.jkt, issued.second!!)
                        role.path == REFRESH && reply.status == 401 && code(reply) == "INVALID_REFRESH_TOKEN" -> proofs.drop(e.jkt)
                    }
                }
                // ⚠ THE KEY IS GONE FOR GOOD (a restore onto another phone: tokens travel, the key cannot). The server
                // refuses without ending anything — rightly — and would refuse for ever, so the session would hang. For
                // THIS device the session is over: answered to the machine as the dead session it is. Only when the
                // record was READ and has no such key (`Lost`), never when it could not be read.
                if (role.path == REFRESH && reply.status == 403 && presence == DeviceProofs.Presence.Lost &&
                    (code(reply) == "POP_REQUIRED" || code(reply) == "POP_INVALID")
                ) return DEAD_SESSION
            }
            is Role.DeleteAccount -> if (ok) proofs.drop(role.jkt)
            Role.None -> {}
        }
        return reply
    }

    private fun roleOf(method: String, path: String, body: Map<String, Any?>?, headers: Map<String, String>?): Role {
        val bearer = headers?.entries?.firstOrNull { it.key.equals("Authorization", ignoreCase = true) }?.value
            ?.takeIf { it.startsWith("Bearer ") }?.removePrefix("Bearer ")
        if (method == "DELETE" && path == DELETE_ACCOUNT) {
            return bearer?.let(DeviceProofs::boundKey)?.let { Role.DeleteAccount(it) } ?: Role.None
        }
        if (method != "POST") return Role.None
        if (path in SIGN_IN_PATHS) return Role.SignIn
        if (path in LINK_PATHS) {
            // Only a guest's link is a birth. `is_anonymous` is the server's own claim in the caller's access token.
            val anonymous = bearer?.let(DeviceProofs::claims)?.optBoolean("is_anonymous", false) == true
            return if (anonymous) Role.SignIn else Role.None
        }
        if (path != REFRESH && path != REVOKE && path != MERGE) return Role.None
        val token = (if (path == MERGE) body?.get("targetRefreshToken") else body?.get("refreshToken")) as? String
        if (token.isNullOrEmpty()) return Role.None
        // An unbound session names no key and no stored key knows its token: no signer, sent as it always was.
        val hint = body?.get("accessTokenHint") as? String
        return Role.Token(path, token, hint?.let(DeviceProofs::boundKey))
    }

    @Suppress("UNCHECKED_CAST")
    private fun error(r: BoundReply): Map<String, Any?>? = r.body?.get("error") as? Map<String, Any?>
    private fun code(r: BoundReply): String? = error(r)?.get("code") as? String
    @Suppress("UNCHECKED_CAST")
    private fun details(r: BoundReply): Map<String, Any?>? = error(r)?.get("details") as? Map<String, Any?>

    /** (access, refresh) of an auth answer: nested under `data.tokens` (every route since s58.76) or flat under `data`. */
    @Suppress("UNCHECKED_CAST")
    private fun issuedTokens(body: Map<String, Any?>?): Pair<String?, String?>? {
        val data = body?.get("data") as? Map<String, Any?> ?: return null
        val t = (data["tokens"] as? Map<String, Any?>) ?: data
        val access = t["accessToken"] as? String
        val refresh = t["refreshToken"] as? String
        return if (access == null && refresh == null) null else access to refresh
    }

    companion object {
        /** Routes that can answer with a NEW session for an account. */
        val SIGN_IN_PATHS = setOf(
            "/auth-service/login", "/auth-service/login/social", "/auth-service/login/play-games",
            "/auth-service/signup", "/auth-service/mfa/challenge", "/auth-service/magic-link/verify",
            "/auth-service/email-otp/verify", "/auth-service/passkeys/authenticate/finish",
        )
        /** Routes that turn a GUEST into an account; for an account already signed in they only attach a credential. */
        val LINK_PATHS = setOf("/auth-service/me/link/email", "/auth-service/me/link/social", "/auth-service/me/link/play-games")
        const val REFRESH = "/auth-service/token/refresh"
        const val REVOKE = "/auth-service/token/revoke"
        const val MERGE = "/auth-service/merge"
        const val DELETE_ACCOUNT = "/auth-service/me"

        /** What the server says when a session has ended. `deviceKeyLost` is for logs and tests. */
        val DEAD_SESSION = BoundReply(
            401,
            mapOf(
                "success" to false,
                "error" to mapOf(
                    "code" to "INVALID_REFRESH_TOKEN",
                    "message" to "This session is bound to a device key that is not on this device — sign in again",
                    "details" to mapOf("endReason" to "revoked", "retryAfterSeconds" to 60, "deviceKeyLost" to true),
                ),
            ),
            null,
        )
    }
}
