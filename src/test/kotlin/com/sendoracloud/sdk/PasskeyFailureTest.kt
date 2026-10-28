package com.sendoracloud.sdk

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * s58.415 (audit LOW): a passkey call that did not succeed carries what actually happened. Every server refusal read as
 * "Malformed … response" (UNKNOWN), so a rate limit, a locked account and a bad assertion were indistinguishable, and
 * `retryable` was wrong for most of them. Envelopes here are the shapes `ApiClient` returns (error + stamped status).
 */
class PasskeyFailureTest {
    private fun refusal(code: String?, status: Int) =
        mapOf("success" to false, "error" to mapOf("code" to code, "message" to "nope", "status" to status))

    @Test fun `no answer is NETWORK and retryable`() {
        val e = passkeyFailureOf(null, "authenticate/finish")
        assertTrue(e is SendoraCloudPasskeys.PasskeyError.Network)
        assertTrue(e.retryable)
    }

    @Test fun `a 429 is RATE_LIMITED and retryable (was UNKNOWN)`() {
        val e = passkeyFailureOf(refusal("RATE_LIMITED", 429), "authenticate/start")
        assertEquals(SendoraCloudAuthErrorKind.RATE_LIMITED, e.kind)
        assertTrue(e.retryable)
        assertEquals("RATE_LIMITED", (e as SendoraCloudPasskeys.PasskeyError.Unknown).code)
    }

    @Test fun `an ACCOUNT_LOCKED refusal says so`() {
        assertEquals(SendoraCloudAuthErrorKind.ACCOUNT_LOCKED, passkeyFailureOf(refusal("ACCOUNT_LOCKED", 403), "authenticate/finish").kind)
    }

    @Test fun `a 401 bad assertion is Unauthorized (INVALID_CREDENTIAL)`() {
        val e = passkeyFailureOf(refusal("UNAUTHORIZED", 401), "authenticate/finish")
        assertTrue(e is SendoraCloudPasskeys.PasskeyError.Unauthorized)
    }

    @Test fun `a code-less 503 classifies by status as SERVER`() {
        assertEquals(SendoraCloudAuthErrorKind.SERVER, passkeyFailureOf(refusal(null, 503), "register/finish").kind)
    }

    @Test fun `a 2xx without the expected field is still malformed (UNKNOWN)`() {
        val e = passkeyFailureOf(mapOf("success" to true, "data" to null), "register/start")
        assertEquals(SendoraCloudAuthErrorKind.UNKNOWN, e.kind)
    }

    @Test fun `the 4_32_0 one-argument constructor still exists`() {
        assertEquals(SendoraCloudAuthErrorKind.UNKNOWN, SendoraCloudPasskeys.PasskeyError.Unknown("x").kind)
    }
}
