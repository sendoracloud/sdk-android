package com.sendoracloud.sdk

import com.sendoracloud.sdk.internal.AuthTransport
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

/**
 * Unreleased (s58.406) — TicketHistory asks: [SendoraCloudSupport.listMyTickets] filters,
 * [SendoraCloudSupport.listMyTicketsPage] cursor paging, `createTicket` 409
 * `ACTIVE_TICKET_EXISTS`, and the hosted ticket-history URL options, through a recording transport.
 *
 * Mutations that must turn this red: an option sent when not given; the comma list or flag spelled differently;
 * `limit` not range-checked; statuses + activeOnly let through; a bad option still sends a request; the 409's
 * `details.ticketId` dropped; a non-UUID `ticketId` let onto the page URL; an option added when unset; the cursor not
 * sent, sent unencoded or an empty one let through; `pagination.nextCursor` not read.
 */
class SupportTicketFiltersTest {
    private class Rec(val method: String, val path: String, val headers: Map<String, String>?)

    private class FakeTransport : AuthTransport {
        val calls = mutableListOf<Rec>()
        val replies = mutableMapOf<String, Map<String, Any?>?>()
        override suspend fun post(path: String, body: Map<String, Any?>, extraHeaders: Map<String, String>?): Map<String, Any?>? {
            calls += Rec("POST", path, extraHeaders); return replies["POST $path"]
        }
        override suspend fun get(path: String, extraHeaders: Map<String, String>?): Map<String, Any?>? {
            calls += Rec("GET", path, extraHeaders)
            return replies["GET $path"] ?: mapOf("success" to true, "data" to emptyList<Any?>())
        }
        override suspend fun delete(path: String, extraHeaders: Map<String, String>?): Map<String, Any?>? {
            calls += Rec("DELETE", path, extraHeaders); return replies["DELETE $path"]
        }
    }

    private fun support(t: FakeTransport, token: String? = "tok-1") = SendoraCloudSupport(
        transportProvider = { t },
        tokenProvider = { token },
        contextProvider = { emptyMap() },
    )

    // ── listMyTickets ───────────────────────────────────────────────

    @Test fun withoutOptions_theRequestIsUnchanged() = runTest {
        val t = FakeTransport()
        support(t).listMyTickets("w1")
        support(t).listMyTickets("w1", statuses = null, activeOnly = false, limit = null)
        assertEquals(listOf(SendoraCloudSupport.myTicketsPath("w1"), SendoraCloudSupport.myTicketsPath("w1")), t.calls.map { it.path })
        assertEquals("Bearer tok-1", t.calls.last().headers?.get("Authorization"))
    }

    @Test fun eachOptionGoesOnTheQueryExactly() = runTest {
        data class Case(val statuses: List<String>?, val activeOnly: Boolean, val limit: Int?, val query: String)
        val cases = listOf(
            Case(listOf("open", "pending"), false, null, "statuses=open,pending"),
            Case(listOf("resolved", "closed", "resolved"), false, null, "statuses=resolved,closed"),
            Case(null, true, null, "activeOnly=true"),
            Case(null, false, 10, "limit=10"),
            Case(null, false, 1, "limit=1"),
            Case(null, false, 50, "limit=50"),
            Case(null, true, 20, "activeOnly=true&limit=20"),
            Case(listOf("closed"), false, 5, "statuses=closed&limit=5"),
        )
        for (c in cases) {
            val t = FakeTransport()
            support(t).listMyTickets("w1", c.statuses, c.activeOnly, c.limit)
            assertEquals(c.toString(), SendoraCloudSupport.myTicketsPath("w1") + "?${c.query}", t.calls.single().path)
        }
    }

    @Test fun aBadOption_throwsInvalidArgument_andSendsNothing() = runTest {
        data class Case(val statuses: List<String>?, val activeOnly: Boolean, val limit: Int?)
        val cases = listOf(
            Case(null, false, 0), Case(null, false, 51), Case(null, false, -1),
            Case(emptyList(), false, null), Case(listOf("open", "archived"), false, null), Case(listOf("OPEN"), false, null),
            Case(listOf("open"), true, null),
        )
        for (c in cases) {
            val t = FakeTransport()
            try {
                support(t).listMyTickets("w1", c.statuses, c.activeOnly, c.limit)
                fail("expected INVALID_ARGUMENT for $c")
            } catch (e: SendoraSupportException) {
                assertEquals(c.toString(), "INVALID_ARGUMENT", e.code)
                assertNull(e.activeTicketId)
            }
            assertTrue(c.toString(), t.calls.isEmpty())
        }
    }

    // ── listMyTicketsPage (cursor paging) ───────────────────────────

    private val row1 = mapOf<String, Any?>("id" to "6f1a2b3c-4d5e-4f60-8a9b-0c1d2e3f4a5b", "subject" to "Lost coins",
        "status" to "open", "priority" to "normal", "createdAt" to "2026-10-01T00:00:00Z",
        "updatedAt" to "2026-10-02T00:00:00Z", "resolvedAt" to null, "unread" to true)
    private val row2 = mapOf<String, Any?>("id" to "7a1a2b3c-4d5e-4f60-8a9b-0c1d2e3f4a5b", "subject" to "Crash",
        "status" to "closed", "priority" to "high", "createdAt" to "2026-09-01T00:00:00Z",
        "updatedAt" to "2026-09-03T00:00:00Z", "resolvedAt" to "2026-09-03T00:00:00Z", "unread" to false)

    @Test fun page_sendsTheEncodedCursor_exactly() = runTest {
        data class Case(val cursor: String?, val limit: Int?, val statuses: List<String>?, val activeOnly: Boolean, val query: String)
        val cases = listOf(
            Case(null, null, null, false, ""),
            Case("abc123", null, null, false, "?cursor=abc123"),
            Case("eyJ0Ijo+/=&x y", 10, null, false, "?limit=10&cursor=eyJ0Ijo%2B%2F%3D%26x%20y"),
            Case("c-1._", 5, listOf("open", "pending"), false, "?statuses=open,pending&limit=5&cursor=c-1._"),
            Case("c2", null, null, true, "?activeOnly=true&cursor=c2"),
        )
        for (c in cases) {
            val t = FakeTransport()
            support(t).listMyTicketsPage("w1", cursor = c.cursor, limit = c.limit, statuses = c.statuses, activeOnly = c.activeOnly)
            assertEquals(c.toString(), SendoraCloudSupport.myTicketsPath("w1") + c.query, t.calls.single().path)
            assertEquals("Bearer tok-1", t.calls.single().headers?.get("Authorization"))
        }
    }

    @Test fun page_decodesTicketsAndNextCursor() = runTest {
        val t = FakeTransport()
        val path = SendoraCloudSupport.myTicketsPath("w1")
        t.replies["GET $path?limit=2"] = mapOf("success" to true, "data" to listOf(row1, row2),
            "pagination" to mapOf("limit" to 2, "nextCursor" to "next+/=1"))
        val page = support(t).listMyTicketsPage("w1", limit = 2)
        assertEquals("next+/=1", page.nextCursor)
        assertEquals(listOf("6f1a2b3c-4d5e-4f60-8a9b-0c1d2e3f4a5b", "7a1a2b3c-4d5e-4f60-8a9b-0c1d2e3f4a5b"), page.tickets.map { it.id })
        assertEquals(
            SendoraMyTicketSummary("6f1a2b3c-4d5e-4f60-8a9b-0c1d2e3f4a5b", "Lost coins", "open", "normal",
                "2026-10-01T00:00:00Z", "2026-10-02T00:00:00Z", null, true),
            page.tickets.first(),
        )
        assertEquals("2026-09-03T00:00:00Z", page.tickets.last().resolvedAt)
        // The next page round-trips the cursor, encoded.
        support(t).listMyTicketsPage("w1", cursor = page.nextCursor, limit = 2)
        assertEquals("$path?limit=2&cursor=next%2B%2F%3D1", t.calls.last().path)
        // The list overload returns the same first page's rows and sends no cursor.
        assertEquals(page.tickets, support(t).listMyTickets("w1", limit = 2))
        assertEquals("$path?limit=2", t.calls.last().path)
    }

    @Test fun page_withoutPagination_orANullCursor_isTheLastPage() = runTest {
        val bodies = listOf(
            mapOf("success" to true, "data" to listOf(row1)), // an older server
            mapOf("success" to true, "data" to listOf(row1), "pagination" to mapOf("limit" to 50, "nextCursor" to null)),
            mapOf("success" to true, "data" to listOf(row1), "pagination" to mapOf("limit" to 50)),
            mapOf("success" to true, "data" to listOf(row1), "pagination" to mapOf("limit" to 50, "nextCursor" to "")),
        )
        for (body in bodies) {
            val t = FakeTransport()
            t.replies["GET ${SendoraCloudSupport.myTicketsPath("w1")}"] = body
            val page = support(t).listMyTicketsPage("w1")
            assertNull(body.toString(), page.nextCursor)
            assertEquals(listOf("Lost coins"), page.tickets.map { it.subject })
        }
    }

    @Test fun page_anEmptyCursor_throwsInvalidArgument_andSendsNothing() = runTest {
        for ((cursor, limit) in listOf("" to null, "" to 10, "ok" to 0)) {
            val t = FakeTransport()
            try {
                support(t).listMyTicketsPage("w1", cursor = cursor, limit = limit)
                fail("expected INVALID_ARGUMENT for '$cursor' $limit")
            } catch (e: SendoraSupportException) {
                assertEquals("INVALID_ARGUMENT", e.code)
                assertEquals(0, e.status)
            }
            assertTrue(t.calls.isEmpty())
        }
        // Refused before the token lookup: no session is needed to be told the cursor is bad.
        val t = FakeTransport()
        try {
            support(t, token = null).listMyTicketsPage("w1", cursor = "")
            fail("expected INVALID_ARGUMENT")
        } catch (e: SendoraSupportException) {
            assertEquals("INVALID_ARGUMENT", e.code)
        }
        assertTrue(t.calls.isEmpty())
    }

    // ── createTicket 409 ────────────────────────────────────────────

    private fun refused(status: Int, code: String, details: Map<String, Any?>?) = mapOf(
        "success" to false,
        "error" to mapOf("code" to code, "message" to code, "status" to status, "details" to details),
    )

    @Test fun createTicket_activeTicketExists_carriesTheTicketId() = runTest {
        val t = FakeTransport()
        t.replies["POST /support/tickets"] = refused(409, "ACTIVE_TICKET_EXISTS", mapOf("ticketId" to "6f1a2b3c-4d5e-4f60-8a9b-0c1d2e3f4a5b"))
        try {
            support(t).createTicket("s", "b")
            fail("expected a refusal")
        } catch (e: SendoraSupportException) {
            assertEquals("ACTIVE_TICKET_EXISTS", e.code)
            assertEquals(409, e.status)
            assertEquals("6f1a2b3c-4d5e-4f60-8a9b-0c1d2e3f4a5b", e.activeTicketId)
        }
    }

    @Test fun otherRefusals_haveNoActiveTicketId() = runTest {
        val t = FakeTransport()
        t.replies["POST /support/tickets"] = refused(422, "VALIDATION_ERROR", mapOf("ticketId" to "6f1a2b3c-4d5e-4f60-8a9b-0c1d2e3f4a5b"))
        try {
            support(t).createTicket("s", "b")
            fail("expected a refusal")
        } catch (e: SendoraSupportException) {
            assertEquals("VALIDATION_ERROR", e.code)
            assertNull(e.activeTicketId)
        }
        // The 4.27.0 constructor still works and carries no id.
        assertNull(SendoraSupportException("X", 1, "m").activeTicketId)
        assertEquals("t", SendoraSupportException("X", 1, "m", "t").activeTicketId)
    }

    /** Never run — it only has to COMPILE: every pre-existing call shape still resolves (to the 4.27.0 overload). */
    @Suppress("unused")
    private suspend fun preExistingCallShapesStillCompile(s: SendoraCloudSupport, a: android.app.Activity) {
        s.presentTicketHistory(a, "w1")
        s.presentTicketHistory(a, widgetId = "w1", accent = "#22c55e")
        s.presentTicketHistory(a, "w1", "dark") { }
        s.presentTicketHistory(a, "w1", "auto", null, null)
        s.presentTicketHistory(a, "w1", ticketId = "6f1a2b3c-4d5e-4f60-8a9b-0c1d2e3f4a5b", readOnlyFinished = true) { }
        s.listMyTickets("w1")
        s.listMyTickets("w1", limit = 10)
        s.listMyTicketsPage("w1")
        s.listMyTicketsPage("w1", "cursor-1")
        val ref: suspend (String) -> List<SendoraMyTicketSummary> = s::listMyTickets
        ref("w1")
    }

    // ── hosted ticket-history URL ───────────────────────────────────

    private fun historyUrl(
        ticketId: String? = null,
        readOnlyFinished: Boolean = false,
        statuses: List<String>? = null,
        activeOnly: Boolean = false,
        limit: Int? = null,
        token: String? = "tok.1",
    ) = SendoraCloudSupport.ticketHistoryUrl("https://go.test", "w1", "auto", "#22c55e", token, ticketId,
        readOnlyFinished, statuses, activeOnly, limit)

    private val base = "https://go.test/embed/tickets?widgetId=w1&theme=auto&accent=%2322c55e"

    @Test fun historyUrl_withoutOptions_isTheOldUrl() {
        assertEquals("$base#access=tok.1", historyUrl())
        assertEquals(base, historyUrl(token = null))
    }

    @Test fun historyUrl_addsEachOptionWhenSet() {
        val id = "6F1A2B3C-4d5e-4f60-8a9b-0c1d2e3f4a5b"
        assertEquals("$base&ticketId=$id&readOnlyFinished=1&statuses=resolved,closed&limit=20#access=tok.1",
            historyUrl(ticketId = id, readOnlyFinished = true, statuses = listOf("resolved", "closed"), limit = 20))
        assertEquals("$base&activeOnly=1", historyUrl(activeOnly = true, token = null))
    }

    @Test fun historyUrl_dropsWhatTheServerWouldRefuse() {
        for (bad in listOf("t1", "", "6f1a2b3c-4d5e-4f60-8a9b-0c1d2e3f4a5b&widgetId=x", "6f1a2b3c4d5e4f608a9b0c1d2e3f4a5b")) {
            assertEquals(bad, base, historyUrl(ticketId = bad, token = null))
        }
        assertEquals(base, historyUrl(statuses = listOf("archived", "OPEN"), token = null))
        assertEquals(base, historyUrl(statuses = emptyList(), token = null))
        assertEquals("$base&statuses=open", historyUrl(statuses = listOf("open", "archived", "open"), token = null))
        assertEquals("$base&activeOnly=1", historyUrl(statuses = listOf("open"), activeOnly = true, token = null))
        assertEquals(base, historyUrl(limit = 0, token = null))
        assertEquals(base, historyUrl(limit = 51, token = null))
        assertEquals(base, historyUrl(readOnlyFinished = false, token = null))
    }
}
