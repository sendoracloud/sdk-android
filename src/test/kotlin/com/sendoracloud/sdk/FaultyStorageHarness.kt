package com.sendoracloud.sdk

import android.content.SharedPreferences
import com.sendoracloud.sdk.internal.AuthStore
import com.sendoracloud.sdk.internal.AuthTransport
import kotlinx.coroutines.runBlocking
import org.json.JSONObject
import java.io.BufferedReader
import java.io.InputStreamReader
import java.net.InetAddress
import java.net.ServerSocket
import kotlin.concurrent.thread

/**
 * Durability step 1 (s58.415, docs/audit/sdk-auth-s58.415/faulty-storage-scenarios.md): the doubles
 * [FaultyStorageTest] drives the auth machine with. Every earlier harness modelled storage as a perfect,
 * synchronous, instantly durable map; these can fail.
 */

// ─── known-defect marker ────────────────────────────────────────────────────

/**
 * Runs [block], which asserts the durability invariant against TODAY's code. PASSES when the block throws an
 * [AssertionError] (the defect is still there — the message is printed so a run shows what was observed);
 * FAILS with "<id> now passes — remove knownDefect" when it does not, so the fix must flip the scenario to a
 * plain test in the same commit. Any other exception propagates: a harness bug is never swallowed as "defect".
 * ⚠ It still passes on ANY assertion failure, which is why every scenario has a plain CONTROL beside it.
 */
internal fun knownDefect(id: String, block: suspend () -> Unit) {
    try {
        runBlocking { block() }
    } catch (e: AssertionError) {
        println("[knownDefect $id] still failing: ${e.message}")
        return
    }
    throw AssertionError("$id now passes — remove knownDefect")
}

// ─── the faulty SharedPreferences (drives the REAL Storage class) ───────────

/**
 * A [SharedPreferences] that models `SharedPreferencesImpl` closely enough to lose a write:
 *  - [disk] is the XML file. A new instance over the same map is a cold start (process memory re-loaded from it).
 *  - Process memory is updated by every editor at once, exactly like `commitToMemory()`; the DISK write is a
 *    snapshot of the WHOLE map (Android writes the full file, never one key).
 *  - `apply()` lands immediately unless [bufferApply] is set; then the snapshot waits in a queue that
 *    [flush] writes (QueuedWork drained) and [kill] drops (process death before the flush).
 *  - `commit()` writes synchronously (superseding queued applies, as the real writer does) and returns
 *    `false` when the disk write fails.
 *  - [diskFull] / [failWrite]: the disk write fails (ENOSPC, I/O error). Memory keeps the value — the process
 *    still believes it — and `apply()` reports nothing.
 *  - [readFault]: a read throws (`SecurityException("Could not decrypt value")`, a transient Keystore error).
 *  - [corrupt]: replace a stored value with garbage, on disk and in memory.
 */
internal class FaultyPrefs(val disk: MutableMap<String, Any?>) : SharedPreferences {
    private val mem: MutableMap<String, Any?> = HashMap(disk)
    private val queued = ArrayList<Map<String, Any?>>()

    @Volatile var bufferApply = false
    @Volatile var diskFull = false
    @Volatile var failWrite: ((touched: Set<String>) -> Boolean)? = null
    @Volatile var readFault: ((key: String?) -> Throwable?)? = null
    var failedDiskWrites = 0
    var commits = 0
    var applies = 0

    fun flush() {
        queued.lastOrNull()?.let { writeDisk(it, emptySet()) }
        queued.clear()
    }

    /** Process death: whatever `apply()` queued never reaches the file. */
    fun kill() { queued.clear() }

    fun corrupt(key: String, garbage: String = "{\"v\":1,\"userId\":") {
        mem[key] = garbage
        disk[key] = garbage
    }

    private fun writeDisk(snapshot: Map<String, Any?>, touched: Set<String>): Boolean {
        if (diskFull || failWrite?.invoke(touched) == true) { failedDiskWrites++; return false }
        disk.clear()
        disk.putAll(snapshot)
        return true
    }

    private fun read(key: String?) { readFault?.invoke(key)?.let { throw it } }

    override fun getAll(): MutableMap<String, *> { read(null); return HashMap(mem) }
    override fun getString(key: String, defValue: String?): String? { read(key); return mem[key] as? String ?: defValue }
    @Suppress("UNCHECKED_CAST")
    override fun getStringSet(key: String, defValues: MutableSet<String>?): MutableSet<String>? { read(key); return mem[key] as? MutableSet<String> ?: defValues }
    override fun getInt(key: String, defValue: Int): Int { read(key); return mem[key] as? Int ?: defValue }
    override fun getLong(key: String, defValue: Long): Long { read(key); return mem[key] as? Long ?: defValue }
    override fun getFloat(key: String, defValue: Float): Float { read(key); return mem[key] as? Float ?: defValue }
    override fun getBoolean(key: String, defValue: Boolean): Boolean { read(key); return mem[key] as? Boolean ?: defValue }
    override fun contains(key: String): Boolean { read(key); return mem.containsKey(key) }
    override fun registerOnSharedPreferenceChangeListener(listener: SharedPreferences.OnSharedPreferenceChangeListener?) {}
    override fun unregisterOnSharedPreferenceChangeListener(listener: SharedPreferences.OnSharedPreferenceChangeListener?) {}

    override fun edit(): SharedPreferences.Editor = object : SharedPreferences.Editor {
        private val puts = linkedMapOf<String, Any?>()
        private val removes = linkedSetOf<String>()
        private var clear = false
        override fun putString(key: String, value: String?) = apply { puts[key] = value }
        override fun putStringSet(key: String, values: MutableSet<String>?) = apply { puts[key] = values }
        override fun putInt(key: String, value: Int) = apply { puts[key] = value }
        override fun putLong(key: String, value: Long) = apply { puts[key] = value }
        override fun putFloat(key: String, value: Float) = apply { puts[key] = value }
        override fun putBoolean(key: String, value: Boolean) = apply { puts[key] = value }
        override fun remove(key: String) = apply { removes += key }
        override fun clear() = apply { clear = true }

        private fun toMemory(): Set<String> {
            if (clear) mem.clear()
            removes.forEach { mem.remove(it) }
            puts.forEach { (k, v) -> if (v == null) mem.remove(k) else mem[k] = v }
            return removes + puts.keys
        }

        override fun commit(): Boolean {
            commits++
            val touched = toMemory()
            queued.clear()
            return writeDisk(HashMap(mem), touched)
        }

        override fun apply() {
            applies++
            val touched = toMemory()
            if (bufferApply) queued += HashMap(mem) else writeDisk(HashMap(mem), touched)
        }
    }
}

// ─── the fake server: rotation, 60 s grace, reuse ───────────────────────────

internal class FakeClock(var now: Long = 1_760_000_000_000L)

/**
 * The server rule the SDK depends on (service.ts / refresh-guard.ts): `/token/refresh` rotates R1 → R2 and marks R1
 * `rotated_to` R2; R1 presented again within 60 s of the rotation is a grace replay (the SAME pair); after 60 s it is
 * 401 `INVALID_REFRESH_TOKEN` with `error.details.endReason = "reuse"` (a guest's family is kept, so R2 stays live).
 */
internal class FakeAuthServer(private val clock: FakeClock) {
    private class Tok(val user: SendoraCloudAuthUser, var rotatedTo: String? = null, var rotatedAt: Long = 0L, var pairAccess: String? = null)

    private val tokens = linkedMapOf<String, Tok>()
    private var seq = 1
    var mints = 0
    /** Every refresh token presented to `/token/refresh`, in order, and the verdict it got. */
    val presented = mutableListOf<Pair<String, String>>()
    /** Called after the server has COMMITTED a rotation (old, new) — where a fault is armed "after the server rotated". */
    var onRotate: ((String, String) -> Unit)? = null
    /** FS5: the next rotation is committed but its response never reaches the SDK (`null` = transport failure). */
    var loseNextRotationResponse = false

    val graceMs = 60_000L

    fun issue(user: SendoraCloudAuthUser, refresh: String) { tokens[refresh] = Tok(user) }

    /** A rotation that happened earlier and whose answer this device never stored (FS6's precondition). */
    fun rotatedEarlier(refresh: String, to: String, at: Long) {
        val t = tokens.getValue(refresh)
        t.rotatedTo = to; t.rotatedAt = at; t.pairAccess = jwt(t.user.id, "sid-${t.user.id}", anonymous = t.user.isAnonymous)
        tokens[to] = Tok(t.user)
    }

    /** The refresh token the server considers live for [userId] (the head of its rotation chain). */
    fun liveTokenFor(userId: String): String? = tokens.entries.lastOrNull { it.value.user.id == userId && it.value.rotatedTo == null }?.key

    fun lastVerdict(): String = presented.lastOrNull()?.let { "${it.first} → ${it.second}" } ?: "<no refresh presented>"

    /** The envelope (or `null` = lost) for `/token/refresh`, plus the HTTP status to send over a real socket. */
    fun refresh(token: String): Pair<Int, Map<String, Any?>?> {
        val t = tokens[token]
        if (t == null) {
            presented += token to "dead(deleted)"
            return 401 to deadRefresh("deleted")
        }
        val rotatedTo = t.rotatedTo
        if (rotatedTo == null) {
            val next = "R${++seq}"
            val access = jwt(t.user.id, "sid-${t.user.id}", anonymous = t.user.isAnonymous)
            t.rotatedTo = next; t.rotatedAt = clock.now; t.pairAccess = access
            tokens[next] = Tok(t.user)
            onRotate?.invoke(token, next)
            if (loseNextRotationResponse) {
                loseNextRotationResponse = false
                presented += token to "rotated→$next (response lost)"
                return 200 to null
            }
            presented += token to "rotated→$next"
            return 200 to refreshEnvelope(t.user, access, next)
        }
        if (clock.now - t.rotatedAt <= graceMs) {
            presented += token to "grace→$rotatedTo"
            return 200 to refreshEnvelope(t.user, t.pairAccess!!, rotatedTo)
        }
        presented += token to "dead(reuse)"
        return 401 to deadRefresh("reuse")
    }

    fun mint(): Map<String, Any?> {
        mints++
        val u = user("99999999-0000-4000-8000-0000000000%02d".format(mints), anonymous = true)
        val r = "M$mints"
        issue(u, r)
        return sessionEnvelope(u, jwt(u.id, "sid-${u.id}"), r)
    }

    /** Route a request the way the backend would. */
    fun handle(path: String, body: Map<String, Any?>?, login: SendoraCloudAuthUser?): Pair<Int, Map<String, Any?>?> = when (path) {
        "/auth-service/token/refresh" -> refresh(body?.get("refreshToken") as? String ?: "")
        "/auth-service/anonymous" -> 200 to mint()
        "/auth-service/login" -> login?.let { u -> "L${++seq}".let { r -> issue(u, r); 200 to sessionEnvelope(u, jwt(u.id, "sid-${u.id}", anonymous = u.isAnonymous), r) } }
            ?: (401 to errorEnvelope("INVALID_CREDENTIALS", 401))
        "/auth-service/guest/held", "/auth-service/token/revoke" -> 200 to okEnvelope()
        else -> 404 to errorEnvelope("NOT_FOUND", 404)
    }

    /** Answer the scripted [StubTransport] from this server. */
    fun wire(stub: StubTransport, login: SendoraCloudAuthUser? = null) {
        for (p in listOf("/auth-service/token/refresh", "/auth-service/anonymous", "/auth-service/login", "/auth-service/guest/held", "/auth-service/token/revoke")) {
            stub.on(p) { req -> handle(req.path, req.body, login).second }
        }
    }
}

// ─── a machine over any store / transport, sharing one clock across "processes" ───

internal class FsRig(
    val store: AuthStore,
    val server: FakeAuthServer,
    val clock: FakeClock,
    transport: AuthTransport? = null,
    login: SendoraCloudAuthUser? = null,
) {
    val stub = StubTransport()
    val cron = RecordingCron()
    val events = mutableListOf<AuthStateChange>()
    /** (step-2 T2) `UserManager.isUserUnlocked`; `false` models a locked device. */
    @Volatile var unlocked = true
    /** (rev 3) the machine's timers, on the shared fake clock — they run when the test advances it. */
    val scheduler = FakeScheduler({ clock.now }, { clock.now = it })
    private val wired = server.wire(stub, login)
    val auth: SendoraCloudAuth = SendoraCloudAuth(
        client = transport ?: stub,
        storage = store,
        onIdentityChange = {},
        onAnonymousWipe = {},
        cron = cron,
        clock = { clock.now },
        background = { block -> runBlocking { block() } },
        eventSink = { events += it },
        sleep = { clock.now += it },
        schedule = { ms, block -> scheduler.schedule(ms, block) },
        deviceUnlocked = { unlocked },
    )
    val eventNames get() = events.map { it.event }
}

// ─── a loopback HTTP server that answers from FakeAuthServer, optionally slowly ───

/**
 * A raw-socket HTTP/1.1 responder on 127.0.0.1 (the unit-test classpath has no `com.sun.net.httpserver`), so the
 * REAL `ApiClient` — `withTimeoutOrNull(10_000)` around a blocking `HttpURLConnection` — sits between the machine and
 * [FakeAuthServer]. With [dripNext] set, the next answer is sent in pieces that each arrive inside the 5 s socket
 * read timeout but complete after 10 s: the server committed and answered, and the client's timeout discards it.
 */
internal class DripServer(private val server: FakeAuthServer) : AutoCloseable {
    @Volatile var dripNext = false
    private val socket = ServerSocket(0, 50, InetAddress.getByName("127.0.0.1"))
    val baseUrl: String get() = "http://127.0.0.1:${socket.localPort}"

    init {
        thread(isDaemon = true) {
            while (!socket.isClosed) {
                val s = runCatching { socket.accept() }.getOrNull() ?: break
                s.use { conn ->
                    val reader = BufferedReader(InputStreamReader(conn.getInputStream(), Charsets.UTF_8))
                    val requestLine = reader.readLine() ?: return@use
                    var length = 0
                    while (true) {
                        val line = reader.readLine() ?: break
                        if (line.isEmpty()) break
                        if (line.lowercase().startsWith("content-length:")) length = line.substringAfter(":").trim().toInt()
                    }
                    val buf = CharArray(length)
                    var read = 0
                    while (read < length) { val n = reader.read(buf, read, length - read); if (n < 0) break; read += n }
                    val path = requestLine.split(" ").getOrElse(1) { "" }.removePrefix("/api/v1")
                    val body = runCatching { JSONObject(String(buf, 0, read)) }.getOrNull()?.let { o -> o.keys().asSequence().associateWith { o.opt(it) } }
                    val (status, envelope) = server.handle(path, body, null)
                    val bytes = JSONObject(envelope ?: emptyMap<String, Any?>()).toString().toByteArray(Charsets.UTF_8)
                    val head = "HTTP/1.1 $status X\r\nContent-Type: application/json\r\nContent-Length: ${bytes.size}\r\nConnection: close\r\n\r\n".toByteArray(Charsets.ISO_8859_1)
                    val out = conn.getOutputStream()
                    if (dripNext) {
                        dripNext = false
                        Thread.sleep(4_000); out.write(head); out.flush()
                        Thread.sleep(4_000); out.write(bytes, 0, bytes.size / 2); out.flush()
                        Thread.sleep(2_600); out.write(bytes, bytes.size / 2, bytes.size - bytes.size / 2); out.flush()
                    } else {
                        out.write(head); out.write(bytes); out.flush()
                    }
                }
            }
        }
    }

    override fun close() = socket.close()
}
