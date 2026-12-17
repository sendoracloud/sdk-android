package com.sendoracloud.sdk

import com.sendoracloud.sdk.internal.AuthKeys
import com.sendoracloud.sdk.internal.AuthStore
import com.sendoracloud.sdk.internal.AuthTransport
import com.sendoracloud.sdk.internal.RefreshCron
import com.sendoracloud.sdk.internal.StorageReadException
import kotlinx.coroutines.CompletableDeferred
import org.json.JSONObject
import java.io.File
import java.util.Base64

/**
 * The JVM doubles the ADR-033 suites drive the auth machine with — no Context,
 * no network, no Android.
 *
 *  - [RecordingStore] records EVERY write (tier, key, value) so "zero storage
 *    writes" and "exactly these keys" are asserted on what happened, byte for
 *    byte, never on the source text.
 *  - [StubTransport] records every request (path, body, headers) and answers
 *    from scripted handlers, so INV-3 ("the body carries no guest hint") and
 *    "no network" rows are read off what was SENT. A handler may suspend on a
 *    gate, which is how the refresh/sign-in interleavings are driven.
 *  - [RecordingCron] records arm/disarm instead of ticking.
 */

internal data class StoreWrite(val tier: String, val key: String, val value: Any?)

internal class RecordingStore(isSecureAvailable: Boolean = true) : AuthStore {
    /** (s58.415, H9) whether the secure tier OPENED; [reopenSecure] answers it again (flip it to model a later open). */
    @Volatile var secureOpen: Boolean = isSecureAvailable
    override val isSecureAvailable: Boolean get() = secureOpen
    override fun reopenSecure(): Boolean = secureOpen
    /** (s58.415, L1) aside stores that "open now", and the names the machine marked imported. */
    val recovered = mutableListOf<com.sendoracloud.sdk.internal.RecoveredSecureStore>()
    val imported = mutableListOf<String>()
    override fun recoveredStores() = recovered.filter { it.name !in imported }
    override fun markRecoveredImported(name: String) { imported += name }
    val secure = linkedMapOf<String, Any>()
    val plain = linkedMapOf<String, Any>()
    val writes = mutableListOf<StoreWrite>()

    /**
     * (ADR-033 rev 3) The durability faults. [readErrors] = secure keys whose CHECKED read throws (a value the
     * encrypted store cannot decrypt right now — clear the set to "unlock"); [durable] = whether a committed write
     * of that key is confirmed (the map is updated either way: the process still believes it).
     */
    val readErrors = mutableSetOf<String>()
    var durable: (String) -> Boolean = { true }
    /** (step-2 T16) The thread every committed write ran on, in order. */
    val commitThreads: MutableList<String> = java.util.Collections.synchronizedList(mutableListOf())

    fun snapshot(): Map<String, Any?> = (secure.mapKeys { "secure:" + it.key } + plain.mapKeys { "plain:" + it.key })

    override fun secureGet(key: String): String? = secure[key] as? String
    override fun securePut(key: String, value: String?) {
        writes += StoreWrite("secure", key, value)
        if (value == null) secure.remove(key) else secure[key] = value
    }
    override fun secureGetLong(key: String): Long = (secure[key] as? Long) ?: 0L
    override fun securePutLong(key: String, value: Long) {
        writes += StoreWrite("secure", key, value)
        if (value <= 0L) secure.remove(key) else secure[key] = value
    }
    override fun secureRead(key: String): String? {
        if (!secureOpen) return null // like `Storage` with no open secure tier: reads absent (H9 is the MACHINE's job)
        if (key in readErrors) throw StorageReadException(key, SecurityException("Could not decrypt value"))
        return secure[key] as? String
    }
    override fun secureReadLong(key: String): Long {
        if (key in readErrors) throw StorageReadException(key, SecurityException("Could not decrypt value"))
        return (secure[key] as? Long) ?: 0L
    }
    override fun secureCommit(entries: List<Pair<String, Any?>>): Boolean {
        commitThreads += Thread.currentThread().name
        if (!secureOpen) return false // `Storage` refuses every secure write with no open tier
        for ((k, v) in entries) when (v) {
            null -> securePut(k, null)
            is Long -> securePutLong(k, v)
            else -> securePut(k, v as String)
        }
        return entries.all { durable(it.first) }
    }
    override fun plainCommit(key: String, value: String?): Boolean {
        commitThreads += Thread.currentThread().name
        plainPut(key, value)
        return durable(key)
    }
    override fun plainGet(key: String): String? = plain[key] as? String
    override fun plainPut(key: String, value: String?) {
        writes += StoreWrite("plain", key, value)
        if (value == null) plain.remove(key) else plain[key] = value
    }

    /** Seed the four frozen keys the way a 4.25.0 left them (no `auth_session`). */
    fun seedLegacySession(user: SendoraCloudAuthUser?, access: String?, refresh: String?, expiresAt: Long) {
        user?.let { secure[AuthKeys.USER] = userJson(it) }
        access?.let { secure[AuthKeys.ACCESS] = it }
        refresh?.let { secure[AuthKeys.REFRESH] = it }
        if (expiresAt > 0) secure[AuthKeys.EXPIRES] = expiresAt
    }

    fun seedHeld(index: Int, json: String) { secure[AuthKeys.HELD_SLOT_KEYS[index]] = json }

    fun heldJson(index: Int): JSONObject? = (secure[AuthKeys.HELD_SLOT_KEYS[index]] as? String)?.let { JSONObject(it) }

    fun writesTo(key: String) = writes.filter { it.key == key }
}

internal data class SentRequest(val method: String, val path: String, val body: Map<String, Any?>?, val headers: Map<String, String>?)

internal class StubTransport : AuthTransport {
    val requests = mutableListOf<SentRequest>()
    private val handlers = mutableMapOf<String, suspend (SentRequest) -> Map<String, Any?>?>()
    private val queues = mutableMapOf<String, ArrayDeque<Map<String, Any?>?>>()

    /** Script a handler for a path (method-agnostic); it may suspend. */
    fun on(path: String, handler: suspend (SentRequest) -> Map<String, Any?>?) { handlers[path] = handler }

    /** Script FIFO canned answers for a path; `null` = transport failure (timeout / offline). */
    fun enqueue(path: String, vararg responses: Map<String, Any?>?) {
        queues.getOrPut(path) { ArrayDeque() }.addAll(responses)
    }

    fun sent(path: String) = requests.filter { it.path == path }
    fun count(path: String) = sent(path).size

    private suspend fun dispatch(req: SentRequest): Map<String, Any?>? {
        requests += req
        handlers[req.path]?.let { return it(req) }
        queues[req.path]?.let { q -> if (q.isNotEmpty()) return q.removeFirst() }
        return null
    }

    override suspend fun post(path: String, body: Map<String, Any?>, extraHeaders: Map<String, String>?) = dispatch(SentRequest("POST", path, body, extraHeaders))
    override suspend fun get(path: String, extraHeaders: Map<String, String>?) = dispatch(SentRequest("GET", path, null, extraHeaders))
    override suspend fun delete(path: String, extraHeaders: Map<String, String>?) = dispatch(SentRequest("DELETE", path, null, extraHeaders))
}

internal class RecordingCron : RefreshCron {
    var arms = 0
    var disarms = 0
    var tick: (suspend () -> Unit)? = null
    override val isArmed: Boolean get() = tick != null
    override fun arm(tick: suspend () -> Unit) { if (this.tick != null) return; arms++; this.tick = tick }
    override fun disarm() { if (tick != null) disarms++; tick = null }
}

/**
 * (ADR-033 rev 3) The machine's `schedule` seam over a fake clock: nothing runs until the test advances time.
 * [advance] runs every task that falls due, in due order, with the clock set to its due time.
 */
internal class FakeScheduler(private val now: () -> Long, private val setNow: (Long) -> Unit) {
    private data class Task(val due: Long, val seq: Int, val block: suspend () -> Unit)
    private val tasks = mutableListOf<Task>()
    private var seq = 0
    val pending: Int get() = synchronized(tasks) { tasks.size }
    val dueTimes: List<Long> get() = synchronized(tasks) { tasks.map { it.due } }
    fun schedule(delayMs: Long, block: suspend () -> Unit) { synchronized(tasks) { tasks += Task(now() + delayMs, seq++, block) } }
    suspend fun advance(ms: Long) {
        val target = now() + ms
        while (true) {
            val next = synchronized(tasks) { tasks.filter { it.due <= target }.minWithOrNull(compareBy({ it.due }, { it.seq }))?.also { tasks.remove(it) } } ?: break
            if (next.due > now()) setNow(next.due)
            next.block()
        }
        if (target > now()) setNow(target)
    }
    suspend fun runDue() = advance(0)
}

/** A gate a scripted handler can park on, to interleave two in-flight calls deterministically. */
internal class Gate {
    private val d = CompletableDeferred<Unit>()
    val opened = CompletableDeferred<Unit>()
    suspend fun await() { opened.complete(Unit); d.await() }
    fun release() { d.complete(Unit) }
}

// ─── fixtures ───────────────────────────────────────────────────────────────

internal const val PROJECT_A = "6f1a2b3c-4d5e-4f60-8a9b-0c1d2e3f4a5b"
internal const val PROJECT_B = "0b1c2d3e-4f50-4617-8293-a4b5c6d7e8f9"

/** A LITERAL JWT (unsigned, like the fixture's): header.payload.signature with the given claims. */
internal fun jwt(sub: String, sid: String?, project: Any? = PROJECT_A, projectPresent: Boolean = true, anonymous: Boolean = true, exp: Long = 1_760_000_900L, iat: Long? = 1_760_000_000L, jkt: String? = null): String {
    val payload = JSONObject()
    payload.put("iss", "https://api.sendoracloud.com/api/v1/auth-service/a1b2c3d4-e5f6-4789-8abc-def012345678")
    payload.put("sub", sub)
    if (projectPresent) payload.put("project", project ?: JSONObject.NULL)
    payload.put("is_anonymous", anonymous)
    sid?.let { payload.put("sid", it) }
    // `iat = null` omits the claim (INV-18 reads the lifetime from `exp − iat`; without it the 2-minute floor applies).
    iat?.let { payload.put("iat", it) }
    payload.put("exp", exp)
    // ADR-039: `cnf.jkt` = the device key the server bound this session to (absent = not bound).
    jkt?.let { payload.put("cnf", JSONObject().put("jkt", it)) }
    val enc = Base64.getUrlEncoder().withoutPadding()
    val header = enc.encodeToString("""{"alg":"RS256","typ":"JWT","kid":"default"}""".toByteArray())
    return header + "." + enc.encodeToString(payload.toString().toByteArray()) + ".fixture-signature"
}

internal fun user(id: String, anonymous: Boolean, email: String? = null, project: String? = PROJECT_A): SendoraCloudAuthUser =
    SendoraCloudAuthUser(id = id, email = email, emailVerified = false, name = null, isAnonymous = anonymous, project = project, projectKnown = true)

internal fun userJson(u: SendoraCloudAuthUser): String = JSONObject().apply {
    put("id", u.id); put("email", u.email ?: JSONObject.NULL); put("emailVerified", u.emailVerified)
    put("name", JSONObject.NULL); put("isAnonymous", u.isAnonymous)
    put("signupMethod", JSONObject.NULL); put("lastLoginMethod", JSONObject.NULL)
    if (u.projectKnown) put("project", u.project ?: JSONObject.NULL)
}.toString()

internal fun userMap(u: SendoraCloudAuthUser): Map<String, Any?> = mapOf(
    "id" to u.id, "email" to u.email, "emailVerified" to u.emailVerified, "name" to u.name,
    "isAnonymous" to u.isAnonymous, "signupMethod" to null, "lastLoginMethod" to null, "project" to u.project,
)

/** A `{ success, data: { user, tokens } }` envelope, as the backend sends it. */
internal fun sessionEnvelope(
    u: SendoraCloudAuthUser,
    access: String,
    refresh: String,
    expiresIn: Long = 900,
    extra: Map<String, Any?> = emptyMap(),
): Map<String, Any?> = mapOf(
    "success" to true,
    "data" to (mapOf(
        "user" to userMap(u),
        "tokens" to mapOf("accessToken" to access, "refreshToken" to refresh, "expiresIn" to expiresIn, "tokenType" to "Bearer"),
        "csrfToken" to "csrf",
    ) + extra),
)

/** `/token/refresh` — the rotated trio NESTED under `data.tokens` (s58.76). */
internal fun refreshEnvelope(u: SendoraCloudAuthUser?, access: String, refresh: String, expiresIn: Long = 900): Map<String, Any?> = mapOf(
    "success" to true,
    "data" to mapOf(
        "user" to u?.let { userMap(it) },
        "tokens" to mapOf("accessToken" to access, "refreshToken" to refresh, "expiresIn" to expiresIn),
        "csrfToken" to "csrf",
    ),
)

internal fun errorEnvelope(code: String, status: Int, message: String = code, details: Map<String, Any?>? = null): Map<String, Any?> = mapOf(
    "success" to false,
    "error" to (mapOf("code" to code, "message" to message, "status" to status) + (details?.let { mapOf("details" to it) } ?: emptyMap())),
)

internal fun deadRefresh(endReason: String?): Map<String, Any?> =
    errorEnvelope("INVALID_REFRESH_TOKEN", 401, details = mapOf("retryAfterSeconds" to 60) + (endReason?.let { mapOf("endReason" to it) } ?: emptyMap()))

internal fun okEnvelope(data: Map<String, Any?> = emptyMap()): Map<String, Any?> = mapOf("success" to true, "data" to data)

internal fun heldSlotJson(userId: String, refresh: String, heldAt: Long, project: String? = PROJECT_A, autoRestore: Boolean = true, sid: String? = "sid-$userId", tokenAtHold: String = refresh, accessToken: String? = null, origin: String? = null): String =
    JSONObject().apply {
        put("v", 1); put("userId", userId); put("sid", sid ?: JSONObject.NULL); put("refreshToken", refresh)
        put("tokenAtHold", tokenAtHold); put("heldAt", heldAt); put("project", project ?: JSONObject.NULL); put("autoRestore", autoRestore)
        accessToken?.let { put("accessToken", it) }; origin?.let { put("origin", it) }
    }.toString()

/** Walk up from the module directory to the monorepo root. */
internal fun repoFile(relative: String): File? {
    var dir: File? = File(System.getProperty("user.dir") ?: ".").absoluteFile
    while (dir != null) {
        val candidate = File(dir, relative)
        if (candidate.isFile) return candidate
        dir = dir.parentFile
    }
    return null
}

/** Build a machine around the doubles with a synchronous event recorder. */
internal class Rig(
    val store: RecordingStore = RecordingStore(),
    val transport: StubTransport = StubTransport(),
    val cron: RecordingCron = RecordingCron(),
    expectedProjectId: String? = null,
    projectId: String? = null,
    autoRestoreHeldGuest: Boolean = true,
    var now: Long = 1_760_000_000_000L,
    /** (step-2 T16) where the verbs run; production = Dispatchers.IO (the suite exercises the real switch). */
    io: kotlin.coroutines.CoroutineContext = kotlinx.coroutines.Dispatchers.IO,
    /** (s58.415, G3) the configured API origin; `null` = no origin binding (every earlier suite). */
    origin: String? = null,
    /** (s58.415, D3) the Block Store seam; `null` = no backup (every earlier suite). */
    val backup: FakeGuestBackup? = null,
    /** ADR-039: a transport to use INSTEAD of [transport] (the device-binding suite's server). */
    client: AuthTransport? = null,
) {
    /** (step-2 T2) `UserManager.isUserUnlocked` — `false` models a locked device (a read failure may then pass). */
    @Volatile var unlocked = true
    /** (4.34.0, INV-18) `ProcessLifecycleOwner` at least STARTED — `false` models a backgrounded process. */
    @Volatile var foreground = true
    val events = mutableListOf<AuthStateChange>()
    val identityChanges = mutableListOf<String?>()
    val wipes = mutableListOf<AuthWipeEffects>()
    var withheldHooks = 0
    /** (rev 3) grace retries / the marker's immediate refresh — run only when the test advances. */
    val scheduler = FakeScheduler({ now }, { now = it })
    /** Fire-and-forget calls run INLINE so a revoke / hold report is visible to the assertion that follows. */
    val backgroundRan = mutableListOf<Unit>()
    val auth: SendoraCloudAuth = SendoraCloudAuth(
        client = client ?: transport,
        storage = store,
        onIdentityChange = { identityChanges += it },
        onAnonymousWipe = { wipes += it },
        machine = AuthMachineConfig(projectId = projectId, expectedProjectId = expectedProjectId, autoRestoreHeldGuest = autoRestoreHeldGuest, origin = origin),
        onIdentityWithheld = { withheldHooks++ },
        cron = cron,
        clock = { now },
        background = { block -> kotlinx.coroutines.runBlocking { block() }; backgroundRan += Unit },
        eventSink = { events += it },
        sleep = { now += it },
        schedule = { ms, block -> scheduler.schedule(ms, block) },
        io = io,
        deviceUnlocked = { unlocked },
        backup = backup,
        foreground = { foreground },
    )
    val eventNames get() = events.map { it.event }
    fun writesSince(mark: Int) = store.writes.drop(mark)
}

/**
 * (s58.415, D3) The Google Block Store seam as a map. [failReads] / [failWrites] model a device without Play services
 * (or a timeout): the call returns `null` / `false`, never throws — the machine must carry on regardless.
 */
internal class FakeGuestBackup : com.sendoracloud.sdk.internal.GuestBackupStore {
    val entries = linkedMapOf<String, ByteArray>()
    var failReads = false
    var failWrites = false
    var reads = 0
    val log = mutableListOf<String>()
    fun json(key: String): JSONObject? = entries[key]?.let { JSONObject(String(it, Charsets.UTF_8)) }
    fun seed(key: String, json: JSONObject) { entries[key] = json.toString().toByteArray(Charsets.UTF_8) }
    override suspend fun write(key: String, bytes: ByteArray): Boolean {
        log += "write:$key"
        if (failWrites) return false
        check(bytes.size <= 4096) { "Block Store entries are at most 4 KB (${bytes.size})" }
        entries[key] = bytes; return true
    }
    override suspend fun read(keys: List<String>): Map<String, ByteArray>? {
        reads++; log += "read"
        if (failReads) return null
        return keys.mapNotNull { k -> entries[k]?.let { k to it } }.toMap()
    }
    override suspend fun delete(keys: List<String>): Boolean {
        log += "delete:" + keys.joinToString(",")
        if (failWrites) return false
        keys.forEach { entries.remove(it) }; return true
    }
}
