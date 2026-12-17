package com.sendoracloud.sdk

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.net.Uri
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import androidx.lifecycle.DefaultLifecycleObserver
import androidx.lifecycle.LifecycleOwner
import androidx.lifecycle.ProcessLifecycleOwner
import com.sendoracloud.sdk.internal.*
import kotlinx.coroutines.*
import org.json.JSONObject
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone
import java.util.UUID

/**
 * SendoraCloud Android SDK — deep linking, attribution, event tracking.
 *
 * Key format: `pk_prod_*`, `pk_staging_*`, `pk_dev_*` — the key's env
 * is server-enforced on ingest (ADR-014). Legacy `pk_live_*` keys are
 * still accepted and treated as prod for backward compat.
 *
 * Security
 *  - Secret (`sk_`) keys are refused at init.
 *  - `apiBaseUrl` must be HTTPS (localhost and 10.0.2.2 allowed in dev).
 *  - `handleDeepLink` accepts only URIs whose host is in `config.linkHosts`.
 *  - `identify` accepts an HMAC `identityToken` to block spoofing.
 *  - User ID + device ID live in `EncryptedSharedPreferences`. Event queue
 *    on disk is PII-stripped.
 */
object SendoraCloud {
    private var config: SendoraCloudConfig? = null
    private var apiClient: ApiClient? = null
    private var storage: Storage? = null
    private var eventQueue: EventQueue? = null
    /** (4.34.0, INV-18) `ProcessLifecycleOwner` at least STARTED — the auth cron starts a refresh on its own only then. */
    private val foregroundState = ForegroundState()
    private var deviceContext: DeviceContext? = null
    private var appContext: Context? = null
    private var currentUserId: String? = null
    private var currentIdentityToken: String? = null
    /** 4.29.0 — the userId identify() was given with [currentIdentityToken] (the token proves exactly that user). */
    private var identityTokenUserId: String? = null
    private var isConfigured = false

    // --- Engagement time (foreground-only, Wave 75) ---
    // Guarded by the `engLock` monitor. Durations use SystemClock.elapsedRealtime()
    // (monotonic — immune to wall-clock / NTP jumps).
    private val engLock = Any()
    private var engScreen: String? = null
    private var engAccumMs: Long = 0
    /** Foreground segment start (elapsedRealtime ms); 0 = paused. */
    private var engSegmentStart: Long = 0
    private const val MIN_ENGAGEMENT_MS = 250L        // drop screen flicker
    private const val MAX_ENGAGEMENT_MS = 6L * 60 * 60 * 1000 // 6h clamp

    /** Consent gate. Events queue but do not send until granted. */
    val consent: SendoraCloudConsent = SendoraCloudConsent(false)

    /** Auth Service surface. Initialised in `init()`. */
    var auth: SendoraCloudAuth? = null
        private set

    /** Live updates / persistent notifications via FCM data-only (API 26+). Initialised in `init()`. */
    var liveActivities: SendoraCloudLiveActivities? = null
        private set

    /** Server-managed geofences via GeofencingClient. Initialised in `init()`. */
    var geofences: SendoraCloudGeofences? = null
        private set

    /** Generic push-token registration + open tracking. Initialised in `init()`. */
    var push: SendoraCloudPush? = null
        private set

    /** Deep-link surface: create + handleAppLink + matchDeferred. Initialised in `init()`. */
    var links: SendoraCloudLinks? = null
        private set

    /**
     * Wave 66 — open the worker-hosted contact widget in a WebView.
     * Initialised eagerly; since 4.27.0 its API calls go through the SDK's configured client
     * ([supportTransport]) — `createTicket`, the player's own tickets, `deviceContext()`.
     */
    val support: SendoraCloudSupport = SendoraCloudSupport()

    /** 4.29.0 — server-side feature-flag evaluation (`/feature-flags/evaluate[-all]`). */
    val flags: SendoraCloudFlags = SendoraCloudFlags()

    /** identify()'s `(userId, identityToken)`, or null — in memory only, never persisted (4.29.0). */
    internal fun identityProof(): IdentityProof? {
        val uid = identityTokenUserId ?: return null
        val token = currentIdentityToken ?: return null
        return IdentityProof(uid, token)
    }

    /** The identified user (identify() or the signed-in account) — the default `userId` of a flag evaluation. */
    internal fun analyticsUserId(): String? = currentUserId

    /** 4.27.0 — the configured client for support calls (null before `init`). */
    internal fun supportTransport(): com.sendoracloud.sdk.internal.AuthTransport? = apiClient

    /** 4.27.0 — app version + build, OS + version, device model and SDK version for a support ticket. */
    internal fun supportDeviceContext(): Map<String, Any?> {
        val out = LinkedHashMap<String, Any?>()
        val ctx = appContext
        if (ctx != null) {
            runCatching {
                val info = ctx.packageManager.getPackageInfo(ctx.packageName, 0)
                info.versionName?.takeIf { it.isNotBlank() }?.let { out["appVersion"] = it }
                @Suppress("DEPRECATION")
                val build = if (android.os.Build.VERSION.SDK_INT >= 28) info.longVersionCode else info.versionCode.toLong()
                out["appBuild"] = build.toString()
            }
        }
        out["os"] = "Android"
        runCatching { android.os.Build.VERSION.RELEASE }.getOrNull()?.let { out["osVersion"] = it }
        runCatching { "${android.os.Build.MANUFACTURER} ${android.os.Build.MODEL}" }.getOrNull()
            ?.takeIf { it.isNotBlank() && it != "null null" }?.let { out["deviceModel"] = it }
        out["sdk"] = "${com.sendoracloud.sdk.internal.SDK_NAME}@${com.sendoracloud.sdk.internal.SDK_VERSION}"
        return out
    }

    /** Passkeys (WebAuthn via Credential Manager). API 28+ at runtime. */
    val passkeys: SendoraCloudPasskeys?
        get() = auth?.passkeys

    private val scope = CoroutineScope(Dispatchers.IO + SupervisorJob() + CoroutineExceptionHandler { _, e ->
        SendoraCloudLogger.error("Coroutine error", e)
    })

    private val isoFormatter = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss.SSS'Z'", Locale.US).apply {
        timeZone = TimeZone.getTimeZone("UTC")
    }

    /**
     * Initialize. Call once from Application.onCreate.
     *
     * 3.0.0: `projectId` is now optional. When omitted the backend
     * derives project + org + environment from the API key row.
     * Existing callers passing a value continue to work unchanged.
     */
    fun init(context: Context, apiKey: String, projectId: String? = null, options: SendoraCloudConfig? = null) {
        // ⚠ (s58.415, zero guest-loss L4) IDEMPOTENT. A second init() built a second auth machine over the SAME
        // SharedPreferences file: two writers, each committing its whole in-memory map — the stale one rolls the file
        // back to a spent refresh token, then presents it (`reuse`). Restart the process to change the configuration.
        // ⚠ (s58.415, L4) MAIN PROCESS ONLY. SharedPreferences are not multi-process safe: an init() from a `:remote` /
        // `:service` process (Application.onCreate runs in every process) opened the same encrypted file and every write
        // there rolled the main process's rotated session back. In any other process the SDK stays unconfigured.
        val appContext = context.applicationContext
        when (InitGuard.decide(isConfigured || auth != null, appContext.applicationInfo?.processName ?: appContext.packageName, currentProcessName())) {
            InitGuard.Decision.ALREADY_CONFIGURED -> {
                SendoraCloudLogger.error("SendoraCloud.init() was already called in this process — the second call is ignored")
                return
            }
            InitGuard.Decision.NOT_MAIN_PROCESS -> {
                SendoraCloudLogger.error("SendoraCloud.init() called outside the app's main process — ignored (the SDK runs in the main process only)")
                return
            }
            InitGuard.Decision.INIT -> Unit
        }
        this.appContext = appContext
        val cfg = options ?: SendoraCloudConfig(apiKey = apiKey, projectId = projectId)
        val finalConfig = cfg.copy(
            apiKey = cfg.apiKey.ifEmpty { apiKey },
            projectId = cfg.projectId ?: projectId,
        )

        try {
            SendoraCloudValidator.validateApiKey(finalConfig.apiKey)
            SendoraCloudValidator.validateApiUrl(finalConfig.apiBaseUrl)
        } catch (e: SendoraError) {
            SendoraCloudLogger.error(e.message ?: "invalid config")
            return
        }

        config = finalConfig
        SendoraCloudLogger.isEnabled = finalConfig.debug

        if (finalConfig.defaultConsent) consent.grant()

        val store = Storage(appContext)
        storage = store
        store.ensureSchemaVersion()
        currentUserId = store.cachedUserId

        val device = DeviceContext.collect(appContext)
        deviceContext = device
        // ⚠ No device fingerprint is computed. Apple prohibits deriving a device
        // identifier from device signals for attribution (this SDK used to compute
        // and auto-transmit sha256(model|osVersion|screen|locale|timezone) on first
        // launch); attribution rides deterministic signals only (deviceId; the Play
        // Install Referrer). Kept in lockstep with iOS. See the 4.x CLAUDE note.

        // ADR-039: account sessions are bound to an Android Keystore key (see `DeviceProofs`).
        val client = ApiClient(
            finalConfig.apiBaseUrl, finalConfig.apiKey, finalConfig.pinnedSPKIHashes,
            deviceBinding = if (finalConfig.deviceBoundSessions) DeviceBinding(DeviceProofs(store, AndroidKeystoreKeys())) else null,
        )
        apiClient = client

        val queue = EventQueue(
            store, finalConfig.flushAt, finalConfig.maxQueueSize,
            // Round 3: the CURRENT identity token, attached at send time (never stored).
            decorate = { e -> decorateWithIdentity(e, currentUserId, currentIdentityToken) },
        )
        queue.setFlushHandler { events ->
            // Deferred → events stay queued (ACK-before-remove). When consent
            // isn't granted yet, keep them buffered until consent.subscribe()
            // re-flushes on grant rather than dropping the batch.
            if (!consent.isGranted) FlushResult.Deferred
            else flushEvents(events, client)
        }
        queue.startTimer(finalConfig.flushInterval)
        eventQueue = queue

        // ADR-033 2c: the opt-in project guard. A canonical UUID, equal to
        // `projectId` when both are set — a typo here must fail at first launch,
        // loudly, not poison a device with a withheld session.
        finalConfig.expectedProjectId?.let { expected ->
            require(runCatching { UUID.fromString(expected).toString().equals(expected, ignoreCase = true) }.getOrDefault(false)) {
                "SendoraCloudConfig.expectedProjectId must be a canonical UUID"
            }
            require(finalConfig.projectId == null || finalConfig.projectId == expected) {
                "SendoraCloudConfig.expectedProjectId must equal projectId when both are set"
            }
        }

        auth = SendoraCloudAuth(
            client = client,
            storage = store,
            foreground = { foregroundState.foreground },
            onIdentityChange = { userId ->
                currentUserId = userId
                store.cachedUserId = userId
            },
            onAnonymousWipe = { effects ->
                // One column of the auth commit table (ADR-033 §3.3), not a
                // policy of its own: the device (anonymous analytics) id rotates
                // ONLY at a person boundary (explicit signOut / reset / account
                // deletion); a sign-in, a held guest or an involuntary session
                // death keeps it (same person — pre-auth analytics link to the
                // now-real user; parity with RN 1.38.0). The queue is dropped only
                // on account deletion / reset (s58.353). `discardWithheld()`
                // asks for none of these.
                if (effects.clearUserId) {
                    currentUserId = null
                    currentIdentityToken = null
                    identityTokenUserId = null
                    store.cachedUserId = null
                }
                if (effects.rotateDeviceId) {
                    store.regenerateDeviceId()
                    // Force-mint a fresh device id immediately so any concurrent
                    // track() that races the wipe sees the new id rather than a
                    // transiently missing one.
                    @Suppress("UNUSED_VARIABLE")
                    val _force = store.deviceId
                    store.sessionId = UUID.randomUUID().toString()
                }
                if (effects.clearQueue) eventQueue?.dropAll()
            },
            machine = AuthMachineConfig(
                projectId = finalConfig.projectId,
                expectedProjectId = finalConfig.expectedProjectId,
                autoRestoreHeldGuest = finalConfig.autoRestoreHeldGuest,
                // (s58.415, G3) stamped on the session + every slot; a token of another origin is never sent here.
                origin = apiOrigin(finalConfig.apiBaseUrl),
            ),
            // ADR-033 2c: a withheld session quarantines analytics attribution IN
            // MEMORY only — the persisted `user_id` is untouched (zero writes).
            onIdentityWithheld = { currentUserId = null },
            // ADR-033 rev 3 step-2 T2: a slot read that keeps failing for the whole STORAGE_UNAVAILABLE window while the
            // user is unlocked is permanent (a deterministic decrypt failure) — the SDK then proceeds as if absent.
            deviceUnlocked = {
                runCatching { appContext.getSystemService(android.os.UserManager::class.java)?.isUserUnlocked }.getOrNull() ?: true
            },
            // (s58.415, D3) Google Block Store — the guest survives a reinstall and moves to a new phone. Best effort.
            backup = if (finalConfig.guestCloudBackup) runCatching { BlockStoreGuestBackup(appContext) }.getOrNull() else null,
        )
        // ADR-033 rev 3, INV-17: a session the encrypted store could not read at launch (a value it cannot decrypt
        // right now) is held as UNKNOWN{storageUnavailable} — never read as "signed out", never minted over. Re-read
        // it on the platform signal (the user unlocked the device) and on every foreground (below).
        runCatching {
            appContext.registerReceiver(object : BroadcastReceiver() {
                override fun onReceive(context: Context?, intent: Intent?) {
                    scope.launch { auth?.recoverStorage() }
                }
            }, IntentFilter(Intent.ACTION_USER_UNLOCKED))
        }.onFailure { SendoraCloudLogger.error("Could not watch ACTION_USER_UNLOCKED", it) }

        liveActivities = SendoraCloudLiveActivities(
            client = client,
            configProvider = { config },
        )

        geofences = SendoraCloudGeofences(
            client = client,
            configProvider = { config },
            userIdProvider = { currentUserId },
            anonIdProvider = { storage?.deviceId },
        )

        push = SendoraCloudPush(
            client = client,
            scope = scope,
            userIdProvider = { currentUserId },
            // 4.28.0: the player's Bearer when signed in (best-effort; see the parameter).
            accessTokenProvider = { auth?.getAccessToken() },
        )

        links = SendoraCloudLinks(
            client = client,
            packageName = appContext.packageName,
            linkHosts = finalConfig.linkHosts,
            scope = scope,
            revokeTokenStore = store,
        )

        isConfigured = true
        consent.subscribe { granted ->
            if (granted) scope.launch { eventQueue?.flush() }
        }

        SendoraCloudLogger.debug("Configured — project: $projectId")

        if (finalConfig.autoStartAttribution) {
            scope.launch {
                reportInstallIfNeeded()
                trackSessionStart()
            }
        }

        val lifecycleObserver = object : DefaultLifecycleObserver {
                override fun onStop(owner: LifecycleOwner) {
                    // INV-18: from here on the SDK starts no refresh on its own.
                    foregroundState.set(false)
                    // Flush engagement for the current screen + pause BEFORE
                    // session-end so it carries the just-ended foreground span.
                    if (finalConfig.autoTrackEngagement) engFlush()
                    scope.launch {
                        eventQueue?.persistToDisk()
                        trackSessionEnd()
                        if (finalConfig.autoTrackLifecycle) {
                            trackEvent("app.backgrounded", mapOf(
                                "sessionId" to (storage?.sessionId ?: "")
                            ))
                        }
                    }
                }
                override fun onStart(owner: LifecycleOwner) {
                    if (finalConfig.autoTrackLifecycle) {
                        trackEvent("app.foregrounded", mapOf(
                            "sessionId" to (storage?.sessionId ?: "")
                        ))
                    }
                    if (finalConfig.autoTrackEngagement) engResume()
                    // INV-18: the process is in the foreground — scheduled refreshes may start again, and one pass
                    // runs now (after the store re-read below: a session that just became readable is covered too).
                    foregroundState.set(true)
                    // rev 3, INV-17: the app is in front, so the device is unlocked — re-read an unreadable store.
                    scope.launch {
                        auth?.recoverStorage()
                        auth?.onAppForeground()
                    }
                    // Returning to foreground is when the network is most likely
                    // back — drain any events banked while backgrounded/offline
                    // (4.24.0, parity with RN 1.39.0 + iOS). Timer/threshold flushes
                    // still run; this just delivers sooner on resume.
                    scope.launch { eventQueue?.flush() }
                }
        }
        // ⚠ `LifecycleRegistry.addObserver` THROWS off the main thread, and this used to be swallowed: an app that called
        // `init()` from a background thread got no lifecycle events at all — and, since 4.34.0, would never be "in the
        // foreground" (INV-18), so no scheduled refresh. Register on the main thread wherever init() runs. An observer
        // added to an already-STARTED process is replayed `onStart` at once, which is how the initial state is learned.
        val registerLifecycle = { runCatching { ProcessLifecycleOwner.get().lifecycle.addObserver(lifecycleObserver) } }
        if (Looper.myLooper() == Looper.getMainLooper()) registerLifecycle()
        else Handler(Looper.getMainLooper()).post { registerLifecycle() }

        if (finalConfig.autoTrackLifecycle) {
            // app.opened fires once per `init()` (per-launch). Mirrors
            // Firebase's `app_open` auto-event.
            trackEvent("app.opened", mapOf(
                "sessionId" to (storage?.sessionId ?: "")
            ))
        }
    }

    /** Start install reporting + session tracking. Call this after your
     *  consent prompt when `autoStartAttribution = false`. */
    fun startAttribution() {
        if (!isConfigured) return
        scope.launch {
            reportInstallIfNeeded()
            trackSessionStart()
        }
    }

    fun handleDeepLink(intent: Intent): SendoraCloudLinkData? {
        if (!isConfigured) return null
        val uri = intent.data ?: return null
        return parseDeepLink(uri)
    }

    fun handleDeepLink(uri: Uri): SendoraCloudLinkData? {
        if (!isConfigured) return null
        return parseDeepLink(uri)
    }

    /**
     * Legacy / attribution-only deferred-deeplink path: posts to
     * `/attribution/deferred` with the deviceId only — the device fingerprint it
     * once sent was removed (no on-device fingerprinting, per Apple's rule; kept in
     * lockstep with iOS), so this path no longer matches on a fingerprint.
     * For Branch-parity deferred matching prefer
     * `SendoraCloud.links?.matchDeferred(...)`, which hits `/sdk/links/match`
     * with the 64-hex canonical `computeDeviceFingerprint`. The two paths use
     * DIFFERENT fingerprint recipes and therefore never cross-match — do not
     * mix them for the same install. Kept for backward compatibility.
     */
    fun checkDeferredDeepLink(callback: (SendoraCloudLinkData?) -> Unit) {
        val cfg = config
        val store = storage
        val client = apiClient
        if (!isConfigured || cfg == null || store == null || client == null || !store.isFirstLaunch) {
            callback(null); return
        }
        scope.launch {
            // ⚠ Never a null value: Android's org.json writes it as JSON null (4.28.0).
            val body = mutableMapOf<String, Any?>()
            cfg.projectId?.let { body["projectId"] = it }
            body["deviceId"] = store.deviceId
            val response = client.post("/attribution/deferred", body)
            val data = (response?.get("data") as? Map<*, *>)
            val found = data?.get("found") as? Boolean ?: false
            @Suppress("UNCHECKED_CAST")
            val linkDataMap = (data?.get("deepLinkData") as? Map<String, Any>) ?: emptyMap()
            withContext(Dispatchers.Main) {
                if (found) {
                    callback(SendoraCloudLinkData(
                        shortcode = "",
                        deepLinkPath = data?.get("deepLinkPath") as? String,
                        campaign = data?.get("campaign") as? String,
                        source = data?.get("source") as? String,
                        medium = data?.get("medium") as? String,
                        linkData = linkDataMap,
                    ))
                } else {
                    callback(null)
                }
            }
        }
    }

    fun trackEvent(name: String, properties: Map<String, Any>? = null) {
        if (!isConfigured) return
        val cfg = config ?: return
        try {
            SendoraCloudValidator.validateEventName(name)
            SendoraCloudValidator.validateProperties(properties)
        } catch (e: SendoraError) {
            SendoraCloudLogger.error(e.message ?: "invalid event")
            return
        }

        val event = buildEventPayload(
            projectId = cfg.projectId,
            name = name,
            timestamp = isoFormatter.format(Date()),
            properties = properties,
            device = deviceContext?.toMap(),
            sessionId = storage?.sessionId,
            userId = currentUserId,
            anonymousId = if (currentUserId == null) storage?.deviceId else null,
            identityToken = currentIdentityToken,
        )
        scope.launch { eventQueue?.add(event) }
    }

    /**
     * Record a screen view. Emits `screen.viewed` and (when
     * `autoTrackEngagement` is on) flushes the foreground engagement time of
     * the previously-viewed screen as an `app.engagement` event. Call from
     * your navigation listener / `Activity.onResume` / Compose nav callback.
     * No Activity/Fragment auto-instrumentation — you name real screens.
     */
    fun trackScreen(name: String, properties: Map<String, Any>? = null) {
        if (!isConfigured) return
        val cfg = config ?: return
        if (cfg.autoTrackEngagement) engFlush()
        // 4.28.0: the same bound the event name has (the backend caps names at 128).
        if (!isValidScreenName(name)) {
            SendoraCloudLogger.error("trackScreen: screen name must be 1–$MAX_SCREEN_NAME_LENGTH characters — not sent")
            return
        }
        val props = (properties ?: emptyMap()) + mapOf("screenName" to name)
        trackEvent("screen.viewed", props)
        if (cfg.autoTrackEngagement) engEnter(name)
    }

    // --- Engagement timer (foreground-only, Wave 75) ---

    /** Bank the in-flight foreground segment, then emit `app.engagement`. */
    private fun engFlush() {
        var emitMs = 0L
        var screen: String? = null
        synchronized(engLock) {
            if (engSegmentStart > 0L) {
                engAccumMs += SystemClock.elapsedRealtime() - engSegmentStart
                engSegmentStart = 0L
            }
            val s = engScreen
            if (s == null) { engAccumMs = 0L; return@synchronized }
            var ms = engAccumMs
            engAccumMs = 0L
            if (ms < MIN_ENGAGEMENT_MS) return@synchronized
            if (ms > MAX_ENGAGEMENT_MS) ms = MAX_ENGAGEMENT_MS
            emitMs = ms
            screen = s
        }
        val s = screen ?: return
        trackEvent("app.engagement", mapOf(
            "durationMs" to emitMs,
            "screen" to s,
            "sessionId" to (storage?.sessionId ?: ""),
        ))
    }

    private fun engEnter(name: String) {
        synchronized(engLock) {
            engScreen = name
            engAccumMs = 0L
            engSegmentStart = SystemClock.elapsedRealtime()
        }
    }

    private fun engResume() {
        synchronized(engLock) {
            if (engScreen != null && engSegmentStart == 0L) {
                engSegmentStart = SystemClock.elapsedRealtime()
            }
        }
    }

    fun identify(userId: String, traits: Map<String, Any>? = null, options: SendoraCloudIdentifyOptions? = null) {
        if (!isConfigured) return
        if (userId.isEmpty() || userId.length > 256) {
            SendoraCloudLogger.error("userId must be 1-256 chars")
            return
        }
        if (traits != null) {
            // Cap traits payload at 32 KB serialized — same bound
            // sdk-web + sdk-react-native enforce. Prevents an
            // in-app actor from DoSing ingest with deeply nested
            // / large objects.
            val bytes = JSONObject(traits).toString().toByteArray(Charsets.UTF_8).size
            if (bytes > 32 * 1024) {
                SendoraCloudLogger.error("traits exceed 32 KB")
                return
            }
        }
        currentUserId = userId
        currentIdentityToken = options?.identityToken
        identityTokenUserId = options?.identityToken?.let { userId }
        storage?.cachedUserId = userId
        trackEvent("user.identified", traits ?: emptyMap())
    }

    /**
     * Forget the ANALYTICS identity: clears the `identify()` user id and its
     * identity token, rotates the device (anonymous analytics) id and starts a
     * new analytics session. Unchanged from 4.25.0.
     *
     * ⚠ This is NOT an auth call on Android and never was: it does not sign the
     * auth session out, does not touch held guests and does not drop the event
     * queue (ADR-033 wave 1 lockstep ruling — a MINOR must not widen what
     * `reset()` destroys). To end the auth session use `auth.signOut()`; to
     * leave a withheld session use `auth.discardWithheld()`.
     *
     * 4.28.0: this device's `knownDeviceToken`s (the per-account login-lockout
     * exemptions a password sign-in earns) deliberately SURVIVE `reset()`, as
     * they survive `signOut()` — apps call this at logout. Only
     * `auth.deleteAccount()` removes one (the deleted account's).
     *
     * @param includeHeldGuests accepted for API parity with RN / web, where
     *   `reset()` IS an auth-clearing call and this also releases held guests
     *   locally. Because Android's `reset()` clears no auth state, it has no
     *   effect here — held guests are released only by `auth.restoreHeldGuest`,
     *   `auth.claimHeldGuest` or `auth.discardHeldGuest`.
     */
    @JvmOverloads
    @Suppress("UNUSED_PARAMETER")
    fun reset(includeHeldGuests: Boolean = false) {
        if (!isConfigured) return
        currentUserId = null
        currentIdentityToken = null
        identityTokenUserId = null
        storage?.cachedUserId = null
        storage?.regenerateDeviceId()
        storage?.sessionId = UUID.randomUUID().toString()
    }

    /**
     * (s58.415, zero guest-loss L1 — additive) Delete the encrypted-store copies the SDK set ASIDE because this device
     * could not decrypt them (`shared_prefs/sendora_sdk_secure*.unreadable-<ts>.xml`). The SDK never deletes them itself:
     * it retries opening each one on every launch and moves the guests of one that opens into this device's slots. Call
     * this only when you are sure they are unrecoverable (a support action); their guests are gone with them. Returns the
     * number of files removed; `0` before `init`.
     */
    fun deleteUnreadableSecureStorage(): Int = storage?.deleteUnreadableSecureStores() ?: 0

    // --- Private ---

    /** (s58.415, L4) The running process's name: `Application.getProcessName()` (API 28+) or `/proc/self/cmdline`; `null` if unknown. */
    private fun currentProcessName(): String? = runCatching {
        if (android.os.Build.VERSION.SDK_INT >= 28) android.app.Application.getProcessName()
        else java.io.File("/proc/self/cmdline").readText().trim { it <= ' ' || it == '\u0000' }
    }.getOrNull()

    private fun parseDeepLink(uri: Uri): SendoraCloudLinkData? {
        val cfg = config ?: return null
        val host = uri.host?.lowercase() ?: return null
        val allowed = cfg.linkHosts.any { host == it || host.endsWith(".$it") }
        if (!allowed) return null

        val segments = uri.pathSegments ?: return null
        val shortcode = when {
            segments.size >= 2 && segments[0] == "link" -> segments[1]
            segments.size == 1 -> segments[0]
            else -> return null
        }
        if (shortcode.isEmpty() || shortcode.length > 40) return null
        if (!shortcode.matches(Regex("^[A-Za-z0-9_-]+$"))) return null

        trackEvent("links.opened", mapOf("shortcode" to shortcode))
        return SendoraCloudLinkData(shortcode = shortcode)
    }

    private suspend fun reportInstallIfNeeded() {
        val store = storage ?: return
        if (!store.isFirstLaunch) return
        val client = apiClient ?: return
        val cfg = config ?: return
        store.isFirstLaunch = false

        // No fingerprintHash — the auto install report carries deterministic
        // signals only (see the compliance note at init). This is the silent-default
        // removal (parity with iOS).
        val baseBody = mutableMapOf<String, Any?>(
            "deviceId" to store.deviceId,
            "appVersion" to (deviceContext?.appVersion ?: ""),
            "os" to "Android",
            "osVersion" to (deviceContext?.osVersion ?: ""),
        )
        // ⚠ Never a null value: Android's org.json writes it as JSON null (4.28.0).
        cfg.projectId?.let { baseBody["projectId"] = it }

        // Wave 51 — Play Install Referrer. When host app has the
        // `com.android.installreferrer:installreferrer` dep AND Play
        // Store delivered a referrer, route through
        // /attribution/install-referrer which runs deterministic match
        // on parsed sendora_link_id / gclid / fbclid / ttclid / utm_*
        // BEFORE falling back to fingerprint/IP. Otherwise the standard
        // /attribution/install path runs as before. Either path records
        // an install row exactly once.
        val ctx = appContext
        if (ctx != null && PlayInstallReferrer.isAvailable()) {
            val ref = PlayInstallReferrer.fetch(ctx)
            if (ref != null && ref.referrer.isNotEmpty()) {
                val body = baseBody + mapOf(
                    "referrer" to ref.referrer,
                    "referrerClickAtMs" to ref.referrerClickAtMs,
                    "installBeginAtMs" to ref.installBeginAtMs,
                    "googlePlayInstant" to ref.googlePlayInstant,
                )
                client.post("/attribution/install-referrer", body)
                return
            }
        }
        client.post("/attribution/install", baseBody)
    }

    private fun trackSessionStart() {
        val newSession = UUID.randomUUID().toString()
        storage?.sessionId = newSession
        trackEvent("session.started", mapOf("sessionId" to newSession))
    }

    private fun trackSessionEnd() {
        trackEvent("session.ended", mapOf("sessionId" to (storage?.sessionId ?: "")))
    }

    /**
     * Send ONE chunk (the queue never hands over more than
     * [EventQueue.MAX_BATCH] = 100, what `/events/batch` accepts) and report the
     * answer. The queue removes the events on a 2xx (ACK-before-remove, ADR-023
     * §7), drops them on a permanent 4xx, and keeps them on anything transient,
     * waiting at least the server's `Retry-After` (4.28.0, F67).
     */
    internal suspend fun flushEvents(events: List<Map<String, Any?>>, client: ApiClient): FlushResult {
        if (events.isEmpty()) return FlushResult.Sent(200)
        // ⚠ Always the batch route, even for one event: `/events` caps a body at
        // 32 KB, so a lone 32–60 KB event 413'd there and was dropped (round 3).
        val rich = client.sendEvents(EVENTS_BATCH_PATH, eventsBatchBody(events))
        return FlushResult.Sent(
            rich.statusCode, rich.retryAfterSeconds, rich.cfMitigated, rich.errorCode,
            identityRejected = if (rich.statusCode in 200..299) identityRejectedIndices(rich.body, events.size) else emptySet(),
        )
    }
}

/** The one route the queue posts to (1–100 events, ≤ 64 KB). */
internal const val EVENTS_BATCH_PATH = "/events/batch"

internal fun eventsBatchBody(events: List<Map<String, Any?>>): Map<String, Any?> = mapOf("events" to events)

/** Screen names share the event-name bound (`eventType` ≤ 128 server-side). */
internal const val MAX_SCREEN_NAME_LENGTH = 128

internal fun isValidScreenName(name: String): Boolean = name.isNotEmpty() && name.length <= MAX_SCREEN_NAME_LENGTH

/**
 * The `/events` payload for one event (pure, so the JVM suite can pin it).
 *
 * ⚠ 4.28.0: a key is written ONLY when its value is non-null. Android's
 * built-in `org.json` serializes a null map value as JSON `null`, and the
 * backend's `.optional()` fields reject null — `projectId: null` (every app that
 * calls `init` without a projectId) failed the WHOLE batch with a 400, which the
 * new permanent-4xx rule would then drop. The JVM's org.json omits nulls, so only
 * a test on the MAP (not on serialized JSON) can see this.
 */
internal fun buildEventPayload(
    projectId: String?,
    name: String,
    timestamp: String,
    properties: Map<String, Any>?,
    device: Map<String, Any>?,
    sessionId: String?,
    userId: String?,
    anonymousId: String?,
    identityToken: String?,
): Map<String, Any?> = buildMap {
    projectId?.let { put("projectId", it) }
    put("module", "custom")
    put("eventType", name)
    put("timestamp", timestamp)
    put("properties", properties ?: emptyMap<String, Any>())
    put("context", mapOf(
        "device" to (device ?: emptyMap()),
        "sdk" to mapOf("name" to SDK_NAME, "version" to SDK_VERSION),
    ))
    put("sessionId", sessionId ?: "")
    // Fixed placeholder, not per-purpose granularity. `consent` here is a single
    // boolean gate (see SendoraCloudConsent); the array is a constant marker
    // matching the web/iOS SDKs, NOT a list of the specific purposes the user
    // granted. The backend must not gate purpose-scoped processing on it.
    put("consent", listOf("analytics"))
    if (userId != null) {
        put("userId", userId)
    } else {
        // No identified user yet — the stable device id as anonymousId so the
        // backend's coalesce(user_id, anonymous_id) identity (s58.219) counts this
        // install. Mirrors sdk-ios.
        anonymousId?.let { put("anonymousId", it) }
    }
    identityToken?.let { put("identityToken", it) }
}
