# SendoraCloud Android SDK

Official SendoraCloud Android SDK — deep linking (Branch / Firebase Dynamic Links parity), attribution, event tracking, auth, push, geofences, live updates. Kotlin 1.9+, minSdk 26.

Full docs: [sendoracloud.com/sdks](https://sendoracloud.com/sdks)

## Install (via JitPack)

Add the JitPack repo to your root `settings.gradle.kts`:

```kotlin
dependencyResolutionManagement {
    repositories {
        mavenCentral()
        maven { url = uri("https://jitpack.io") }
    }
}
```

Add the dependency in your module's `build.gradle.kts`:

```kotlin
dependencies {
    implementation("com.github.sendoracloud:sdk-android:4.34.0")
}
```

## Upgrading from 3.x

4.0.0 aligns with the backend's unprefixed alias routes (s58.104) — the
backend now resolves the org from the API key server-side. The Android
SDK already used unprefixed URLs internally, so no host-app changes are
required other than bumping the JitPack pin. The `SendoraCloud.init()`
signature (`context`, `apiKey`, `projectId`, `options`) is unchanged —
no `orgId` parameter exists.

## Quick start

```kotlin
// Application.onCreate
SendoraCloud.init(this, apiKey = "pk_live_...", projectId = "<uuid>")

// Grant consent (GDPR / ePrivacy). Events buffer until this is called.
SendoraCloud.consent.grant()

// Identify with HMAC identity token signed by your backend
SendoraCloud.identify(
    userId = "user_123",
    traits = mapOf("email" to "user@example.com"),
    options = SendoraIdentifyOptions(identityToken = "<HMAC>"),
)

// Track a custom event
SendoraCloud.trackEvent("purchase", mapOf("amount" to 29.99))

// Deep link handling
override fun onNewIntent(intent: Intent) {
    super.onNewIntent(intent)
    SendoraCloud.handleDeepLink(intent)?.let { link ->
        // route to link.deepLinkPath
    }
}
```

## Auth — sign-in, link, held guests (4.26.0, ADR-033)

Two verbs, one slot. **Sign-in switches; link is the only upgrade.**

- `signInWith(credential)` (and every legacy `signIn` / `loginSocial` /
  `signInWithPlayGames` / `verifyMagicLink` / `verifyEmailOtp` / `challengeMfa` /
  passkey sign-in) is a plain SWITCH. The request carries nothing about the guest
  on this device; if the current session was a guest it is **held on the device**
  (`AuthStateChange.GuestHeld`), never deleted. One `SignedIn(cause = SIGN_IN)`
  follows; there is no `SignedOut` on a replace.
- `link(credential)` attaches a credential to the CURRENT account (same user id).
  From a guest the account is promoted in place; over an identified account it
  **attaches or errors — it never switches**. Collisions and stale sessions are
  results, not exceptions:

```kotlin
val auth = SendoraCloud.auth ?: return
when (val r = auth.link(Credential.PlayGames(serverAuthCode, playerId)).getOrThrow()) {
    is LinkResult.Done -> if (r.alreadyLinked) Unit /* quiet, no event */ else Unit
    is LinkResult.CredentialInUse -> {
        // Owned by another account. Ask the player; on "switch":
        r.switchAccount { Credential.PlayGames(fetchCodeAgain(), playerId) } // bound to the refused identity
        // or r.keepCurrent()
    }
    LinkResult.RecentAuthRequired -> { /* re-authenticate with a credential already on this account */ }
    else -> Unit
}
```

### Held guests

Up to 5 guests are held per device (`auth_held_0..4`, EncryptedSharedPreferences).
`auth.getHeldGuests()` (newest first, no tokens), then — when you decide — one of:

- `restoreHeldGuest(id)` — sign back in as that guest (no merge).
- `discardHeldGuest(id)` — delete it for good on the server (the app is the requester).
- `claimHeldGuest(id)` — **optional, destructive**: merge it into the current
  identified account. Only call it if your backend acts on `auth.user_merged`.

`id` may be omitted only when exactly one guest is held (`AMBIGUOUS_HELD_GUEST`
otherwise). With `autoRestoreHeldGuest = true` (default) `ensureSession()` /
`signInAnonymously()` with no session restores the newest held guest instead of
minting (`SignedIn(cause = RESTORE)` then `GuestReleased(RESTORED)`). After
`deleteAccount()` held guests survive but are never auto-restored. `forceNew = true`
at the cap fails with `SendoraCloudAuthError.HeldGuestLimit`.

### Signing out a guest, quarantined guests, an unreadable store (unreleased — ADR-033 rev 3)

- **A guest signs out like an account.** `auth.signOut()` drops the guest's token from
  this device (local clear + `/token/revoke`) and emits only `SignedOut(USER)`; the
  guest's server account is left alone, and there is no way back in to it — the same
  as Firebase and Supabase. **Offer a link (`signUp` / `link*`) before you let a guest
  sign out.** `auth.signOut(discardGuest = true)` also erases the guest server-side.
  A guest REPLACED by a sign-in is still held (`getHeldGuests()`). The plain
  `signOut()` never throws.
- **Quarantined guests — a guest's token is never thrown away on a server verdict.** Every
  refresh sends the session's last access token as `accessTokenHint`, so the server can say
  for certain that an account is gone (`deleted`). Only that verdict drops a guest. Any other
  dead verdict (`reuse`, `revoked`, `expired`, `unknown`, or none) keeps the token in one of
  three quarantine slots before the session clears: `GuestQuarantined(userId, endReason)` then
  `SignedOut(SESSION_EXPIRED, endReason)`. A held guest refused that way is moved to
  quarantine too (`GuestReleased(QUARANTINED)` then `GuestQuarantined`; `GuestReleased(DEAD)`
  now means a confirmed `deleted` only). A full quarantine is never
  overwritten: the current session is kept and retried later, and a held guest stays held
  with `autoRestore = false`. If the SDK cannot tell who owns a token, it is treated as a
  guest's and named `unknown:<16 hex>`. Use `getQuarantinedGuests()`,
  `recoverQuarantinedGuest(id)` (fails `QUARANTINE_UNRECOVERABLE`, retryable, while the
  server still refuses it) and `discardQuarantinedGuest(id)`. Quarantined guests are never
  auto-restored.
- **Sessions are bound to the API they came from.** The session and every held or
  quarantined guest record the origin of `apiBaseUrl` (scheme + host). A build pointed at
  another origin (a staging build over prod, an env switch) never sends those tokens: a
  stored session is `WITHHELD` with `getWithheld().reason == "origin_mismatch"`
  (`expectedOrigin` / `actualOrigin` say which), and slots of another origin are kept but
  not listed or presented. `discardWithheld()` (and `signOut()` while withheld) **moves a
  withheld guest into a held slot** (`autoRestore = false`, `GuestHeld` then `SignedOut(USER)`)
  and never revokes it. With no
  free held slot it fails `HELD_GUEST_LIMIT` and stays withheld. A withheld identified
  account is still cleared and revoked.
- **Slot verbs never touch the current session.** `restoreHeldGuest` / `discardHeldGuest` /
  `claimHeldGuest` / `recoverQuarantinedGuest` / `discardQuarantinedGuest` named with the
  current user's id fail `SLOT_IS_CURRENT` (kind `CONFIG`) and send nothing;
  `getHeldGuests()` / `getQuarantinedGuests()` never list the current user.
- **Unreadable storage is not "signed out".** A stored value the encrypted store
  cannot decrypt leaves `status()` `UNKNOWN` with
  `AuthStateChange.Initial.storageUnavailable == true`; nothing is written or deleted.
  Session verbs wait up to 10 s, then fail `STORAGE_UNAVAILABLE` (kind `NETWORK`,
  retryable). On an unlocked device a value that stayed unreadable for the whole 10 s is
  given up for reading, but nothing is minted or signed in over it: every
  session-installing verb re-reads it first and keeps failing `STORAGE_UNAVAILABLE` until
  it reads again (then the stored session comes back), or until the app calls
  `signOut()`, which authorises replacing it.
- **A new guest is returned only once it is saved.** If `ensureSession()` /
  `signInAnonymously()` mints a guest whose session cannot be written to disk, that
  guest is dropped and the call fails `STORAGE_UNAVAILABLE` (retryable). The retry
  presents the same mint key and gets the same guest back.
- **A held or quarantined guest whose new token is not saved yet** is not presented to
  the server again: restoring or recovering it fails `STORAGE_UNAVAILABLE` until that
  token is on disk.
  `signOut()` while the store is unreadable changes nothing and runs once the store can
  be read. The store is re-read on device unlock, on foreground and on the next verb.

### `expectedProjectId` — the opt-in project guard

```kotlin
SendoraCloud.init(this, apiKey, projectId = P, options = SendoraCloudConfig(apiKey = apiKey, projectId = P, expectedProjectId = P))
```

A stored session whose JWT `project` claim disagrees is **withheld** — not wiped,
not used: `auth.status() == AuthStatus.WITHHELD`, `auth.getWithheld()` says why,
every verb fails `SESSION_WITHHELD` (kind `CONFIG`), `getAccessToken()` is `null`.
Exits: `auth.discardWithheld()` (local only, held guests and analytics id kept) or
relaunch with the matching key. A FRESH mint / sign-in for the wrong project fails
`PROJECT_MISMATCH` and its tokens are revoked.

### `status()` is the only way to tell `WITHHELD` from `SIGNED_OUT`

`currentUser` is `null` in `UNKNOWN`, `SIGNED_OUT` and `WITHHELD`. Branch on
`auth.status()` (or `AuthStateChange.Initial.status`), and **always give the `when`
an `else` branch** — a later value is added in a MAJOR only because an exhaustive
`when` written today would stop compiling:

```kotlin
when (auth.status()) {
    AuthStatus.ANONYMOUS, AuthStatus.IDENTIFIED -> showGame()
    AuthStatus.WITHHELD -> showWrongBuildScreen(auth.getWithheld())
    AuthStatus.SIGNED_OUT -> showSignIn()
    else -> showSpinner() // UNKNOWN today; anything added later
}
```

`SendoraCloud.reset()` is unchanged on Android: it forgets the analytics identity and
does not sign the auth session out (use `auth.signOut()`).

### Guest backup to Google Block Store (unreleased)

A guest has no credential: its refresh token is the account. Android never carries the
encrypted store to a new phone (its Keystore key is not backed up), so the SDK also backs
up **guests** to [Google Block Store](https://developer.android.com/identity/block-store)
(`com.google.android.gms:play-services-auth-blockstore:16.4.0`, a new dependency):

- What is stored: the current guest's refresh token, last access token, user id and API
  origin, plus the held and quarantined guests. Each copy is written after a session is
  confirmed on this device and again after every token rotation, with
  `shouldBackupToCloud = true`. An identified account is never backed up.
- When it is read: on a fresh install, a new phone or after cleared app data, the first
  `ensureSession()` / sign-in reads it before minting. A guest found there is restored
  (its token is refreshed first). A token that was copied to two phones gets `reuse` on
  one of them and is quarantined there, never destroyed.
- When it is removed: an explicit `signOut()`, a guest discard, `deleteAccount()`.
- It is best effort and never blocks auth. Without Google Play services there is simply no
  backup. Opt out with `SendoraCloudConfig(apiKey = apiKey, guestCloudBackup = false)`, and
  mention the backup in your privacy policy.

### Storage the device cannot decrypt is kept, never deleted (unreleased)

The encrypted store now uses its own Keystore alias (`_sendora_sdk_master_key_`) instead of
the androidx default your app may also use, in a new file `sendora_sdk_secure_v2`. The
4.x file is copied into it once and then left untouched. A store this device cannot
decrypt is **moved aside** (`shared_prefs/sendora_sdk_secure*.unreadable-<timestamp>.xml`),
not deleted. The SDK starts a new store, retries the copy on every launch, and moves the
guests of one that opens into this device's slots. Delete the copies only when you are
sure, with `SendoraCloud.deleteUnreadableSecureStorage()`. A store that fails to open for
another reason (a busy Keystore) leaves `status()` at `UNKNOWN` and is retried; nothing is
written or deleted meanwhile.

### Device-bound sessions (unreleased)

When an **account** signs in, the SDK creates a P-256 key in the Android Keystore (StrongBox where present) and
proves it to the server (RFC 9449 DPoP). The server binds the session to that key, and every token refresh then
carries a fresh proof.

- A copied refresh token is refused on any other device, and the refusal does not sign the real phone out.
- A refresh the phone repeats on a bad network is accepted — it is provably the same phone.
- The key never leaves the phone. On a new phone the account signs in again once: the listener gets
  `SignedOut(SESSION_EXPIRED, endReason = "revoked")`.
- Guests are not bound. A sign-in never fails because of the Keystore: without a key the session is simply unbound.

It is on by default and needs no code. To turn it off:

```kotlin
SendoraCloud.init(context, SendoraCloudConfig(apiKey = key, deviceBoundSessions = false))
```

### Initialise once, in the main process

`SendoraCloud.init()` takes effect once per process: a second call is ignored. It runs only
in the app's main process; in a `:remote` or other secondary process it does nothing.
Shared preferences are not safe across processes, and a second auth instance over the same
file could roll a guest's token back to one already spent.

## Deep links (SDK-side mint + warm + deferred + revoke + stats)

```kotlin
// 1. Mint a share link with prewarm cache so the share tap is instant.
val input = SendoraCloudLinks.LinkCreateInput(
    title = "Share: ${article.title}",
    iosDeepLinkPath = "/articles/${article.id}",
    androidDeepLinkPath = "/articles/${article.id}",
    linkData = mapOf("type" to "article", "articleId" to article.id, "category" to article.category),
    // fallbackUrl: omit — backend defaults from your project's apps registry (web origin > store URL)
)
SendoraCloud.links?.prewarm(input, key = "article:${article.id}")

// On tap — returns from cache when key matches.
SendoraCloud.links?.create(input, prewarmKey = "article:${article.id}") { result ->
    result.onSuccess { link ->
        // share link.url via Intent.ACTION_SEND
    }.onFailure { err ->
        if (err is SendoraCloudLinks.LinkError) when (err.code) {
            SendoraCloudLinks.LinkErrorCode.BUNDLE_MISMATCH    -> /* register package in Dashboard → Apps */ Unit
            SendoraCloudLinks.LinkErrorCode.PLAN_LIMIT         -> /* upgrade plan */ Unit
            SendoraCloudLinks.LinkErrorCode.RATE_LIMITED       -> /* back off + retry */ Unit
            SendoraCloudLinks.LinkErrorCode.FALLBACK_REQUIRED  -> /* configure Play Store URL */ Unit
            else -> Unit
        }
    }
}

// 2. Register the open-callback. Fires for warm + deferred opens.
SendoraCloud.links?.onLinkOpened { event ->
    when (val type = event.linkData["type"] as? String) {
        "article" -> (event.linkData["articleId"] as? String)?.let { navigateToArticle(it) }
        else -> Unit
    }
}

// 3. Warm path — wire from Activity.onCreate / onNewIntent:
intent.data?.let { SendoraCloud.links?.handleAppLink(it) }

// 4. Cold path — call once on first foregrounded launch. Play Install
//    Referrer is the preferred input (100% accurate when present);
//    SDK auto-computes the canonical fingerprint if neither input is supplied.
val client = InstallReferrerClient.newBuilder(this).build()
client.startConnection(object : InstallReferrerStateListener {
    override fun onInstallReferrerSetupFinished(code: Int) {
        if (code == InstallReferrerClient.InstallReferrerResponse.OK) {
            val referrer = client.installReferrer.installReferrer
            SendoraCloud.links?.matchDeferred(
                SendoraCloudLinks.DeferredMatchInput(installReferrer = referrer)
            ) { /* event or null */ }
            client.endConnection()
        }
    }
    override fun onInstallReferrerServiceDisconnected() {}
})

// 5. Revoke + stats (no dashboard scraping).
SendoraCloud.links?.revoke("ab3xk9p") { /* success */ }
SendoraCloud.links?.getStats("ab3xk9p") { result ->
    result.onSuccess { stats ->
        Log.d("links", "${stats.totalClicks} clicks, ${stats.deferredMatches} installs matched")
    }
}
```

### Typed errors

`SendoraCloudLinks.LinkError(code: LinkErrorCode, message, statusCode)`. Codes:

```
BUNDLE_MISMATCH | DATA_TOO_LARGE | EXPIRED | NETWORK | RATE_LIMITED
| NOT_FOUND | UNAUTHORIZED | INVALID_INPUT | PLAN_LIMIT
| FALLBACK_REQUIRED | SERVER | UNKNOWN
```

### Custom share host

Pass `linkHosts` in `SendoraCloudConfig` (default `["go.sendoracloud.com", "sendoracloud.com"]`):

```kotlin
val cfg = SendoraCloudConfig(apiKey = key, linkHosts = listOf("pulse.link"))
SendoraCloud.init(this, apiKey = key, projectId = id, options = cfg)
```

URIs whose host doesn't match are ignored by `handleAppLink` (returns false) — leave your existing router untouched.

### Canonical fingerprint

```kotlin
val hash = SendoraCloudLinks.computeDeviceFingerprint()
// `${platform}|${screenW}x${screenH}|${timezone}|${locale}` → SHA-256 hex.
// Identical recipe across Android / iOS / RN SDKs.
```

Bundle gate: SDK auto-supplies `appContext.packageName` on `links.create()` — backend rejects if it doesn't match a registered Android app for the project.

## Support (4.27.0)

Create a **Contact Widget** for this app's project in the dashboard and use its id. Signed in (guest or account), the
SDK sends the player's session, so tickets carry their verified user id.

```kotlin
// Hosted form + My messages
SendoraCloud.support.presentContactWidget(
    activity,
    widgetId = "your-widget-id",
    metadata = mapOf("plan" to "pro", "level" to 40), // + app version, build, OS, model, SDK — added for you
    accent = "#22c55e",
) { result -> }
SendoraCloud.support.presentTicketHistory(activity, widgetId = "your-widget-id", accent = "#22c55e")

// Your own screens (suspend)
val tickets = SendoraCloud.support.listMyTickets("your-widget-id")
val ticket = SendoraCloud.support.getMyTicket("your-widget-id", "ticket-id")
val reply = SendoraCloud.support.replyToMyTicket("your-widget-id", "ticket-id", "Still happening")
val created = SendoraCloud.support.createTicket(subject = "Purchase not restored", body = "Bought the hint pack")
```

Refusals throw `SendoraSupportException` (`code` — e.g. `PROJECT_MISMATCH`, `NOT_SIGNED_IN` — and `status`).

**Filters, paging and one-ticket views (Unreleased).**

```kotlin
// Only what is still being worked on (open / pending)
val active = SendoraCloud.support.listMyTickets("your-widget-id", activeOnly = true)
// Finished tickets, or the newest 10 (listMyTickets returns the FIRST page)
val finished = SendoraCloud.support.listMyTickets("your-widget-id", statuses = listOf("resolved", "closed"))
val recent = SendoraCloud.support.listMyTickets("your-widget-id", limit = 10)

// Every ticket, 20 at a time: pass each page's nextCursor back until it is null
var cursor: String? = null
do {
    val page = SendoraCloud.support.listMyTicketsPage("your-widget-id", cursor = cursor, limit = 20)
    println(page.tickets.map { it.subject })
    cursor = page.nextCursor
} while (cursor != null)

// The hosted screen: open one ticket directly, finished tickets read-only
SendoraCloud.support.presentTicketHistory(
    activity,
    widgetId = "your-widget-id",
    ticketId = "8b0e6c1a-2f3d-4e5f-9a7b-1c2d3e4f5a6b",
    readOnlyFinished = true,
)

// One active ticket at a time: open the existing one instead
try {
    SendoraCloud.support.createTicket(subject = "Purchase not restored", body = "Bought the hint pack")
} catch (e: SendoraSupportException) {
    val id = e.activeTicketId
    if (e.code == "ACTIVE_TICKET_EXISTS" && id != null) {
        SendoraCloud.support.presentTicketHistory(activity, widgetId = "your-widget-id", ticketId = id)
    }
}
```

`statuses` takes `open`, `pending`, `resolved`, `closed`; `limit` is the page size, 1–50 (default 50); `statuses` and
`activeOnly` don't go together; `cursor` is a page's `nextCursor`, as given (keep the same filters across a walk). A
bad option throws code `INVALID_ARGUMENT` and nothing is sent. On the hosted screen `limit` is the page size of its
list, which shows "Load more" for the rest; there the same options are lenient (an invalid one is left out, so the
screen always opens); `ticketId` must be a ticket UUID.

## Consent records + feature flags (4.29.0)

```kotlin
// After identify(userId, options = SendoraCloudIdentifyOptions(identityToken = hmacFromYourServer)),
// these calls carry that token for that user only — the server can then trust them.
val record = SendoraCloud.consent.record(purpose = "marketing", granted = true, userId = "user-42", source = "settings")
val request = SendoraCloud.consent.requestDeletion(userId = "user-42", reason = "Closing my account")

val flag = SendoraCloud.flags.evaluate("new-onboarding")        // userId defaults to the identified user
val all = SendoraCloud.flags.evaluateAll()                       // Map<String, FlagValue>
```

All four are `suspend`. A refusal throws `SendoraCloudApiException` (`status`, `code`). `consent.grant()` /
`revoke()` are unchanged: they gate the SDK's own event upload on the device and do not call the server.

## Security model

- **Secret-key refusal.** `init()` logs + aborts if given a key starting with `sk_`.
- **HTTPS only.** Ships a library-level `networkSecurityConfig` that disables cleartext traffic. `ApiClient` independently refuses non-https URLs (except localhost / `10.0.2.2` in dev).
- **Identity tokens.** `identify()` accepts an HMAC `identityToken` (signed by your backend) to block client-side spoofing.
- **Host allowlist.** `handleDeepLink` returns `null` for URIs whose host isn't in `config.linkHosts` (default `sendoracloud.com`).
- **Bundle-id gate.** `links.create()` forwards `appContext.packageName` automatically; backend rejects a leaked public key + wrong package as `LinkError(code = BUNDLE_MISMATCH, statusCode = 422)`.
- **Encrypted storage.** `userId` + `deviceId` live in `EncryptedSharedPreferences` (AES256-GCM, master key in AndroidKeyStore). Event queue persisted to disk has `userId` + `traits` stripped.
- **Backup exclusion.** Ships `sendora_data_extraction_rules.xml` (Android 12+) and `sendora_backup_rules.xml` (Android 11 and lower) — opt into both in your manifest to exclude the SDK's prefs from Auto Backup (see below).
- **Restored-backup recovery.** The encrypted store is sealed by an Android Keystore key that is never backed up, so a restored copy cannot be opened. 4.29.0 deleted it; since s58.415 (unreleased) the SDK moves it aside, starts a fresh store and retries the copy on later launches (see above). Guests reach a new phone through Google Block Store instead.
- **Input validation.** Event names must match `[A-Za-z0-9._:-]{1,128}`; properties cap at 32 KB, depth 5; `__proto__`/`constructor`/`prototype` keys are blocked.
- **Consent gating.** Events buffer in-memory until `consent.grant()`.
- **Exponential backoff + circuit breaker.** `ApiClient` backs off to 60 s after repeated failures and drops after 10 — no retry storms against your API.
- **CSPRNG IDs.** `UUID.randomUUID` (backed by `SecureRandom`).

## Backup rules (recommended)

Android Auto Backup is on by default and copies the SDK's preferences to a new device or a reinstall. Exclude them:
Android 12+ reads `android:dataExtractionRules`, Android 11 and lower read `android:fullBackupContent`, and a
minSdk-26 app runs on both, so set both:

```xml
<!-- AndroidManifest.xml -->
<application
    android:dataExtractionRules="@xml/sendora_data_extraction_rules"
    android:fullBackupContent="@xml/sendora_backup_rules">
```

If your app already has its own rules files, add these lines to them instead — inside both `<cloud-backup>` and
`<device-transfer>` of your data extraction rules, and inside `<full-backup-content>` of your backup rules:

```xml
<exclude domain="sharedpref" path="sendora_sdk.xml" />
<exclude domain="sharedpref" path="sendora_sdk_secure.xml" />
<exclude domain="sharedpref" path="sendora_sdk_secure_v2.xml" />
<exclude domain="sharedpref" path="sendora_sdk_auth_marker.xml" />
```

`sendora_sdk_secure_v2.xml` is new (unreleased): add it if you copied the earlier lines. Set-aside
copies (`sendora_sdk_secure*.unreadable-*.xml`) cannot be listed by name; a restored one cannot be
decrypted on the new device and is simply retried and kept.

## License

Apache-2.0 © SendoraCloud
