# Changelog

## 4.34.0 — 2026-12-17 — tokens refresh while the app is in the foreground, and earlier (s58.421)

- **An account's session is bound to this phone (ADR-039).** When an account signs in, the SDK makes a key in the
  Android Keystore (StrongBox where the phone has one) and proves it to the server; from then on every token refresh
  carries a fresh proof from that key.
  - A copy of the session's tokens is useless on any other device — the server refuses it and does not sign you out.
  - A refresh repeated on a bad network is provably this phone, so it is accepted instead of ending the session.
  - **What changes for a player:** on a NEW phone an account signs in again once — the key does not travel. It appears
    as `SignedOut(SESSION_EXPIRED, endReason = "revoked")`.
  - Guests are not bound and behave as before (Block Store guest backup is unchanged). Sessions created by an earlier
    SDK version stay unbound until the next sign-in. If the Keystore cannot make a key, the sign-in still succeeds,
    unbound.
  - On by default; `SendoraCloudConfig(deviceBoundSessions = false)` turns it off. Inert until the server enforces it.
  - One new secure-tier entry, `auth_pop` (it names Keystore keys; Keystore keys are never backed up). No change to any
    existing key, method or event.
- **The SDK no longer starts a refresh on its own while the app is in the background.** The 60-second timer does
  nothing unless the process is in the foreground (`ProcessLifecycleOwner` started; a process with no visible Activity
  — a push-triggered service — never is). A refresh that began as the process was being frozen could rotate the token
  on the server and lose the answer. `getAccessToken()` in the background still refreshes an expired token.
- **Refresh happens earlier.** A scheduled refresh is due once a fifth of the access token's lifetime is left (12 minutes
  of a 60-minute token; never later than 2 minutes before expiry), checked every minute in the foreground and each time
  the app comes to the foreground. It used to fire only in the token's last 30–90 seconds.
- **An unanswered refresh is sent again, with the same token, when the app next comes to the foreground.**
- **Fixed:** the lifecycle observer is now registered on the main thread wherever `init()` is called from. Called from a
  background thread, `init()` used to register no observer at all (no `app.foregrounded` / `app.backgrounded`, no
  foreground flush); and the token refresh's own foreground hook was silently dropped whenever a session was installed
  off the main thread.
- No API change, no new event, no storage key.

## 4.33.0 — guest accounts survive storage and network failures (s58.415)

- **A guest account is never lost to a storage or network failure (s58.415, ADR-033 rev 3 §3.8 + ADR-036).** A guest's
  refresh token is its only credential, so the SDK now treats it that way:
  - Every refresh writes a marker first and keeps the old token until the new pair is confirmed on disk; a lost answer is
    retried with the same token (2 / 5 / 15 / 35 s) and the server recovers a spent guest token whose successor was never
    used (no time limit).
  - A storage READ that fails is never read as "signed out": `status()` stays `"unknown"` (`initial.storageUnavailable`),
    nothing is written or minted, and session verbs reject `STORAGE_UNAVAILABLE` (kind `network`, retryable) after 10 s.
    Nothing is ever written over a value the SDK could not read.
  - `ensureSession()` / `signInAnonymously()` return a new guest only once its session is on disk — otherwise
    `STORAGE_UNAVAILABLE` and a retry gets the SAME guest.
  - A dead refresh on a guest throws its token away only when the server confirms the account was deleted (the SDK sends
    its last access token as `accessTokenHint`). Every other verdict moves the guest to a **quarantine** slot:
    `guest_quarantined` event, `getQuarantinedGuests()`, `recoverQuarantinedGuest(id)`, `discardQuarantinedGuest(id)`
    (`QUARANTINE_UNRECOVERABLE` when the server cannot recover it yet). A held guest is released only on `deleted`; any
    other dead verdict moves it to quarantine (`guest_released{reason: 'quarantined'}` — new additive reason).
  - Sessions are bound to the API origin that issued them: a build pointed at another backend sees the stored session as
    `withheld` (`reason: "origin_mismatch"`) and never sends its token there.
  - `discardWithheld()` / `signOut()` while withheld: an anonymous session (another project's guest) is moved to a held
    slot and never revoked (`guest_held`); no free slot → `HELD_GUEST_LIMIT`.
  - Slot verbs refuse the CURRENT user's own slot (`SLOT_IS_CURRENT`); held / quarantined lists never show it.
- **Guest `signOut()`** drops and revokes the guest's token like an account's (Firebase / Supabase behaviour);
  `signOut({ discardGuest: true })` also erases the guest server-side. While storage is unreadable, `signOut()` defers
  (deletes nothing) and runs when storage reads again.
- **Android:** the guest session is backed up to **Google Block Store** (adds
  `com.google.android.gms:play-services-auth-blockstore:16.4.0`, which also raises Play services base / basement /
  tasks minors; opt out with `SendoraCloudConfig(guestCloudBackup = false)`), so a reinstall or a new phone restores the
  guest. The encrypted store moved to a dedicated master key and a new file (`sendora_sdk_secure_v2`, migrated once); an
  unreadable store is set aside and retried, never deleted — `SendoraCloud.deleteUnreadableSecureStorage()` is the only
  way to remove it. `init()` runs once and only in the main process (a second call is ignored — restart the process to
  switch environments). A refresh is not cancelled with the caller's coroutine. `GuestReleasedReason.QUARANTINED` is a
  new value — keep an `else` branch.

- **Passkey failures say what happened (s58.415).** A server refusal (429, `ACCOUNT_LOCKED`, a bad assertion, 5xx) read as
  "Malformed … response" (`Unknown`, not retryable) and offline as `Unknown` too. They are now classified like every other
  sign-in: `Network` offline, `Unauthorized` for a bad assertion, `Unknown` carrying the real `kind` + `code` otherwise
  (`PasskeyError.Unknown` gained defaulted `kind` / `code` with `@JvmOverloads` — the one-argument constructor and the
  class set are unchanged). Guard `PasskeyFailureTest` (7).

- **`push.trackOpen(sendId, clickAction)` is recorded (s58.415).** It sent `{ sendId, clickAction }` and
  `trackPushOpenSchema` requires `pushSendId` → every open answered 422. It now sends `pushSendId` / `action` (iOS
  already did). The server accepts the old names too from s58.415. Signature unchanged.

- **`resetPassword(token, newPassword)` works (s58.415, audit E11).** It sent `{ token, newPassword }` and the server's
  schema reads `password`, so every in-app password reset answered 422 (only the hosted reset page worked). It now
  sends `password`. The server accepts both names from s58.415 on, so already-installed versions work too. Signature
  unchanged.

- **`listMyTickets(widgetId, statuses, activeOnly, limit)`** — a new overload returning the FIRST page
  (`listMyTickets(widgetId)` is unchanged and sends the same request). `statuses` (any of `open`, `pending`,
  `resolved`, `closed`), `activeOnly` (open / pending only) and `limit` (page size, 1–50, server default 50) each go on
  the query only when given. A bad option — `limit` outside 1–50, an empty or unknown status, `statuses` together with
  `activeOnly` — throws `SendoraSupportException` code `INVALID_ARGUMENT` and nothing is sent.
- **`listMyTicketsPage(widgetId, cursor, limit, statuses, activeOnly): SendoraMyTicketPage`** — cursor paging:
  `tickets` plus `nextCursor` (null on the last page). Pass null for the first page, then each `nextCursor` until null;
  the cursor is opaque and sent percent-encoded. An empty cursor throws `INVALID_ARGUMENT` (nothing sent). An older
  server that does not page answers with no `nextCursor` — one page.
- **`createTicket` → 409 `ACTIVE_TICKET_EXISTS`** when the player already has an active ticket: the thrown
  `SendoraSupportException` carries the new `activeTicketId` (null on every other error). The 3-argument constructor
  is unchanged.
- **`presentTicketHistory(activity, widgetId, theme, accent, readOnlyFinished, ticketId, statuses, activeOnly, limit,
  onResult)`** — a new overload (the 4.27.0 one is unchanged and forwards): open one ticket directly (`ticketId`,
  ignored unless a UUID), show resolved / closed tickets read-only, and filter the list; `limit` is the page size of
  the hosted list, which shows "Load more" for the rest. Lenient: an invalid option is
  left off the page's URL so the screen always opens; `activeOnly` wins over `statuses`. Use named arguments.
- Needs the s58.406 backend + hosted pages (older servers ignore the query options).

## 4.32.0 — a held guest's support tickets can move to the account on discard

- **`discardHeldGuest(id, keepSupportTickets = true)` keeps the player's support conversation.** The guest's support tickets — with their replies, rating and read
  state — move to the signed-in account, then the guest is erased exactly as before. Nothing else moves. Needs an
  identified session: otherwise the call fails with code `KEEP_TICKETS_REQUIRES_IDENTIFIED` (kind config) and nothing is
  sent. The account's access token goes as the Bearer; a server refusal keeps the held guest. A new overload — every
  existing call compiles and behaves as before. Needs the s58.405-k backend.

## 4.31.0 — `ACCOUNT_LOCKED` is retryable only with a wait

- **Behaviour change: an `account_locked` error is retryable only when the server said when the lock lifts.**
  `SendoraCloudAuthError.retryable` was always true for `account_locked`. The server sends `retryAfterSeconds` for the per-network wait and the
  20-failures-an-hour wait, which lift on their own; after 100 failures in a row it sends none, and that lock does not
  lift with time — the user has to reset the password, or sign in another way (magic link, email code, social). That
  error now reports `retryable` false. ⚠ If you retry whenever `retryable` is true, the hard stop is no longer retried;
  if you show a countdown, show a "reset your password" path instead when there is no wait. Every other kind is
  unchanged.

## 4.30.0 — the identity token stays off disk; queued events keep their user; properties are measured in bytes

- **License: Apache-2.0.** The package now ships the full license text in `LICENSE` (none shipped before).

- **Fix: events queued before a relaunch keep their user.** The saved event queue dropped `userId`. An identified
  event carries `userId` instead of `anonymousId`, so an event restored after a relaunch was sent with neither
  (attributed to no one), and it could never get the identity token from `identify(…, options)`, which is attached
  when the event is sent and only to that user's events. The queue is now saved exactly as it will be sent; a
  `traits` key inside an event's properties is no longer removed either. A queue saved by an older version still
  loads (its events simply have no `userId`, as before).
- **Fix: the identity token is no longer written to disk.** `trackEvent` stamps `identify()`'s token on the event
  and the saved queue kept it, in plain SharedPreferences. It is now removed when the queue is saved and attached
  again when the event is sent.
- **Behaviour change: the 32 KB event properties limit is now measured in UTF-8 bytes.** It counted characters
  (the error always said "bytes"), so non-ASCII text was under-counted up to 3×. ⚠ An event whose properties are
  over 32,768 UTF-8 bytes of multi-byte text but under 32,768 characters used to be queued and sent; `trackEvent`
  now drops it and logs `payload too large: N bytes` (it does not throw). ASCII-only properties are measured
  exactly as before.
- The invalid-key error now states the real minimum: `expected pk_ followed by 16+ letters, digits, _ or -
  (19+ chars)` (it said "17+ chars"; which keys are accepted is unchanged).

## 4.29.0 — server consent records and feature flags, with identify()'s identity token

Additive; nothing existing changes. Android had no server consent or flags API until now.

- **`SendoraCloud.consent.record(purpose, granted, entityId, userId, email, source, identityToken)`** and
  **`consent.requestDeletion(entityId, userId, email, reason, identityToken)`** (suspend) — the server consent ledger
  (`/consent/record`, `/consent/deletion-request`). `consent.grant()` / `revoke()` are unchanged: they still gate the
  SDK's event upload on the device only.
- **`SendoraCloud.flags.evaluate(key, userId, entityId, environment, identityToken)`** → `FlagValue(key, value, variant,
  reason)` and **`flags.evaluateAll(...)`** → `Map<String, FlagValue>` (suspend). `userId` defaults to the identified user.
  `reason` is the server's matched rule; `variant` is null until the server sends one.
- **The identity token.** An `identityToken` you pass is sent as given. Otherwise the token from
  `identify(userId, options = SendoraCloudIdentifyOptions(identityToken = …))` is sent only when the call is about that
  same user, and only if it fits the route (flags 128 characters, consent 256). It is kept in memory only, and
  `reset()` — or an `identify()` without a token — forgets it.
- A refusal throws `SendoraCloudApiException` (`operation`, `status`, `code`); no answer is status 0, `NETWORK`.

Fixes found by testing a real app on an Android device before release:

- **Fix: release builds with R8 / ProGuard failed.** An app that minifies and does not add the optional
  `com.android.installreferrer:installreferrer` or `com.google.android.gms:play-services-location` libraries failed to
  build ("Missing class com.android.installreferrer.api.InstallReferrerClient"). The SDK's consumer rules now tell R8
  those classes may be absent. Without `play-services-location`, the geofence calls do nothing and log a hint instead of
  throwing `NoClassDefFoundError` into your app.
- **Fix: after a backup restore, sign-in was refused on that device for good.** Android Auto Backup copies the SDK's
  encrypted preferences to a new device or a reinstall, where the key that opens them does not exist. The SDK then
  refused every sign-in (`SecureStorageUnavailable`) and reported a new device id on every launch. It now deletes the
  unreadable store once and starts the device as a new guest with a stable device id. New `sendora_data_extraction_rules.xml`
  for Android 12+ (which ignores `fullBackupContent`); the README shows how to exclude the SDK's files on every version.
- **Fix: events tracked while the app was open were lost if the process died.** The queue reached disk only when the
  app went to the background. It is now also saved within a second of `track()` (one write per second at most, off the
  main thread), so a crash or force-stop loses at most the last second.

## 4.28.1 — claimHeldGuest() works

- **Fix: `claimHeldGuest()` and the deprecated `merge()` never worked (4.26.0 – 4.28.0).** They sent the `/auth-service/merge` body under
  the wrong field names (`anonRefreshToken` / `refreshToken`; the schema is `anonymousRefreshToken` / `targetRefreshToken`), so the server refused every claim (400). Found by the first live run of this SDK against
  staging; the unit tests had asserted the same wrong names.

## 4.28.0 — offline backlogs drain; the SDK honours Retry-After; device tokens; final link revokes

Audit F67 (with the server halves of F23, F34, F53). Additive; nothing existing changes shape.

- **Fix: a large offline backlog never sent.** The queue sent everything it held (up to 1000 events) as one
  `/events/batch` request, and the backend accepts at most 100 — once more than 100 events queued offline, every flush
  was refused and nothing was ever sent again. It now sends chunks of at most 100 events and at most 60,000 bytes
  (the backend refuses bodies over 64 KB; one event may carry 32 KB of properties), oldest first.
- **Fix: one refused batch blocked the queue for good.** A permanent refusal kept those events at the head forever.
  A 400 / 413 / 422 on a batch now halves it and resends, so only the event that is actually refused is dropped;
  401 / 403 / 404 drop the batch. A 401 `IDENTITY_UNVERIFIED` is temporary, not permanent — and so is an event the
  server accepted the batch around but refused for identity (`data.rejected[].code`): it stays queued and is retried. A temporary answer (408, 429,
  5xx) keeps them; each event gets 50 answered attempts. Being offline, a 429, a Cloudflare challenge and Cloudflare's
  own 520–527 / 530 spend none of them (they still wait, honouring `Retry-After`).
- **Bounded retries.** A halved batch size stays halved until a batch succeeds; one flush sends at most 20 requests,
  then waits. Three server errors in a row on the same batch halve it, so one event the server cannot take no longer
  holds back the others. Every queued event — even a lone one — goes to `/events/batch` (the single-event route caps
  bodies at 32 KB). The identity token is attached when an event is SENT, so an event kept after an identity refusal
  picks up the app's current token.
- **Retries back off politely.** Full jitter (a random wait up to min(60 s, 2ⁿ s)) instead of every device retrying
  on the same second, and never sooner than the server's `Retry-After` (capped at 1 h). A Cloudflare challenge
  (`cf-mitigated`) waits at least 60 s. A plain 4xx never trips the circuit breaker. A 429 holds the whole client for
  at most 60 s; the full wait reaches the caller (`error.details.retryAfterSeconds`).
- **A Cloudflare challenge is never a dead session.** On an auth call it is a retryable network failure — never
  `INVALID_CREDENTIAL`, and it never signs anyone out.
- **Known-device token.** A password sign-in (and an MFA success) now keeps the server's `knownDeviceToken` for that
  account (encrypted, at most 20 accounts) and sends it on the next sign-in. Someone hammering a player's email can no
  longer lock the player out on their own phone. It survives `signOut()` and `SendoraCloud.reset()`; `deleteAccount()`
  removes that account's token only.
- **Push tokens prove the player.** `push.registerToken` sends the signed-in player's access token
  (`Authorization: Bearer`), so the server can bind the device to the verified user. With no session it registers as
  before.
- **Final link revokes.** `LinkCreateResult.revokeToken` (new, defaulted) is kept on the device per shortcode (newest
  200). `links.revoke(shortcode, revokeToken: String?) { Result<LinkRevokeResult> }` presents it (an explicit token
  wins), which makes the revoke FINAL, and reports `final`. The 4.27.0 `revoke(shortcode) { Result<Unit> }` presents
  the kept token too. A link minted elsewhere (no token) is still revoked soft. A Cloudflare challenge is now `NETWORK`,
  never `UNAUTHORIZED`.
- **Fix: events from an app initialised without a `projectId` were refused.** Android writes a missing value as JSON
  `null`, which the backend rejects for the whole batch. Events, install and deferred-link requests no longer carry a
  null value, and events already queued by 4.27.0 are cleaned before sending.
- `trackScreen` refuses a screen name longer than 128 characters (logged), the same bound event names have.
- Also fixed: a refusal with no body was read as a network failure and armed the circuit breaker; a huge `Retry-After`
  overflowed and was ignored.

## 4.27.0 — Support: the player's own conversations, verified reporter, ticket context, theming

Parity with RN 1.42.0 (s58.376, asked for by Sudoku Hurdle). Additive; nothing existing changes shape.

- **`SendoraCloud.support.listMyTickets(widgetId)` / `getMyTicket(widgetId, ticketId)` /
  `replyToMyTicket(widgetId, ticketId, body)`** (suspend) — the player's own tickets for a native support screen.
  Refusals throw `SendoraSupportException` (`code`, `status`) — never an empty list.
- **`createTicket(subject, body, …, metadata)`** (suspend) — new on Android; sends the player's access token when
  signed in, so the ticket carries their VERIFIED user id. **`deviceContext()`** — app version + build, OS + version,
  device model, SDK version. `SendoraCloudSupport.sanitizeMetadata(…)` — the backend's rules.
- **`presentContactWidget`** gains `metadata`, `includeDeviceContext` (default true), `attachSession` (default true —
  the token rides the URL fragment), `accent`; **`presentTicketHistory`** gains `accent`. All defaulted and placed
  before `onResult`, so existing calls compile unchanged.
- **Fix:** support calls (incl. `getUnreadCount`) always went to production — they now go through the SDK's configured
  client (`apiBaseUrl`).

## 4.26.3 — README install pin

No code or behaviour change (only `SDK_VERSION`, reported in `X-Sendora-SDK-Version`). The README's Gradle line was
`com.github.sendoracloud:sdk-android:4.0.0`; JitPack versions are exact, so copying it installed 4.0.0. It
now names the current release.

## 4.26.2 — a held guest's refresh must come back for that guest

Parity with RN 1.41.2. Before the server fix (e09c86dc, already live), `/token/refresh` preferred the `sd_rt` refresh cookie over the token in the request body. A phone keeps a native cookie jar, and after a sign-in that jar holds the ACCOUNT's cookie — so refreshing a HELD guest's token was answered for the account, and the SDK wrote the account's token into the guest's slot. The device lost its only copy of the guest's credential; `claimHeldGuest()` / `merge()` then failed with 401 and `restoreHeldGuest()` released the guest. The guest's account was never touched on the server. This SDK's `HttpURLConnection` only sends cookies if the host app installs a default `CookieHandler`, so exposure was app-dependent — but it now applies the same check: a held refresh answered for anyone else fails with `HELD_GUEST_IDENTITY_MISMATCH` and changes nothing. Version bumped in BOTH `build.gradle.kts` + `SdkVersion.kt`.

## 4.26.1 — a dead session is `SESSION_EXPIRED` again; the server's detail moves to `SignedOut.endReason`

**Fix to a 4.26.0 behaviour change (ADR-023: a new value is additive only for a NEW situation).**
A session that died on a server-rejected refresh was reported as `SESSION_EXPIRED` through
4.25.0. 4.26.0 reported the server's own verdict as the reason instead (`REVOKED` / `DELETED`),
which gave two old situations new names: "account deleted on another device" and "sessions
revoked". Adding a value to a union is additive for the compiler, not for a listener that
matched the old value. A listener that acted only on `SESSION_EXPIRED` (the documented pattern, and
the RopoLabs template's session-death handler) silently ignored both, leaving the app on a
signed-in screen where every request fails. Reported by RopoLabs against the published
tarball before any production install.

- `SignedOut.reason` is `SESSION_EXPIRED` for EVERY server-rejected refresh, exactly as 4.25.0.
- New `SignedOut.endReason: String? = null` (wire value: `revoked` / `deleted` / `expired` /
  `reuse` / `unknown`), same shape as `GuestReleased.endReason`. `null` on `USER` /
  `ACCOUNT_DELETED` and from an older backend.
- `REVOKED` / `EVICTED` / `DELETED` stay in `AuthSignedOutReason` so code written against 4.26.0
  compiles; they are never emitted again.
- Nothing else changed (storage, wipe effects, held-slot release rules).

Parity: RN 1.41.1 / web 3.24.1 / iOS 5.4.1. Guard: `AuthMachineConformanceTest`
`refresh_dead.current` (every endReason → `SESSION_EXPIRED` + the exact `endReason`).

## 4.26.0 — sign-in no longer retires the guest — it is held on the device

ADR-033 wave 1, lockstep with RN 1.41.0 / web 3.24.0 / iOS 5.4.0. MINOR (ADR-023):
every existing signature, frozen key and event is kept.

- **Sign-in no longer retires the guest — it is held on the device.** No sign-in
  request carries `prevAnonRefreshToken` / `linkAnonymous` / `onCredentialInUse`
  any more. A replaced guest goes into one of 5 fixed held slots
  (`auth_held_0..4`, EncryptedSharedPreferences) and `AuthStateChange.GuestHeld`
  fires before the one `SignedIn(cause = SIGN_IN)`. New verbs:
  `getHeldGuests()` / `getHeldGuest()` / `restoreHeldGuest(id?)` /
  `discardHeldGuest(id?)` / `claimHeldGuest(id?)` (optional, destructive).
- **`link = true` over an identified session attaches or errors (never switches).**
  `loginSocial(link = true)` / `signInWithPlayGames(link = true)` from a guest or an
  identified account go to `/me/link/*`; already linked → quiet success; owned
  elsewhere → `CredentialInUse`; stale session → kind `RECENT_AUTH_REQUIRED`.
  Typed `link(credential)` / `signInWith(credential)` return `LinkResult` /
  `SignInResult` (`CredentialInUse.switchAccount()` is bound to the refused identity).
- `auth.status()` (`UNKNOWN | SIGNED_OUT | ANONYMOUS | IDENTIFIED | WITHHELD`),
  `authStateReady()`, events `Initial` / `UserUpdated` / `GuestHeld` /
  `GuestReleased` / `SessionWithheld` and `SignedIn.cause`. The legacy `SignedIn`
  replay on subscribe is kept (after `Initial`).
- Opt-in `SendoraCloudConfig.expectedProjectId` (project guard → `WITHHELD`,
  `discardWithheld()`, `PROJECT_MISMATCH`) and `autoRestoreHeldGuest` (default on).
- `deleteAccount(alsoDiscardHeldGuests = false)` — held guests survive by default and
  are never auto-restored afterwards; the result carries `heldGuests`.
- `signUp()` routes by status (guest → `/me/link/email`, signed out → `/signup`,
  identified → `AlreadyIdentified` locally); it never calls `/upgrade`.
- Storage: an `auth_session` record is dual-written beside the four frozen keys
  (frozen keys first); `schema_version` → `2`. A downgrade to 4.25.0 reads a valid
  session; an `auth_session` left behind by a 4.25.0 sign-out is ignored and cleared.
- Fixes: `getAccessToken(forceRefresh = true)` and the proactive anticipation tick
  now really refresh (the lock-side re-check used to hand the distrusted token back).
- `SendoraCloud.reset()` is unchanged (analytics identity only; it never signed the
  auth session out on Android). `reset(includeHeldGuests)` is accepted for parity.
- Deprecated, still callable: `merge(token)` (routes to the held slot), `onDeviceTakeover`
  / `getLastAnonRetirement()` (fire only on a server-reported retirement).

## 4.25.0 — signInAnonymously() no longer replaces a signed-in account

**Behaviour change.** Parity with RN 1.40.0 (reported by RopoLabs on the RN SDK; the
guard here was identical). `signInAnonymously(forceNew = …)` reused an existing *anonymous*
session but fell through when the cached session was an identified account: it minted a
guest and persisted over the account's tokens with no `SignedOut` on `onAuthStateChanged`.
It now returns the current session whatever its kind; `forceNew = true` is the only way to
replace an identified session, and it does so silently. Read `isAnonymous` to know which
you got. The account itself was never at risk server-side. Same fix in web 3.23.0 / iOS
5.3.0. Version bumped in BOTH `build.gradle.kts` + `SdkVersion.kt`.

## 4.21.0 — three methods stopped reporting failure as success

⚠⚠ `ApiClient` is documented "never throws — errors log and the call returns null", so a discarded
response was the only place a refusal could surface. `disableMfa()` is **step-up gated**: a 403
`RECENT_AUTH_REQUIRED`, a timeout, and an open circuit breaker all reported MFA as off while TOTP
stayed enrolled server-side. `revokeSession(id)` / `revokeAllSessions()` back a "sign out this device"
button that reported success on a device that was never signed out.

`revokeSession` and `revokeAllSessions` widen from `Unit` to `Result<Unit>`. ⚠ Kotlin lets a caller
ignore a return value, so this is **source-compatible** — a minor, unlike the same fix on iOS, which
had to break its completion signature.

**New error kind: `SendoraCloudAuthErrorKind.RECENT_AUTH_REQUIRED`.** The credential is valid; the
authentication behind it is too old to authorise a credential change. Not a request for new input:
re-run a sign-in and retry the same call. It previously fell through to `INVALID_CREDENTIAL`.

⚠ Android implements no passkey management, so the gated `DELETE /passkeys/:id` route has no call
site here.

## 4.20.0 — unlink(provider): remove a linked sign-in method

Parity: RN 1.35.0 / web 3.19.0 / iOS 4.20.0 / Android 4.20.0. Additive.

The write half of `listLinkedIdentities()`. An app could already render
"Connected: Google · Game Center"; ``auth.unlink(provider)`` is what the Disconnect
button beside each entry calls.

**⚠ The server refuses to remove the last way into the account** — code
`LAST_CREDENTIAL`, kind ``LAST_CREDENTIAL``. An account with no credentials still
exists and still holds the user's data, but nothing can ever authenticate into
it again: no password to reset, no identity to present. That is permanent
lockout, not an inconvenience, and it is unrecoverable without manual database
surgery. A password counts as a credential, so an account with email+password
plus one social identity may drop the social one.

Supabase enforces the same floor (`unlinkIdentity` requires >= 2 identities);
Firebase's `unlink()` does not and will strip the last provider. We follow
Supabase, deliberately.

**Prefer preventing the tap to explaining the refusal.** Read
`listLinkedIdentities()` and disable Disconnect when
`identities.size + (if (hasPassword) 1 else 0) <= 1`. The error is the backstop, not the UX.

An unlinked provider returns `NOT_FOUND` rather than reporting success — a
screen saying "disconnected" about a credential that is still attached tells
the user something untrue about their account.


## 4.19.0 — getAccessToken() no longer returns a token past its own `exp`

Parity: RN 1.34.0 / web 3.18.0 / iOS 4.19.0 / Android 4.19.0. Customer-reported
(Word Hurdle) against the React Native SDK; all four shared the defect.

**Fixed (HIGH — silent, up to a full token TTL).** `getAccessToken()` promises
it never returns a token past its `exp`, but enforced a different value: a
deadline computed as `now + expiresIn` at mint, persisted, restored verbatim.
That deadline is deliberately **skew-invariant** — a permanently wrong clock
cancels on both sides, because it is written in the same frame it is read in —
but blind to a clock that **moves**. Corrected clock after a long power-off, a
restore, or a manual set, and the tracked deadline is stale by exactly the size
of the correction, across relaunches. Observed on a physical device with a token
**1929 seconds past its `exp`**: every request 401'd while the app still looked
signed in.

The token's own `exp` is now required as well. **Requiring it alone would have
been worse than the bug** — a clock fast by more than the token TTL reads every
freshly-minted token as already expired, so every call refreshes, forever
(measured at 10 reads → 10 refreshes). A one-shot probe bounds it: when a
refresh performed *because* the two deadlines disagreed returns a token that
STILL reads expired, the clock is proven fast rather than the deadline stale,
and the guard is released for that process. Never persisted.

Also fixed: the post-lock re-check inside the refresh path applied no `exp`
check, on the one path meant to repair an expired token; and the
proactive-refresh cron reasoned only from the stale deadline, so it never fired
during the window.

**Added — `getAccessToken(forceRefresh = true)`.** The supported way to say "your tracked deadline is wrong".
Skips the cache but not the single-flight or the backoff cooldown, so
force-refreshing on every 401 cannot turn an outage into a hot loop.

`storagePrefix` is deliberately NOT part of this release for Android:
EncryptedSharedPreferences is already scoped per application id, so a debug
variant with an `applicationIdSuffix` is isolated by construction. The React
Native and web SDKs, where one JS bundle can point at two projects, get the
option.


## 4.13.0 — response parsing fixed (auth now works end-to-end)

**Fixed (blocking).** `ApiClient` converted only the top level of a response
body into a Map, leaving `data`, `user`, `tokens` and `error` as
`org.json.JSONObject`s — so every `as? Map` read of them returned null. Sign-in
could never build a user object and always failed with "Malformed response";
the same defect broke `listLinkedIdentities`, `listMySessions`, MFA enrollment,
passkeys, all four Links calls, deferred attribution, the geofence list and the
push `tokenId`. Bodies are now deep-converted (`JSONObject`→`Map`,
`JSONArray`→`List`, JSON null→`null`) once, at the transport boundary.

**Fixed (blocking).** A non-2xx response had its body discarded and returned
`null`, so every backend error surfaced as a generic network failure with no
code, status or `retryAfterSeconds` — making the 4.12.0 error taxonomy inert —
and a wrong password tripped the circuit breaker. The body is now returned, the
HTTP status is stamped onto the error envelope, and only a 5xx or a transport
exception counts as a circuit-breaker failure.

**Added.** `requestWithDetails` accepts `extraHeaders` (it previously could not
send a Bearer header). First unit tests in this module: 10 JVM tests pinning the
envelope contract.

## 4.10.0 — onDeletionCancelled (account-restore signal)

New `auth.onDeletionCancelled(listener)` + `auth.getLastDeletionCancelled()` —
fires when a sign-in **cancelled a pending self-service account deletion** within
its grace window (account restored, same user_id). Mirrors `onDeviceTakeover`;
fired from `persist()` reading a new `reactivatedFromDeletion` flag the backend
now returns on every sign-in response. Show "your deletion was cancelled" +
reconcile local state. Pairs with the server-side `auth.deletion_cancelled` /
`auth.deletion_scheduled` webhooks (s58.269). Compiles (`./gradlew
:publishToMavenLocal` BUILD SUCCESSFUL). Additive, not in the golden contract.

## 4.9.0 — identity linking on an identified session (ADR-030) + signUp() fix

**New: link a SECOND credential to an already-signed-in account, preserving the
sub** — the cross-platform account-unification primitive. `auth.linkEmailPassword`,
`auth.linkSocial` (+ `auth.linkGoogle` / `auth.linkApple`), `auth.linkPlayGames`.
All require a signed-in session (Bearer), preserve the sub, do NOT rotate tokens,
and refresh the cached user in place. Collision (the credential already belongs to
another account) → new `SendoraCloudAuthError.CredentialInUse` (never merges). Use
to make one account reachable across platforms (a Play Games player on Android
links email/Google, then signs in on iOS to the SAME sub).

**Fix: `signUp()` on an already-identified session** now returns the new
`SendoraCloudAuthError.AlreadyIdentified` instead of silently wiping the session +
minting a duplicate account. `parseError` also maps the backend's new
`NOT_ANONYMOUS` code → `AlreadyIdentified` and `CREDENTIAL_IN_USE` →
`CredentialInUse`.

Additive, SDK-only (not in the golden wire contract); no frozen key/header touched.
Parity with RN 1.25.0 / web 3.9.0 / iOS 4.10.0.

## 4.8.2 — fix 3 pre-existing Kotlin compile errors (first compiling release)

With the wrapper landed (4.8.1) JitPack finally reached the Kotlin compiler and
surfaced **three latent compile errors** — present since the code was written but
never caught, because the SDK had never once compiled (JitPack died at the missing
`gradlew`, and the monorepo has no Android SDK). Fixed:

- `SendoraCloud.kt` — missing `import org.json.JSONObject` (used at the traits
  size-cap). Added the import.
- `SendoraCloudLinks.kt` — a prewarm *waiter* lambda (`(Result) -> Unit`, a
  non-suspend type invoked via `forEach`) called the suspend `withContext` →
  "Suspension functions can be called only within coroutine body". Now hops to
  Main with a non-suspend `scope.launch(Dispatchers.Main) { … }`.
- `SendoraCloudLiveActivities.kt` — `@SuppressWarnings("MissingPermission")`
  (java.lang, not applicable to a Kotlin expression) → Kotlin `@Suppress(…)`.

**Verified with a REAL build** (local Android SDK, `ANDROID_HOME` set):
`./gradlew :publishToMavenLocal` → BUILD SUCCESSFUL, 27 tasks,
`:compileReleaseKotlin` clean (4 benign warnings), AAR published to mavenLocal.
This is JitPack's exact command. 4.8.1's mirror tag has a JitPack-cached *failed*
build, so **4.8.2 is the first release that actually builds + is consumable** via
`com.github.sendoracloud:sdk-android:4.8.2`. Still carries the s58.266 method
fields. No behaviour change beyond making the code compile.

## 4.8.1 — fix JitPack build (commit the Gradle wrapper + settings)

**Every prior version (≤4.8.0) failed to build on JitPack** with `./gradlew: No
such file or directory` (exit 127): the package had `jitpack.yml`
(`./gradlew :publishToMavenLocal`) + `build.gradle.kts` but was **missing the
Gradle wrapper, `settings.gradle.kts`, and `gradle.properties`** — so JitPack had
no `gradlew` to invoke, and even with one the `com.android.library` plugin had no
version/repository to resolve from. This commits:

- `gradlew` / `gradlew.bat` / `gradle/wrapper/gradle-wrapper.{jar,properties}` —
  the canonical Gradle **8.2** wrapper (jar sha256 `a8451ee…46e4`, from
  gradle/gradle@v8.2.0).
- `settings.gradle.kts` — `pluginManagement` pins **AGP 8.2.2** + **Kotlin
  1.9.22** (google/mavenCentral/gradlePluginPortal) + `dependencyResolutionManagement`.
- `gradle.properties` — `android.useAndroidX=true` (required by the androidx.*
  deps).

Verified locally: `./gradlew projects` → BUILD SUCCESSFUL (wrapper + settings +
AGP + Kotlin all resolve, `build.gradle.kts` evaluates), and
`./gradlew :publishToMavenLocal --dry-run` reaches the AGP task graph and stops
only at "SDK location not found" — the one thing JitPack's build servers supply.
No SDK behaviour change; source-identical to 4.8.0 (which already carries
`AuthUser.signupMethod`/`.lastLoginMethod`). 4.8.0's mirror tag is left as-is
(un-buildable); **4.8.1 is the first buildable release with the method fields.**

## 4.1.0

**Wave 51 — Play Install Referrer.**

`reportInstallIfNeeded` now consults Google Play's `InstallReferrerClient` on first launch and routes the install through the new `/attribution/install-referrer` endpoint when a referrer is available. Server-side deterministic match on `sendora_link_id` / `gclid` / `fbclid` / `ttclid` / `utm_source+utm_campaign` runs **before** fingerprint/IP fallback, surviving Play Store handoff.

**Host app must add the dep** for install-referrer support:

```kotlin
dependencies {
    implementation("com.android.installreferrer:installreferrer:2.2")
}
```

SDK declares the dep `compileOnly`, so apps without it skip the referrer path and fall back to `/attribution/install` (unchanged behaviour).

## 4.0.5

**Device-takeover inline listener** (parity with RN 1.0.5).

New API on `SendoraCloud.auth`:

```kotlin
val unsub = SendoraCloud.auth?.onDeviceTakeover { evt ->
    // evt.retiredAnonUserId — the anon user_id Sendora hard-deleted
    // evt.identifiedUserId  — the identified user_id that took over
    // evt.at                — epoch ms when the SDK observed the event
    // Delete the matching row from your local users mirror so
    // audience queries joining on user_id stop matching the stale
    // anon row.
}

val last = SendoraCloud.auth?.getLastDeviceTakeover()
```

Fires on every identified-signin path when the backend retired an anon
row during the request: `signIn`, `loginSocial` / `signInWithGoogle` /
`signInWithGitHub` / `signInWithApple` / `signInWithMicrosoft` /
`signInWithLinkedIn` / `signInWithFacebook` / `signInWithDiscord`,
`verifyMagicLink`, `verifyEmailOtp`, `challengeMfa`, passkey
authenticate.

Local-only — survives webhook receiver downtime. For server-pipeline
cleanup also subscribe to the `auth.device_takeover` webhook.

See `/docs/device-takeover` on sendoracloud.com for the full
architecture writeup.

## 4.0.4

Device-takeover plumbing: every identified-signin path forwards the
anon refresh token to the backend as `prevAnonRefreshToken` so the
anon `user_id` is retired + push tokens reassigned to the
identified user. Inline listener API added in 4.0.5.

## 4.0.0

**Major bump** to align with backend s58.104 unprefixed alias routes.

- Backend resolves `orgId` from the API key server-side. No SDK-side
  `orgId` parameter exists (and never did on Android) — nothing to change
  in your `SendoraCloud.init(context, apiKey, projectId, options)` call.
- Internal URL construction was already unprefixed
  (`/api/v1/<path>` via `ApiClient`), so this release is API-compatible
  in source.
- Bundled SDK `version` string used in event `context.sdk.version` bumped
  to `4.0.0`.

### Migration

```diff
- implementation("com.github.sendoracloud:sdk-android:3.8.0")
+ implementation("com.github.sendoracloud:sdk-android:4.0.0")
```

No code changes required. All public method signatures (`init`,
`trackEvent`, `identify`, `handleDeepLink`, `auth.*`, `push.*`,
`liveActivities.*`, `geofences.*`, `passkeys.*`, …) are unchanged.

## 3.8.0 and earlier

See git tags at https://github.com/sendoracloud/sdk-android/tags
