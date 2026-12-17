# sdk-android

Published at `github.com/sendoracloud/sdk-android`, consumed via JitPack (`com.github.sendoracloud:sdk-android:<version>`; the current version shown to integrators is `SDK_RELEASES.android` in `packages/shared/src/constants/sdk-releases.ts`). Kotlin 1.9+, minSdk 26.

> ⚠ **ADR-023 frozen contract.** SharedPreferences keys (`auth_*`, `event_queue`, `device_id`, `session_id`, …), the `X-Sendora-SDK-{Name,Version}` headers, and the `schema_version` marker are depended on by installed apps — never rename/remove a key (orphans session/queue on upgrade) or drop the header/marker. Version lives ONLY in `SdkVersion.kt` (must equal `build.gradle.kts`). Additive only; a format change is MAJOR + needs a migration. CI cap: `apps/backend/src/modules/developer-tools/sdk-contract-golden.test.ts`. Law: `docs/decisions/023-sdk-api-compatibility.md`.



## ⚠ Dependency locking — `gradle.lockfile` (s58.346)

`build.gradle.kts` enables `dependencyLocking { lockAllConfigurations() }` and a
committed `gradle.lockfile` pins every resolved transitive version. Reason: it's
the ONLY artifact `osv-scanner` can read to CVE-scan the Android deps (it can't
resolve versions from `build.gradle.kts` alone). First scan (s58.346): 100
packages, **0 issues**.

⚠ **Regenerate on ANY dependency change**, or the build fails against the stale
lock (that failure is the point — it forces a conscious re-lock):

```bash
ANDROID_HOME=~/Library/Android/sdk ./gradlew dependencies --write-locks --no-daemon
```

⚠ **The lockfile is enforced on the JitPack path too** — the mirror sync carries
it (it's at the module root, not under `build/`), so `:publishToMavenLocal` (what
JitPack runs) validates against it. Safe because every direct version is
exact-pinned → deterministic resolution from google()/mavenCentral() under the
committed 8.2 wrapper. Verified both `testDebugUnitTest` and `:publishToMavenLocal`
green with the lock active before it landed. If a dep bump ever makes JitPack
resolve a different transitive, re-lock locally first and commit the new lockfile.

## ⚠ The version lives in TWO files — keep them in lockstep

`build.gradle.kts` (`version = "..."`) **and**
`src/main/kotlin/com/sendoracloud/sdk/internal/SdkVersion.kt` (`SDK_VERSION`).

Bumping only one is silent at compile time and only surfaces at publish, where
`scripts/publish.mjs android` refuses with "version mismatch across source
files". That guard is the only thing standing between a release and an SDK that
announces the OLD version in its `X-Sendora-SDK-Version` header while published
under the new one — which corrupts every version-correlated support question
without ever failing a build. It caught exactly this on the 4.18.0 bump.



## 4.34.0 (published 2026-12-17) — ADR-039 device-bound sessions, the Android half (s58.428)

Law: `docs/decisions/039-device-bound-sessions.md`, plan `docs/plans/device-bound-sessions.md` (§5, §11 nonce, §12 the
iOS shape this ports). Lockstep port of iOS 5.11.0 (`packages/sdk-ios/CLAUDE.md`, same heading). Folded into 4.34.0
with the INV-18 batch below. ⚠ Version NOT bumped yet (BOTH files + `SDK_RELEASES` in the release commit).

**Shape — the auth machine is NOT touched** (same as iOS): three new files in `internal/` and one hook in `ApiClient`.
- **`DeviceKey.kt`** — `DeviceKeyProvider` (`create` / `publicCoordinates` / `sign` / `delete`). `AndroidKeystoreKeys`:
  EC P-256 in `AndroidKeyStore`, `PURPOSE_SIGN`, SHA-256, `setUserAuthenticationRequired(false)` (a refresh runs with
  the screen off), StrongBox first on API 28+ then plain Keystore; NO software fallback in production (no key = unbound).
  The stored `handle` is the Keystore ALIAS. `SoftwareDeviceKeys` (`pkcs8.x509`, tests + live run only). `derToRaw`:
  both the Keystore and the JVM sign DER; a JWS carries r‖s (64 bytes).
- **`DeviceProofs.kt`** — the iOS record, verbatim: ONE secure-tier entry `AuthKeys.DEVICE_BINDING` = `auth_pop`
  (`{v:1, keys:[{jkt, kind, key, at, pending, rt}], nonce}`, max 4). ⚠ In `DEVICE_SECRET_KEYS`, NOT in `SECURE_KEYS` /
  `SLOT_KEYS` (the fixture equality; the machine never clears it — the binding drops a key when its session ends).
  Every dropped / pruned entry also `delete`s its Keystore key (an alias outlives the record that names it otherwise).
  Unreadable (`StorageReadException`) or `!isSecureAvailable` → `Presence.Unknown`, never `Lost`.
- **`DeviceBinding.kt`** — `around(method, path, url, body, headers, send)`: the iOS transport rules, as a function
  `ApiClient.exchange` calls (the HTTP itself is `exchangeOnce`, which now sends `DPoP` and returns `DPoP-Nonce`).
  Sign-in paths incl. `/login/play-games`; link paths only for a Bearer that says `is_anonymous`. Refresh / revoke /
  merge → the session's key (by `cnf.jkt` from `accessTokenHint`, else by `rt`). One retry for `POP_INVALID`
  nonce | clock, token routes only. ⚠ A lost key on refresh → `DEAD_SESSION` (`401 INVALID_REFRESH_TOKEN`,
  `endReason: revoked`, `deviceKeyLost: true`) so the existing dead-session row runs. A synthesized reply is
  re-serialised into the `Exchange`; a real one is returned as received (breaker already recorded).
- `SendoraCloudConfig.deviceBoundSessions` (default `true`, appended last like `guestCloudBackup`);
  `SendoraCloud.init` passes `DeviceBinding(DeviceProofs(store, AndroidKeystoreKeys()))`.
- **Guards.** `DeviceBoundSessionTest` (24): the iOS cases one for one, over the REAL machine (`Rig(client = …)`) and
  the REAL binding, every proof verified as the server verifies it (independent thumbprint, ECDSA over the JWK).
  Harness: `Rig(client)`, `jwt(jkt = …)`. 289 JVM tests (8 live skipped), 0 failed.
- **Live (staging, `auth.pop` = enforce):** `LiveLifecycleTest` + `LiveStagingTest` now run with proofs ON (software
  keys) — all lifecycle steps pass incl. `/merge` of a bound account. `LiveDeviceBoundTest` DB1–DB6 (iOS parity):
  bound at sign-up + nonce · refresh with proof · a copy with no proof → 403, phone unaffected · stale nonce repaired ·
  restored phone (tokens, no key) → signed out, original still works · revoke with proof, then 401.
- **Mutations** (`scratchpad/and-pop-mut.py`, restore in `finally`) — 32/32 red: the iOS P1–P30 set ported, plus P31
  pruned keys left in the Keystore · P32 a dropped key left in the Keystore.
- ⚠ NOT test-covered: `AndroidKeystoreKeys` itself (no Keystore on the JVM — emulator / device only); StrongBox;
  a real backup → restore. Operator device check before the mirror tag.

## 4.34.0 (published 2026-12-17) — INV-18: scheduled refresh only in the foreground, real threshold (s58.421)

Lockstep port of the RN reference (`05fb1439`); plan + validation `docs/plans/sdk-lifecycle-refresh.md` (§2b). ⚠ Version
NOT bumped yet (BOTH files + `SDK_RELEASES` in the release commit).

- **`internal/RefreshSchedule.kt`** — `RefreshSchedule` (verbatim port of the shared `refresh-schedule.ts`):
  `scheduledRefreshDue(ttlMs, remainingMs, foreground)`, threshold `max(ttl/5, min(120 s, ttl/2))` in `Long` division;
  unknown lifetime → 120 s; `accessTokenTtlMs(claims)` = `exp − iat` (both must be JSON numbers). Replaces
  `max(remaining, 5 min) × 0.2 ± 30 s` (only ever true in the last 30–90 s). Same file: `ForegroundState` (starts
  `false`; `set()` returns true on a background → foreground transition).
- **`tickProactive(knownForeground = false)`**: pending-attempt guard → `RetryPendingCommit` → **foreground gate** (the
  `foreground: () -> Boolean` constructor seam, default `true` for the suites; production = `SendoraCloud`'s
  `ForegroundState`) → the s58.415 L2 re-present (an unarmed grace retry for the current token — now foreground-only) →
  limbo gap-fill / repair → the threshold. **`onAppForeground()`** (internal): cron armed → clear the refresh back-off →
  `tickProactive(knownForeground = true)` (the event is the proof, not the flag).
- **Wiring (`SendoraCloud.init`):** the ONE `ProcessLifecycleOwner` observer sets `foregroundState` in `onStart` /
  `onStop`, and `onStart` runs `recoverStorage()` then `onAppForeground()`. ⚠⚠ It is now registered on the MAIN thread
  (`Handler(Looper.getMainLooper()).post` when `init()` runs elsewhere): `LifecycleRegistry.addObserver` throws off the
  main thread and the old `runCatching` swallowed it. An observer added to a STARTED process is replayed `onStart`, which
  is how the initial state is learned. ⚠ Needs a Context — NOT JVM-tested (the two calls it makes are).
- **`CoroutineRefreshCron` lost its reflection.** It added its own observer by reflection from `arm()` "so the SDK does
  not hard-require androidx.lifecycle" — but `lifecycle-process` IS an `implementation` dependency, and `arm()` runs on
  the thread that committed the install: off the main thread `addObserver` threw and the catch-all read it as "library
  missing", so the foreground tick silently did not exist for a session installed after `init()`.
- ⚠ **NOT gated:** `getAccessToken()` / `forceRefresh` / Bearer verbs, the settle of UNKNOWN, the hydrate marker
  refresh, the scheduled grace retries (same token inside the server's replay window). A process with no Activity is
  never foreground → no scheduled refresh there; on-demand still works.
- **Guards:** `LifecycleRefreshTest` (12): fixture replay (constants + 23 rows), lifetime, T1 background ticks send
  nothing, T2 grace retry in background, T3 foreground transition (threshold, event-not-flag, signed out), T4/T5
  thresholds, T7 unresolved → same token at foreground only, T7b back-off cleared, T9 on-demand in background,
  `ForegroundState`. Harness: `Rig.foreground`, `jwt(iat = …)`. 265 JVM tests (8 live skipped).
- **Mutations** (`scratchpad/android-lifecycle-mut.py`, backups `and-lc-bak__*`, restored in `finally`, md5 checked; a
  non-compiling mutant is INVALID) — 15/15 red: A1 no gate 2 · A2 last-minute threshold 6 · A3 floor uncapped 2 · A4
  lifetime from remaining 5 · A5 foreground does not run the pass 4 · A6 foreground always refreshes 1 · A7 refresh
  refused in background 4 · A8 grace retries gated 1 · A9 unresolved never 1 · A10 unresolved in background 1 · A11
  divisor drift 3 · A12 back-off kept 1 · A13 flag instead of the event 2 · A14 `ForegroundState` starts true 1 · A15
  lifetime without `iat` 2 (first form did not compile — re-expressed).
  Equivalent, not counted: the `cron.isArmed` guard in `onAppForeground()` (the tick returns on an empty slot anyway).

## Unreleased — token durability, ADR-033 rev 3 §3.8 (s58.415) — version 4.33.0, NOT yet published

Lockstep with the RN reference (`d4009948`, RN CLAUDE.md same heading). Audit: `docs/audit/AUDIT-s58.415-sdk-auth-tokens.md`
+ `docs/audit/sdk-auth-s58.415/android.md` (HIGH-1/2, MED-9); spec + FS1–FS6: `docs/audit/sdk-auth-s58.415/faulty-storage-scenarios.md`.

- **Storage seam (`AuthStore`)** gained `secureRead` / `secureReadLong` (CHECKED: a value that exists but cannot be read
  — `SecurityException("Could not decrypt value")`, a busy Keystore — throws `StorageReadException`; NEVER deletes) and
  `secureCommit(entries)` / `plainCommit` (ONE editor, `commit()`, returns whether it landed). Every auth record write
  (the five slot keys, a held slot, a quarantine slot, clears, the marker) goes through them; `apply()` is no longer on
  the session path. ⚠ The audit's MED-9 sketch (catch → delete key) was NOT applied — it turns the crash into token
  loss. The 4.29.0 whole-file recovery stays open-time only (`SecureStoreRecoveryTest` pins that a per-value failure
  never reaches it). The unchecked readers (`secureGet`, `cachedUserId`, `deviceId`) no longer crash `init` on a
  decrypt failure and never overwrite (`deviceId` serves an ephemeral id).
- **INV-16 marker** `auth_refresh_inflight` (plain, `{v:1,sid,startedAt}`, no token) committed BEFORE every current-session
  `/token/refresh` (a marker that does not land ABORTS the refresh), removed only after the rotated pair's commit
  returned true. A false commit = PENDING COMMIT (session keeps working, `RetryPendingCommit` re-writes it on the next
  tick and before any identity verb — never a re-rotation). Hydrate with the marker schedules an immediate refresh.
- **Grace retries** — `null` from the transport (ApiClient's `withTimeoutOrNull(10_000)` discarding a late answer, a
  dropped connection, an unreadable 2xx) is OUTCOME UNKNOWN: marker kept, SAME token retried at 2/5/15/35 s from the
  first attempt (deadline 50 s; transient 429/5xx too, the server's wait wins). Constructor seams `sleep` / `schedule`
  (production: `delay` / `scope.launch`); the suites run them on a fake clock (`FakeScheduler`).
- **INV-17** — any slot key whose read errors → `status()` UNKNOWN, `Initial.storageUnavailable` (a BODY property —
  the 4.26.0 data-class constructor / `copy` are unchanged), nothing written or removed, no cron; session verbs re-read
  every 1 s and fail `STORAGE_UNAVAILABLE` (`Unknown`, kind NETWORK, retryable) after 10 s. Re-read on
  `ACTION_USER_UNLOCKED` (receiver registered in `SendoraCloud.init`) and on foreground (`ProcessLifecycleOwner`
  onStart) via `recoverStorage()` — ⚠ that wiring needs a Context, not JVM-tested. Unreadable / unparseable held and
  quarantine slots are RESERVED (`HeldSlot.unreadable`; count toward T, never free, never released).
- **Quarantine (decision D)** — `reuse` on the CURRENT guest writes `auth_quarantine_<0..2>` and CONFIRMS it, then clears:
  `GuestQuarantined(userId, "reuse")` → `SignedOut(SESSION_EXPIRED, endReason = "reuse")`. Not in T, never auto-restored,
  never refreshed in the background; oldest overwritten, reserved never. A write that does not confirm clears NOTHING.
  `getQuarantinedGuests()`, `recoverQuarantinedGuest(id)` (OK → restore; dead → released + `held_guest_gone`; reuse → kept
  + `QUARANTINE_UNRECOVERABLE`, kind SERVER, retryable), `discardQuarantinedGuest(id)`; `resetSession(includeHeldGuests)`
  releases them. Identified + `reuse` still clears (FS6 boundary).
- ~~**Guest `signOut()` (decision J.1)** HOLDS the guest~~ — **replaced by decision C (step-2, below)**: a guest's plain
  `signOut()` drops its token like an account's. Kept: the overload `signOut(discardGuest: Boolean)` (`POST
  /guest/discard`, then clear; a refused discard clears + revokes, then throws). The 4.26.0 `signOut()` keeps its JVM
  signature (`Any` return, unchanged).
- **Release by occupant (N4)** — `AuthTx.Release` / `QuarantineRelease` name the `userId`; another occupant → dropped.

**Decided differently from RN (and why).** (1) No plaintext fallback: the secure tier stays fail-closed, so a failed
secure write is a pending commit + marker, never a plaintext copy. (2) A hold that does not CONFIRM aborts: a sign-in
that must hold the current guest fails `STORAGE_UNAVAILABLE` (new `CommitOutcome.StorageFailed`, the minted session
revoked) — RN adopted the same in step-2 (T4). ~~(3) `signOut()` while unreadable throws~~ / ~~(4) the sign-out hold's
quarantine fallback~~ — superseded by step-2 T9 / decision C. (5) ~~`ApiClient` untouched~~ — refresh is exempt from the
breaker (below) and, since step-2, has its own back-off (M7).

**Guards.** `FaultyStorageTest` — every FS PLAIN (FS1 ×3 + control, FS2 ×3 + control: the `apply()` fault is gone, the
corrected spec is a death AFTER the server rotated → inside the grace recovered / past it quarantined; FS3 ×2 + control,
FS4 ×2 + control, FS5 ×2 + 2 controls (timeout variant ~11 s real), FS6 + boundary + control).
`AuthMachineConformanceTest` — 45/45 rows (9 rev-3 drivers + the N4 occupant check: a quarantine discard racing a
`reuse` overwrite, and the held Release through the commit funnel), vocabularies = the fixture's new fields.
`SecureStoreRecoveryTest` +2 (per-value decrypt failure; `secureCommit` reports a failed commit). Pins converted (in-file
notes): conformance `sign_out.local_first`, `refresh_ok.unrouted_drop`, `refresh_dead.current` (reuse) drive an
IDENTIFIED account; `refresh_transient.backoff` / `refresh_ok.current_mismatch_withhold` allow the marker write.
198 JVM tests (8 live skipped), `:compileReleaseKotlin` + `:publishToMavenLocal` green.
Mutations (`scratchpad/android-durability-mut.py`, backups `android-dur-bak__*`, restored + `cmp` after each; a timeout
counts RED, a non-compiling mutant INVALID), red / 198: D1 no marker before refresh 8 · D2 marker removed before the
write confirmed 4 · D3 re-rotate to repair a failed write 2 · D4 `apply()` instead of `commit()` for the session record 5
· D5 decrypt failure read as absent 3 · D6 decrypt failure deleted (MED-9 sketch) 4 · D7 `reuse` on a guest clears (no
quarantine) 4 · D8 quarantined guest auto-restored 1 · D9a held release without occupant check 1 · D9b quarantine release
without occupant check 1 · D10 guest signOut revokes the held token 1 · D11 guest hold `autoRestore = true` 1 · D12 no
grace retry 3 · D13 timed-out refresh treated as a failure (marker dropped, no retry) 3 · D14 unreadable held slot read
as free 2 · D15 mint skips the STORAGE_UNAVAILABLE wait 3 · D16 quarantine counted in T 1 (GREEN on the first run — the
not-in-T check minted from SIGNED_OUT, which never consults T; strengthened to a `forceNew` over a guest) · D17 hydrate
ignores the marker 5. **18 / 18 red.**

- **Refresh exempt from the breaker (coordinator follow-up):** `ApiClient.post` skips the local breaker gate for
  `/auth-service/token/refresh` (§3.8: an unrelated `/events` 5xx held the client and could skip a grace retry → `reuse`;
  iOS already exempts it). Its answers still feed the breaker. Guard `ApiClientRetryTest` "a token refresh is exempt from
  the breaker"; mutation (gate restored for refresh) → 1 red.

### Step-2 review fixes (s58.415, lockstep RN `cebf4bf4`) — version 4.33.0, NOT yet published

Fix list + operator decision C: `docs/audit/sdk-auth-s58.415/TRIAGE-step2.md`; Android findings:
`review-internal-android.md` (H1, H2, M1–M7), `review-internal-parity.md` (F10, F13, F14), Gemini (MED-8/9, LOW-2, LOW-4).

- **Decision C (replaces J.1).** A guest's plain `signOut()` drops its token like an account's: local clear +
  fire-and-forget `/token/revoke`, ONLY `SignedOut(USER)`, never held (`resetSession` the same — parity F15 is moot).
  `AuthTx.Clear.holdGuest`, the hold-on-sign-out and its quarantine fallback are GONE. `signOut(discardGuest = true)` is
  unchanged. **The plain `signOut()` never throws** (M6: J.1's `STORAGE_UNAVAILABLE` / `HELD_GUEST_LIMIT` crashed 4.32
  call sites; and J.1 bricked `ensureSession()` after the 5th guest sign-out) — its own catch-all logs and returns.
- **T1** a refresh attempt that is not itself a scheduled grace retry starts a NEW grace schedule (`refreshAccessToken(…,
  graceAttempt)`); H2's "first failure > 35 s old ⇒ no retry ⇒ `reuse`" is closed.
- **T2 / M2** an EncryptedSharedPreferences per-value decrypt failure is DETERMINISTIC (in-memory keyset, no Keystore call
  per value). A slot key whose read fails for the whole 10 s window while the user is unlocked (`deviceUnlocked` seam =
  `UserManager.isUserUnlocked`, wired in `SendoraCloud.init`) is given up: `permanentlyUnreadable`, hydrate reads it as
  absent, nothing is deleted (`clearSlotKeys` / `ClearStaleBlob` skip it; only a new value — `writeSlot` — replaces it). A
  permanently unreadable frozen refresh key does not make a coherent `auth_session` a "leftover" (it is the session). A
  locked device keeps the old hold → `STORAGE_UNAVAILABLE`. ⚠ The bytes stay, so each cold start re-detects them (one 10 s
  wait on the first verb) until a new session is written.
- **T4 / H1** the hold was already confirmed before the install; now `StorageFailed` / `CasDropped` / `ProjectMismatch`
  NEVER revoke on `InstallReason.RESTORE` (`revokeUnlessRestoring`) — a held or quarantined guest being restored keeps its
  rotated token in its slot. An unconfirmed hold is also removed from the prefs mirror.
- **T5 / M5** `commitIdentity`: before a hold, a guest whose refresh outcome is unknown (`graceRetry.sent` = its token)
  gets ONE refresh (`graceAttempt = true`), so the held slot carries the live successor.
- **T6** `reuse` with no readable quarantine slot (or an unconfirmed quarantine write, or no derivable userId) KEEPS the
  session and backs off 30 s; a failed quarantine write rolls memory + the prefs mirror back to the previous occupant (F12).
- **T7** restore / recover release their slot only when the install landed (`!pendingCommit`); else the slot is kept and
  hydrate's INV-9 dedupe drops it later.
- **T8 / M4** `RotateHeld` / `QuarantineTokens` / a `Rotate` routed to a held slot return `SlotWrite.{OK, PENDING, CAS}`:
  PENDING = in memory, re-written by `RetryPendingCommit` (tick + every identity verb), never re-rotated; a held restore
  stops `RestoreFailed` (retryable), a quarantine recovery `STORAGE_UNAVAILABLE`.
- **T9** `signOut()` while `storageUnavailable` (after one re-read) deletes nothing and returns; `deferredSignOut` runs it
  (scheduled, never inline — `recoverStorage` can run under `mutex`) on recovery or permanent acceptance, with no
  `SignedIn` for the recovered session first. ⚠ Android choice: `signOut(discardGuest = true)` while unreadable THROWS
  `STORAGE_UNAVAILABLE` (an erasure is never deferred silently; RN defers it as a plain sign-out).
- **T10 / F14** guest-ness in UNKNOWN = the limbo user, else the access token's `is_anonymous` (`limboIsGuest`); the
  quarantine record takes userId / sid / project from the claims when there is no user.
- **T12** a pending commit blocks the next rotation (re-written first; still unconfirmed → no `/token/refresh`).
- **T14** `AuthTx.Release(heldAt)` / `QuarantineRelease(quarantinedAt)` — the occupant is userId AND timestamp.
- **T16** (M1) every public verb runs `withContext(io)` (constructor seam `io`, production `Dispatchers.IO`) — the guards,
  `awaitSettledIfUnknown`, the passkey install — so the synchronous `commit()` writes never run on Main; the refresh marker
  moved to its OWN plain file `sendora_sdk_auth_marker` (`Storage.markerPrefs`, ADR-023-additive; excluded in both
  backup-rule files + README) so a marker write no longer rewrites the ≤1000-event queue. ⚠ NOT moved: the constructor's
  hydrate (status() is synchronous by contract; its writes are one-shot repairs — write-forward, leftover / stale-blob
  drop, a stale marker clear). (M3) passkey sign-in: `storageGate = awaitSettledIfUnknown` before the system sheet, and
  the install refuses (and revokes the minted session) over an unreadable store; a typed install refusal is returned,
  not thrown. (LOW-2 / F13) recover AND held restore fall back to the token's claims when the answer has no `user`.
- **T17 / F10** `HeldGuestGone.code` = `HELD_GUEST_GONE` (was lowercase).
- **M7** the refresh keeps its own back-off now that it is exempt from the breaker: 1, 2, 4 … 30 s (never shorter than the
  server's wait) after a transient failure / lost answer; an app-triggered refresh inside it sends nothing. The scheduled
  grace retries (and the T5 settle) are exempt.
- Not applicable: T3 / T11 / T13 (RN; `ApiClient.withTimeoutOrNull(10_000)` already bounds the whole exchange incl. the
  body), T15 (iOS). Deferred list in the triage (ADR-036 discard, multi-process H3, …) untouched.

**Guards.** `DurabilityReviewTest` (21, mirrors RN `durability-review.test.ts` + the Android-only findings). Conformance:
`sign_out.local_first` drives a guest AND an account (only `signed_out`, revoke, no `/guest/discard`, held slots kept),
`sign_out.guest_holds` removed, new `sign_out.deferred_unreadable` driver, `refresh_ok.unrouted_drop` a guest again,
`hydrate.read_error` = locked hold + unlocked permanent, unspecified pairs 9 → 8. Converted (in-file notes):
`FaultyStorageTest` FS3 (no in-process recovery; locked ×2 + unlocked-permanent), `SecureStoreRecoveryTest` per-value
decrypt test (deterministic), `AuthErrorCoercionTest` CancellationException-first count 2 → 3 (the `signOut()`
catch-all). Harness: `Rig.unlocked` / `FsRig.unlocked`, `Rig(io)`, `RecordingStore.commitThreads`.
221 JVM tests (8 live skipped); `:compileReleaseKotlin` + `:publishToMavenLocal` green; `javap -public` of every class
vs `HEAD`: public methods + data-class constructors unchanged (only `internal` constructors / synthetics differ).
**Mutations** (`scratchpad/android-review-mut.py`, backups `android-rev-bak__*`, restore in `finally` + `cmp`, timeout =
red), red / 221: C1 guest signOut not revoked 2 · M6 signOut catch-all narrowed 2 · T1 schedule per token 1 · T2a no
permanent exit 5 · T2b unlock state ignored 5 · T2c auth_session dropped as leftover 1 · T2d clear removes unreadable
bytes 1 · T4a restore revokes the restored guest 1 · T4b unconfirmed hold left in the mirror 2 · T5 no settle 1 · T6a
clear without a handle 1 · T6b no back-off on keep 1 · T7a/b release before durable 1/1 · T8a pending rotation treated
as landed 1 · T8b pending never re-written 1 · T8c quarantine pending installs 1 · T9a not deferred 2 · T9b deferred
never run 1 · T9c SignedIn before the deferred sign-out 1 · T10a/b guest-ness from the user only 1/1 · T12 1 · T14a/b
1/1 · T16a guardedValue on caller thread 1 · T16b marker in the queue file 1 · T16c/d passkey gate 1/1 · T16e/f no
claims fallback 1/1 · T17 1 · M7a no back-off 2 · M7b grace retries blocked 2. **34 / 34 red.**

### Zero guest-loss batch (s58.415) — version 4.33.0, NOT yet published

Spec: `docs/audit/sdk-auth-s58.415/SPEC-guest-loss-sdk.md` (G1–G8 + the Android items); findings
`guest-loss/audit-android.md`, triage `TRIAGE-guest-loss.md` (operator decision D3 = Block Store in this batch). Shared rows
replayed: `refresh_dead.current_guest_quarantine`, `refresh_dead.current`, `refresh_dead.held_slot`,
`recover_quarantined.as_restore`, `withheld.discard`, `hydrate.project_mismatch` (+ `reset.keeps_held`).

- **G1** a guest's token is dropped ONLY on `endReason == "deleted"`. Current session: any other dead verdict (or none) →
  `AuthTx.Quarantine(sent, endReason)` into a FREE slot (confirmed) → `GuestQuarantined(userId, endReason ?: "unknown")` →
  `SignedOut(SESSION_EXPIRED, endReason)`; no free slot / unconfirmed → kept + 30 s back-off. A full quarantine is never
  overwritten (`freeQuarantineIndex()`, was "oldest readable"). Owner undeterminable (`currentOwnerIdentified()` false
  unless the user or a READABLE `is_anonymous:false` claim says identified) → guest; occupant `unknown:<16 hex sha256>`
  (`internal/AuthRecords.kt unknownOccupant`). Held slot: `AuthTx.QuarantineHeld` (move to a free quarantine slot,
  confirmed, then `Release(DEAD)` by occupant; none free → keep with `autoRestore = false`); both → `RestoreFailed`.
  `AuthMachineSets.RELEASE_HELD_ON_END_REASONS = {"deleted"}`.
- **G2** `refreshBody()` adds `accessTokenHint` (≤ 8192, `ACCESS_TOKEN_HINT_MAX`) on all three refresh call sites;
  `HeldGuest` / `QuarantinedGuest` gained optional `accessToken` + `origin` (additive JSON keys), written at hold /
  quarantine / withheld-move and on every slot rotation (`RotateHeld.newAccess`, `QuarantineTokens.newAccess`).
  `check-sdk-request-bodies`: the three Android refresh bodies read `{refreshToken, accessTokenHint}`. The literal
  `data["tokens"]` read stays INSIDE `refreshAccessToken` (pinned by `sdk-contract-golden.test.ts` — the non-cancellable
  wrapper is `withContext(NonCancellable) { … }` around the body, not a helper; 30/30 green).
- **G3** `AuthMachineConfig.origin` = `apiOrigin(apiBaseUrl)` (scheme + host[:non-default port], lower case; lockstep RN
  `apiOrigin`). `auth_session` gains `origin`; hydrate with a record origin ≠ configured → `AuthSlot.Withheld(…, origin)`,
  `WithheldInfo.reason = "origin_mismatch"` (+ `expectedOrigin` / `actualOrigin` — BODY properties, so the 4.26
  constructor / `copy` / `equals` are unchanged), zero writes, no network, no cron. Slots of another origin: not listed,
  never presented (restore / claim / discard / recover / auto-restore / `deleteAccount(alsoDiscard)`), never released
  (reset), counted (occupy a slot). Absent origin (older record) = matching.
- **G4** `discardWithheld()` / `signOut()` / `resetSession()` while withheld: an ANONYMOUS session → held slot
  (`autoRestore = false`, its project, its origin; confirmed) then a clear with NO revoke; no free slot →
  `HELD_GUEST_LIMIT`, stays withheld; unconfirmed hold → `STORAGE_UNAVAILABLE`, rolled back. Identified → clear + revoke.
  Emits only `signed_out{user}` (the row's emits).
- **G5** dedupe (hydrate + every CONFIRMED install except RESTORE, which releases its own slot with an event; incl. the
  pending-commit retry landing) drops a held / quarantine slot ONLY when its refresh token IS the current one
  (`dropSlotsDuplicatingCurrent`). Lists exclude the current user; slot verbs naming it → `SLOT_IS_CURRENT` (kind CONFIG,
  in `classify`), nothing sent.
- **G6 / R5** mint key via `plainCommit`; unconfirmed → rolled back in memory + `STORAGE_UNAVAILABLE`, `/anonymous` never
  sent. Cleared only when the minted session is durable, else by the pending-commit retry (`mintKeyClearPending`), or with
  a clear.
- **G7** a leftover `auth_session` (token ≠ frozen key) is never installed; a GUEST's (or undeterminable) one that is not
  an older generation of the frozen session's own user (only when a frozen refresh exists) goes to a free quarantine slot
  first, then the record is dropped; no slot → its bytes are kept, also through `ClearStaleBlob(keepSession)`. Identified
  leftovers are dropped as before. ⚠ A later install's `writeSlot` still overwrites a kept record (edge of an edge: full
  quarantine + a downgrade leftover). Installs already confirm durability (`commit()` result → pending commit).
- **G8** structurally already true (`identityAttempt` takes `refreshMutex` at start; `commitIdentity` runs the T5 settle
  and commits under `refreshMutex`); now behaviour-tested.
- **L1 / H8** `internal/SecureStoreOpener.kt` replaces 4.29's `openSecureStoreWithRecovery` (which DELETED an unreadable
  store). Live store `sendora_sdk_secure_v2` sealed by `_sendora_sdk_master_key_`; one-time migration copies every entry
  of `sendora_sdk_secure` (default alias), confirmed, then plain flag `secure_store_version = 2`; the 4.x file is never
  written or deleted again (a downgrade still opens it — stale). v2 present without the flag (interrupted migration /
  cleared plain prefs) → v2 wins, the 4.x store is offered once for import. Unreadable content → copy aside
  (`<name>.unreadable-<ts>`, fsync + length check) then evict; a failed copy fails closed (nothing deleted). Raw view with
  bytes but no keyset (H8) → copied aside before EncryptedSharedPreferences generates a keyset over it; an aside copy with
  no keyset is never opened. `recovered()` retries every aside copy each launch under its ORIGINAL name
  (`RedirectedPrefsContext`: EncryptedSharedPreferences binds encrypted key names to the file name, and Tink reads
  through `getApplicationContext()`); the auth machine imports their guests into FREE slots at hydrate
  (`importRecoveredStores`: guest current session → held, auto-restorable; unknown owner → quarantine; identified skipped;
  marked imported only when every guest found a slot). `SendoraCloud.deleteUnreadableSecureStorage()` (additive) is the
  ONLY deleter. ⚠ `ContextSecureFiles` / `RedirectedPrefsContext` need a Context — not JVM-tested; the opener is.
  ⚠ ADR-023: the encrypted tier's FILE moved (`sendora_sdk_secure` → `sendora_sdk_secure_v2`) — a downgrade reads the
  stale 4.x snapshot; decide MAJOR vs minor at release. Backup rules + README list the new file.
- **H9** `!storage.isSecureAvailable` at hydrate = `UNKNOWN{storageUnavailable}`, nothing written, the marker KEPT;
  session verbs fail `SecureStorageUnavailable` at once after one `reopenSecure()` (`AuthStore` seam; `Storage` re-runs
  the opener); `recoverStorage()` re-opens first.
- **L2** `refreshAccessToken`'s body (marker → POST → commit → grace-retry arming) runs in `withContext(NonCancellable)`;
  held refresh (`refreshHeld` → `refreshHeldLocked`) and a quarantine recovery's POST + slot write likewise.
  `tickProactive` refreshes at once when a grace retry for the CURRENT token exists but is not armed.
- **L4** `internal/InitGuard.kt`: `init()` once per process, main process only (`ApplicationInfo.processName` vs
  `Application.getProcessName()` / `/proc/self/cmdline`; unknown = main). ⚠ The wiring needs a Context — the decision is
  JVM-tested, the call site is not. A second `init()` (e.g. an env switcher) is now IGNORED: restart the process.
- **D3 Block Store** — `implementation("com.google.android.gms:play-services-auth-blockstore:16.4.0")` (the latest release
  Gradle resolved from Google Maven via `latest.release` on 2026-10-26 — NOT in the offline cache before, so this one
  dependency was resolved online); `gradle.lockfile` regenerated (adds blockstore; bumps play-services-base 18.3.0 →
  18.5.0, -basement 18.3.0 → 18.4.0, -tasks 18.1.0 → 18.2.0, annotation-experimental 1.0.0 → 1.1.0 on the runtime
  classpaths). No consumer ProGuard rule needed (a hard dependency; GMS ships its own rules). Seam
  `internal/GuestBackup.kt` (`GuestBackupStore`; production `BlockStoreGuestBackup`, 3 s per call, never throws; JVM fake
  `FakeGuestBackup`). Two entries (Block Store: 16 per app, 4 KB each): `com.sendoracloud.sdk.guest.current` (the current
  GUEST: refresh + access token + userId + sid + project + origin) and `…guest.slots` (held + quarantined; access hints
  dropped oldest first to fit 4 KB). Written (`shouldBackupToCloud = true`) after every confirmed install / rotation /
  slot change — coalesced, scheduled, from the settled in-memory state; never from UNKNOWN / WITHHELD / pending commit;
  an identified current session deletes the current entry. ⚠ Nothing is written until the backup has been READ in this
  process when hydrate found no local session (`backupRestorePending`): the first identity verb (`signInAnonymously` /
  `identityAttempt`) reads it (bounded; a failed read never blocks, stays pending) and places every unknown guest in a FREE
  slot — the backed-up current guest as the NEWEST held guest, so `ensureSession()`'s auto-restore brings it back
  (refresh first; a cloned token's `reuse` quarantines it). Explicit `signOut()` / `deleteAccount()` set plain flag
  `auth_backup_clear_pending` until the removal is confirmed (or a new guest replaces the entry); while set, the current
  entry is never restored. ⚠ A REINSTALL after a sign-out whose Block Store delete failed would resurrect that guest (the
  flag lives in app storage). Opt-out `SendoraCloudConfig.guestCloudBackup = false` (additive, defaulted).

**Guards.** `GuestLossTest` (25 at batch A: G1 ×4, G2, G3 ×2, G5 ×2, G6 ×2, G7, G8, L2 ×3 incl. REAL coroutine cancellation of the
caller mid-refresh / mid-restore / mid-recovery, H9, L1, L4, D3 ×6). `SecureStoreRecoveryTest` rewritten against the
opener (`FakeSecureFiles`): migration, interrupted migration, unreadable → aside → retried → imported → explicit delete,
failed copy fails closed, 4.x unreadable kept, H8, H9 re-open. Conformance drivers converted (in-file notes):
`refresh_dead.current` (non-deleted verdicts drive an identified account; guest = `deleted` + hint), `sign_in.cas_mismatch`
(`deleted`), `refresh_dead.held_slot` (move to quarantine; full → `autoRestore = false`), `current_guest_quarantine` (full
never overwritten, every verdict, unknown occupant, identified boundary), `withheld.discard` (anonymous → held, no revoke;
limit; unconfirmed; identified unchanged), `reset.keeps_held`, `hydrate.project_mismatch` (+ origin variant),
`recover_quarantined.as_restore` (+ hint, other origin, SLOT_IS_CURRENT), the release-set behaviour test (asserts the
TOKEN stays on the device), `n4OccupantCheck` (quarantine takes a free slot; occupant check via the funnel).
`AuthMachineBehaviourTest` dedupe converted (same token only). `DurabilityReviewTest` T14: `QuarantineRelease` has 6 params.
251 JVM tests (8 live skipped), 0 failed; `:publishToMavenLocal` green.
**Mutations** (`scratchpad/and-gl-mut.py`, backups `and-gl-bak__*` / `and-glc-bak__*` for Batch C, restore in `finally` +
`cmp`, a timeout = red, a non-compiling mutant INVALID → re-expressed), final run on the Batch-C code, red-test counts:
G1a guest dropped on any verdict but reuse 4 · G1b undeterminable owner treated as identified 3 · G1c full quarantine
overwrites the oldest 5 · G1d held slot released on any dead verdict 4 · G1e kept held slot stays autoRestore 2 · G1f
release set widened 4 · G1g unknown occupant not quarantined TIMEOUT (the gap-fill waits forever on a kept limbo) · G2a–f
no hint current 1 / held 3 / quarantine 1, hold without access 1, rotation keeps old access 1, length bound 1 · G3a hydrate
ignores origin 2 · G3b every origin matches 4 · G3c record not stamped 2 · G4a withheld guest revoked 2 · G4b withheld hold
auto-restorable 2 · G5a dedupe by userId 2 · G5b lists include current 2 · G5c held verbs accept current 1 · G5d quarantine
verbs accept current 2 · G5e no coherence on a landing pending commit 1 · G6a mint key unconfirmed 1 · G6b never cleared
when durable 3 · G6c dropped when not durable 1 · G7a leftover deleted 1 · G7b stale-blob removes a kept record 1 · G8
commit without awaiting refresh (lock + T5 settle) 1 · L2a/b/c current / held / quarantine refresh cancellable 1/1/1 · L2d
tick ignores an unarmed retry 1 · H9 failed open read as signed out 1 · L1a aside without copy 4 · L1b default alias 1 ·
L1c aside never retried 2 · L1d migration skipped 2 · L1e recovered guests never imported 1 · H8 keyset-less not copied 1 ·
L4a second init accepted 1 · L4b secondary process accepted 1 · D3a no backup after install 1 · D3b backup never read
before the mint 6 · D3c unread backup overwritten 1 · D3d signed-out guest resurrected 1 · D3e identified backed up 2 · D3f
4 KB ignored 1 · D3g sign-out does not mark removal 1. **49 / 49 red.** ⚠ A first run was contaminated mid-way (the shared
golden changed under it: baseline +1 red) and was re-run whole on the final code.

### Zero guest-loss Batch C (s58.415, Codex review) — version 4.33.0, NOT yet published

Spec: `SPEC-guest-loss-sdk.md` "## Batch C"; findings `review-codex-guest-loss.md` (#1 named `SendoraCloudAuth.kt` held /
quarantine refresh). Shared rows changed (golden regenerated mid-batch, commit `e928129f`): `GuestReleasedReason` gains
`quarantined`; `refresh_dead.held_slot` emits `guest_released{quarantined}` then `guest_quarantined`; `withheld.discard`
emits `guest_held` before `signed_out`.

- **C1 (Codex #1)** `refreshHeld` and `recoverQuarantinedGuest` first re-write and CONFIRM the slot's PENDING rotation
  (`pendingHeldWrites` / `pendingQuarantineWrites`); still undurable → `STORAGE_UNAVAILABLE`, NO `/token/refresh`. (The
  `identityAttempt` entry retry already ran but continued on failure — the second restore re-rotated an undurable R2.)
- **C2 (Codex #3 — verified on Android: T2 let a mint overwrite given-up keys)** `overwriteGuard` = the keys T2 gave up
  while NO readable session came of it. `guardGivenUpKeys()` in `awaitSettledIfUnknownOnIo` (every session-installing
  verb) re-reads them: still failing → `STORAGE_UNAVAILABLE`, nothing sent; readable → re-hydrate (the stored guest is the
  session). `commit(Install)` refuses too (defence in depth: revoke a minted pair, `CasDropped` after a heal). Only an
  explicit `signOut()` (incl. the T9 deferred one) authorises replacing them. A coherent `auth_session` that became the
  session clears the guard (the unreadable keys are its own copies). Converted pins (in-file notes): `FaultyStorageTest`
  FS3 unlocked, conformance `hydrate.read_error` permanent case, `DurabilityReviewTest` T2 locked/unlocked + T9.
- **C3 (Codex #4 / #7)** a MINT whose session write does not confirm is DROPPED: prefs mirror rolled back to the previous
  record (or the slot keys cleared in memory), a hold made for it undone, nothing revoked, mint key KEPT, the call fails
  `STORAGE_UNAVAILABLE`; the retry replays the same guest (B10). Other installs keep the G7 pending commit. (G6's
  `mintKeyClearPending` now serves only a clear.)
- **C5** `GuestReleasedReason.QUARANTINED` (additive enum value — ⚠ an exhaustive `when` over the enum stops compiling;
  the types doc says later values land in a MAJOR: decide at release); held→quarantine emits `GuestReleased(QUARANTINED,
  endReason)` then `GuestQuarantined`; the withheld move emits `GuestHeld` before `SignedOut(USER)`.
- C4 is RN-only. Codex #6 (two installations on one token chain) is a documented ADR limit.

**Guards.** `GuestLossTest` +2 (C1 restore + recover under a refused slot write → exactly ONE `/token/refresh`; C2 Codex
probe: 10 s outage → refused, 0 `/anonymous`, heal → guest A; explicit sign-out authorises) and the G6 test converted to C3
(drop + keep key + replay + forceNew hold undone). Conformance drivers: `withheld.discard` (emits from the golden),
`refresh_dead.held_slot` (quarantined then guest_quarantined). 253 JVM tests (8 live skipped), 0 failed.
**Mutations** (same script, backups `and-glc-bak__*`): C1a held / C1b quarantine slot re-presented while undurable 1/1 ·
C2a no re-read before a verb 5 · C2c sign-out does not authorise 2 · C2d never re-hydrated when readable 2 · C3a undurable
mint installed + returned 1 · C3b hold not undone 1 · C3c mirror not rolled back 1 · C5a old event order 2 · C5b reported as
`dead` 2 · C5c no `guest_held` 1. **11 / 12 red.** GREEN, equivalent: C2b (the install-time guard) — every public
session-installing verb passes `awaitSettledIfUnknown` (passkeys via `storageGate`) where C2a's re-read refuses first; the
install guard is defence in depth for a future verb that skips it. Combined A + C: **60 / 61 red** (`scratchpad/and-gl-mut.log`).

## Unreleased — TicketHistory asks (s58.406) — version 4.33.0, NOT yet published

`SendoraCloudSupport.kt`: (1) `listMyTickets(widgetId, statuses, activeOnly, limit)` — NEW overload (defaults);
`listMyTickets(widgetId)` kept (JVM signature unchanged) and forwards; Kotlin picks it for a bare call (fewest
unspecified defaults). `myTicketsQuery` validates BEFORE the token lookup → `INVALID_ARGUMENT` (status 0), no request;
query `?statuses=a,b&activeOnly=true&limit=N`, none → no `?`.
(1b) CURSOR PAGING (backend moved to `{data, pagination:{limit, nextCursor}}`, never more than `limit` rows; the old
"newest N plus active/unread extras" is gone): `listMyTicketsPage(widgetId, cursor, limit, statuses, activeOnly):
SendoraMyTicketPage(tickets, nextCursor)` (data class); the filtered `listMyTickets` overload =
`listMyTicketsPage(cursor = null).tickets` (first page; its JVM signature is unchanged). `myTicketsQuery(…, cursor)`
refuses an empty cursor (`INVALID_ARGUMENT`, before the token lookup) and appends `&cursor=` LAST via `URLEncoder`
(`+`→`%20`, so `~` goes as `%7E` — iOS sends it raw; both decode the same). `nextCursor` read from the envelope
(`AuthTransport.get` returns the whole map) at `pagination.nextCursor`; absent / null / "" → null (older server = one
page). Tests use `myTicketsPath` — never a literal `/widgets/<id>/my-tickets` (the backend golden test scans `src/`). (2) `SendoraSupportException.activeTicketId`
(`var … private set`) + a secondary 4-arg constructor; the 3-arg primary constructor untouched (binary-compatible);
`data()` reads `error.details.ticketId` only for `ACTIVE_TICKET_EXISTS`. (3) `presentTicketHistory` (its `limit` = page size of the hosted list, which pages with "Load more") NEW overload
`(activity, widgetId, theme, accent, readOnlyFinished, ticketId, statuses, activeOnly, limit, onResult)`; the 4.27.0
one is unchanged and forwards. ⚠⚠ `readOnlyFinished` (a `Boolean`) MUST stay the first new parameter: with `ticketId:
String?` there, the 4.27.0 positional call `presentTicketHistory(a, id, theme, accent, null)` was an overload
ambiguity (`null` fits both `onResult` and `String?`) — caught by the compile-only
`preExistingCallShapesStillCompile` in the test file. URL from the pure `ticketHistoryUrl(...)` (replaces
`Uri.buildUpon`, which the JVM suite cannot run; `URLEncoder` as `contactUrl`): lenient — UUID `ticketId` only, unknown
statuses dropped, `activeOnly` wins, `limit` 1..50, flags `=1`, token `#access=`.
Guard `SupportTicketFiltersTest` (12: +4 paging, + the compile-only call shapes). 168 JVM tests (8 live skipped);
`:compileReleaseKotlin` green. Mutations (`scratchpad/mutate406.py`, backups `s406_android_M<n>_bak_*`, restored
byte-identical), each 1 red test / 164: limit unchecked · statuses+activeOnly · 409 ticketId dropped · hosted ticketId
not UUID-checked · list query not sent · unknown status accepted. Paging (`scratchpad/mutate406p.py`, backups
`s406p_android_M<n>_bak_*`, restored byte-identical), red / 168: cursor sent unencoded 2 tests · empty cursor let
through 1 · `pagination.nextCursor` not read 1.
⚠ `scripts/check-sdk-snippets.mjs` does NOT resolve Kotlin `SendoraCloud.support.*` calls at all (pre-existing): its
class regex takes the first `{` of the constructor's lambda default as the class body, so `SendoraCloudSupport` is
never indexed and every Android support snippet passes unchecked (a misspelled method passes; the Swift ones do get
checked).

## 4.32.0 (s58.405-k) — published — keep a held guest's support tickets on discard

New overload `discardHeldGuest(id, keepSupportTickets = true)` (no default on the flag, so existing calls stay unambiguous; the old verb forwards with false →
byte-identical request). On: withheld gate → not identified → `KEEP_TICKETS_REQUIRES_IDENTIFIED` (config, nothing sent) →
the account's access token via `getAccessToken()` under `mutex` (refresh uses `refreshMutex`) → body
`keepSupportTickets: true` + `Authorization: Bearer`. Slot rules unchanged (2xx / 404 release). Guard `KeepTicketsDiscardTest` (7) + `WireSchemaContractTest` (body = `authGuestDiscardSchema` keys); mutations
(no Bearer; no identified check) → red.

## 4.31.0 (s58.405-j) — published — `account_locked` is retryable only with a wait

`retryable` for `account_locked` = `retryAfterSeconds` present. The server's per-network and 20/hour waits send one;
the 100-failure hard stop sends none and does not lift with time (reset the password / sign in another way). Every
other kind unchanged. Guard `KnownDeviceAndEdgeTest` "ACCOUNT_LOCKED is retryable only with a wait" (real `signIn` over the harness). `SendoraCloudAuthErrorKind.ACCOUNT_LOCKED.retryable` stays true (kind level, documented); the ERROR's `retryable` decides. `PasskeyError` never carries `ACCOUNT_LOCKED`; mutation (always true for `account_locked`) → 1 red.

## 4.30.0 (s58.405) — published

`Storage.saveEventQueue` keeps `userId` / `properties.traits` (same drop as iOS) and strips `identityToken` (trackEvent stamps it at enqueue — it WAS written to plain prefs); `validateProperties` counts UTF-8 bytes (it counted chars; a behaviour change for 32 KB+ multi-byte properties); key error says 19+ chars. Guards `PersistedQueueIdentityTest` (3) + `ValidatorBytesTest` (3; ⚠ JVM org.json escapes U+2000–20FF like "€" as `\u20ac`, Android does not — byte tests use "中"); 147 JVM tests (8 live skipped).

## 4.29.0 — server consent + feature flags, identify()'s identityToken (s58.404)

**What.** `SendoraCloudServerApis.kt`: `withInputIdentityToken` (pure port of RN `withInputIdentityToken`, RN ≥ 1.43.0),
`callServer` (2xx → `data`; refusal → `SendoraCloudApiException(operation, status, code)`; null answer → status 0
`NETWORK`; no transport → `NOT_CONFIGURED` — never a silent null), typed results `ConsentRecordResult` /
`DeletionRequestResult` / `FlagValue`, and `SendoraCloudFlags` (`SendoraCloud.flags`). `SendoraCloudConsent` gained
`record` / `requestDeletion`; the local `grant()` / `revoke()` / `isGranted` gate is byte-for-byte the old behaviour.
Seams (`transportProvider`, `userIdProvider`, `proofProvider`) default to the singleton, so the JVM suite drives them.
**Token rule:** explicit argument wins; else identify()'s token only when the call's userId equals the userId identify()
was given WITH that token (`identityTokenUserId` — not `currentUserId`, which a sign-in also rewrites), within the route's
limit (flags ≤ 128, consent ≤ 256 — the zod `.max`). Flags' userId defaults to the identified user (`currentUserId`);
consent's does NOT (RN parity: a consent call names its user or no one). In memory only; cleared by `reset()`, the
auth wipe and an `identify()` without a token. Bodies are built key-by-key, never a null value.
**Response shapes (read from the routes):** `/feature-flags/evaluate` → `{ key, value, ruleMatched }`;
`/feature-flags/evaluate-all` → an ARRAY of those (keyed here by `key`; a map is tolerated). ⚠ RN's TypeScript types
declare `{ value, variant, reason }` and a Record — neither field exists on the wire today; Android reads `ruleMatched`
into `reason` and leaves `variant` null rather than invent it.
**Guards.** `ServerApisTest` (8 — the rule through the REAL `identify()` / `reset()` with `isConfigured` set by
reflection, no-null bodies, decoding, typed errors), `WireSchemaContractTest` +3 (bodies vs `recordConsentSchema`,
`createDeletionRequestSchema`, `evaluateFlagSchema`, `evaluateAllFlagsSchema` read from `packages/shared/src/types`).
Live **T8** (`LiveStagingTest.s8_…`): all four calls 2xx on staging; token present for the identified user's record +
evaluate, absent for another user's deletion request + evaluateAll (a well-formed unprovable HMAC: the server answers
2xx, unverified). Mutations X1–X12, all red (explicit wins 4, any-user 1, no limit 1, reset keeps 1, tokenless identify
keeps 1, null in body 1, no userId default 1, refusal swallowed 1, array not decoded 1, ruleMatched ignored 1, wire key
renamed 2, flag limit 256 1). README section added (snippet gate green).

**4.29.0 consumer-test fixes (s58.404, found on a real emulator — none is visible to a JVM test).** A scratch app
depending on the mavenLocal AAR, run on `Pixel_3a_API_34` against staging, found three pre-existing defects:
- **R8.** `compileOnly` installreferrer + play-services-location → AGP 8 R8 "Missing class" ERROR in every minified app
  without them. `consumer-rules.pro`: `-dontwarn` both + `-keepnames` the two probed classes (so `Class.forName`
  survives obfuscation when the app has them). `SendoraCloudGeofences.isLocationAvailable(op)` (probed once) guards
  `refresh` / `stop` / `handleBroadcast` (all threw `NoClassDefFoundError`; `refresh` from a scope with NO exception
  handler → app crash) and the scope got a handler. Proven: the consumer's minified build passes with NO app-side
  `-dontwarn`; geofence calls on-device are no-ops. Guard `GeofenceOptionalDepTest` (the lib is absent from the test
  runtime classpath, like an app without it).
- **Backup restore.** `EncryptedSharedPreferences.create` on a restored `sendora_sdk_secure.xml` throws
  `AEADBadTagException` (cause keystore2 `VERIFICATION_FAILED`) every launch → `securePrefs` null forever → every
  sign-in `SecureStorageUnavailable`, an ephemeral device id per launch. `openSecureStoreWithRecovery` (Storage.kt):
  content failures only (`isUnreadableSecureStore`: `BadPaddingException` / `*InvalidProtocolBufferException` anywhere in
  the cause chain) → `deleteSharedPreferences` + recreate ONCE, logged; anything else / a second failure stays
  fail-closed. ⚠ The master key alias is deliberately NOT deleted — `_androidx_security_master_key_` is the library
  DEFAULT alias, shared with the host app's own encrypted prefs. `Storage` now has an internal primary constructor
  `(prefs, securePrefs)` so the suite drives the real class over `MemoryPrefs`. Emulator: restored copy → recovery
  logged, fresh guest, same user + device id over 2 relaunches. New `res/xml/sendora_data_extraction_rules.xml`
  (Android 12+ ignores `fullBackupContent` for targetSdk 31+ apps); README section rewritten.
- **Foreground process death.** The queue reached disk only on `onStop` / after a flush answer. `EventQueue.add` now
  arms ONE coalesced write `PERSIST_COALESCE_MS` (1 s) later on the queue's IO scope (`schedulePersistLocked`);
  `track()` only launches the add, so it never waits. Emulator: 7 events queued (consent pending), force-stop 1.5 s later
  → "Loaded 7 persisted events" → delivered 201 on relaunch. ⚠ The last ≤ 1 s is still lost by design.
- Guards: `SecureStoreRecoveryTest` (5), `EventQueueTest` +2, `GeofenceOptionalDepTest` (1) — 141 JVM tests (8 live
  skipped). Mutations S1–S5, Q1–Q3, G1, all red (table below). Live suite re-run after: 8/8 PASS.

## 4.28.0 — F67: queue chunks + permanent-4xx drop, Retry-After / cf-mitigated, knownDeviceToken, push Bearer, final link revoke (s58.402)

**Why.** Two shipped queue defects made an offline backlog permanent: `EventQueue` sent the WHOLE queue (≤ 1000) as ONE
`/events/batch` (backend `batchEventsSchema.max(100)`) → a 400 on every flush once > 100 queued; and a permanent 4xx
kept the chunk at the head forever. Plus the backend's F67 contract (every 429/503 carries `Retry-After` + the same
`error.details.retryAfterSeconds`; Cloudflare may answer `cf-mitigated: challenge` with 403/503) and the server halves
of F23 (`knownDeviceToken`), F53 (push binding by Bearer), F34 (link `revokeToken`).

**What.**
- `internal/EventQueue.kt`: chunks of ≤ `MAX_BATCH` (100), oldest first, removal by entry IDENTITY (mid-flight adds and
  overflow trims can no longer shift what a flush removes). `classifyFlush` (pure): cf-mitigated → RETRY (checked
  FIRST, a 403 challenge is never a DROP); 2xx ACCEPTED; 0 RETRY_UNANSWERED; 400/401/403/404/413/422 DROP; everything
  else (408/429/5xx/402/409…) RETRY. RETRY counts one attempt per sent event, dropped at `MAX_ATTEMPTS` (50);
  UNANSWERED (offline) spends NO budget. Backoff = `Backoff.delayMs` (full jitter random(0, min(60 s, 2ⁿ s)), floor
  `Retry-After` capped 1 h, cf ≥ 60 s); no flush starts before it. Handler returns `FlushResult` (`Deferred` for
  consent-pending: no attempt, no backoff). Attempt counts persist under the ADDITIVE plain key `event_queue_attempts`
  (parallel JSON int array — never inside an event, which is sent verbatim); a length mismatch = all zeros.
  Seam: `EventQueueStore` (Storage implements it).
- `internal/ApiClient.kt`: one `exchange()` feeds both response shapes; reads `Retry-After` (seconds or HTTP-date) +
  `cf-mitigated`. Breaker: 503 / cf → failure with the server floor; other 5xx / I/O → failure, full jitter; **429 →
  a hold of min(Retry-After, 60 s), count untouched**; any other 4xx → never trips. Envelope path: cf → `null`
  (offline — so no auth path can read a challenge as a dead credential or wipe a session); a header-only wait is
  stamped into `error.details.retryAfterSeconds`. Rich path: `RichResponse.retryAfterSeconds` / `cfMitigated`
  (code `CF_CHALLENGE`); a breaker refusal reports the time left. Also fixed: a bodiless 4xx (null `errorStream`) threw
  and armed the breaker. Seams: `clock`, `random`, `RichTransport`.
- `knownDeviceToken`: `AuthKeys.KNOWN_DEVICE_TOKENS` (`auth_known_devices`, secure tier, in the NEW
  `DEVICE_SECRET_KEYS`, deliberately NOT `SECURE_KEYS`/`SLOT_KEYS` — the conformance equality stays true and signOut
  keeps it). `{k: sha256(trim+lowercase(ROOT) email), t, at}`, newest 20 (`internal/KnownDeviceTokens.kt`). Saved from
  `/login` + `/mfa/challenge` successes in `performSwitch` (the ONE funnel every password / ADOPT / MFA sign-in uses)
  via `commit(AuthTx.KnownDevice)`; MFA files it under the email that started the challenge (in-memory, ≤ 8). Sent on
  every `/login` body. ⚠ Lifetime (same rule on all four SDKs, review M5): survives `signOut()` AND
  `SendoraCloud.reset()` / `resetSession` (apps reset at logout); ONLY `deleteAccount()` removes an entry — the deleted
  account's (`AuthTx.ForgetKnownDevice(email)`, captured before the Clear). Never logged; tokens > 2048 ignored.
- **Review fixes (adversarial pass).** (H1) chunks are also bounded to `MAX_BATCH_BYTES` = 60 000 serialized UTF-8
  bytes (`/events/batch` 413s a body > 64 KB; one event may carry 32 KB) — size cached per entry, an oversized event
  goes alone. (M1) 400 / 413 / 422 on a MULTI-event chunk → `BISECT`: halve and resend (no removal, attempt or
  backoff); a single event still refused DROPs; after an accepted half the limit doubles back (round 3: a dropped
  culprit no longer resets it — see below). 401 `IDENTITY_UNVERIFIED` → RETRY (`FlushResult.Sent.errorCode`). `trackScreen` refuses names
  > 128. (M2) ⚠⚠ Android's built-in `org.json` writes a null map value as JSON `null` and the schema's `.optional()`
  fields reject it — `projectId: null` failed EVERY batch of an app initialised without one, and the new permanent-4xx
  rule would have dropped them all. The JVM's org.json 20231013 OMITS nulls, so no JSON-level JVM test can see it:
  `buildEventPayload` (pure) writes a key only when non-null, the queue `compactEvent`s every entry (top level + nested
  maps, NOT inside `properties`; also strips `JSONObject.NULL` from a persisted 4.27.0 queue), and the install /
  deferred bodies dropped their `projectId to null`. Tests assert on the MAP. (LOW) `Backoff.serverFloorMs` caps the
  seconds BEFORE `* 1000` (overflow went negative → wait ignored).
- **Per-event identity refusals in a 2xx (backend s58.402).** `data.rejected[i] = {index, reason, code}`:
  rows with `code == "IDENTITY_UNVERIFIED"` (or, with NO code, a `reason` containing "identity", any case) are KEPT,
  spend one attempt and back off, and the pass stops (they sit at the head); every other row is removed with the
  accepted events, by identity (`identityRejectedIndices` + `FlushResult.Sent.identityRejected`, parity RN). A
  whole-chunk `401 IDENTITY_UNVERIFIED` only when identity refused every event; a mixed refusal is `422
  EVENTS_REJECTED` → bisection. ⚠ The `flushEvents` wiring in `SendoraCloud.kt` needs a Context, so it is not JVM-tested.
- **Round 3 (second adversarial review; same rules on all four SDKs).** (1) An edge challenge, a 429 and Cloudflare
  520–527 / 530 are RETRY_UNANSWERED — they back off (server wait / 60 s floor honoured) but spend NO budget. (2) The
  identity token is attached at SEND time by `decorate` = `decorateWithIdentity(event, currentUserId,
  currentIdentityToken)` (only when the event's `userId` IS the identified user; replaces a stale stamp; never stored);
  the decorated size is what the 60 000-byte cap counts. (3) The chunk cap is a queue FIELD: a BISECT halves it and it
  stays halved — across passes and through a dropped lone event — until a SUCCESS doubles it back; one flush makes at
  most `MAX_POSTS_PER_FLUSH` = 20 POSTs, then (if the pass bisected / dropped) waits the normal backoff. (4) Three
  answered 5xx in a row on the SAME multi-event chunk (same head entry, same size) halve the cap; a lone event spends
  its 50 attempts. (5) Every queued event goes to `/events/batch` — `/events` caps a body at 32 KB, so a lone 32–60 KB
  event 413'd and dropped (`flushEvents` is `internal` now so the suite drives it against a real socket).
- `SendoraCloudPush.registerToken`: `Authorization: Bearer <auth.getAccessToken()>` when a session exists; a null /
  throwing provider registers exactly as before (the server treats a bad Bearer as unproven, not an error).
- Links: `LinkCreateResult.revokeToken: String? = null` + the 4.27.0 7-arg secondary constructor (binary-compatible;
  ⚠ `copy()` gained a parameter — a binary caller of the old `copy` would break; acceptable for a result type);
  `toString` redacts it. Kept per shortcode in plain prefs `link_revoke_tokens` (newest 200, `PlainStore` seam).
  New `revoke(shortcode, revokeToken: String?) { Result<LinkRevokeResult(shortcode, final)> }` (explicit token wins,
  else the kept one; forgotten on success; wrong token → 403 UNAUTHORIZED, kept). The 4.27.0
  `revoke(shortcode) { Result<Unit> }` delegates (so it now presents the kept token → FINAL). cf → `NETWORK`.

**Guards (JVM, 62 new; 112 total).** `EventQueueTest` (31), `EventPayloadTest` (4), `ApiClientRetryTest` (9, real `HttpURLConnection` against
`TestHttpResponder`, a raw-socket server — android.jar has no `com.sun.net.httpserver`), `KnownDeviceAndEdgeTest` (8,
incl. a real ApiClient refresh / sign-in against a cf 403 whose body even says `INVALID_REFRESH_TOKEN`),
`PushAndLinksTest` (10).

**LIVE run against STAGING (`LiveStagingTest`, s58.402).** SKIPPED unless `SENDORA_LIVE=1`; key = `SENDORA_PK` from
`.env.e2e.local` (must be `pk_dev_`; `pk_prod_` / `pk_live_` refused; base URL is a constant
`https://api-dev.sendoracloud.com`, never an input; the key/tokens are never printed — evidence lines only). Run:
`set -a; . ./.env.e2e.local; set +a; SENDORA_LIVE=1 ./gradlew testDebugUnitTest --tests '*LiveStagingTest*' --rerun
--no-daemon` (`--rerun`: env is not a task input, a cached pass would replay). Drives `buildEventPayload` → the real
`EventQueue` → the same send `flushEvents` makes; `SendoraCloudAuth` / `SendoraCloudLinks` / `SendoraCloudPush` over the
real `ApiClient`. First run (2026-10-18), all PASS: 250 events → 100/100/50 (≤ 38.6 KB, 201 ×3, count 250, no nulls) and
a raw `projectId:null` → **422** (the M2 proof); 12 × 8 KB → 7 + 5 (57.9 KB / 41.4 KB); one schema-bad event (eventType
200 chars) among 10 good → 422 bisected 11→6→3→1 and dropped, a 70 KB event → 413 alone and dropped, 10 accepted, 9
POSTs in one flush; real 429 (lane exhausted with 224 raw requests) → Retry-After 1 s, the queue waited 1.2 s, 0
attempts spent, delivered on the next POST; guest → signUp → signIn#1 (no kdt sent, staging returned one, stored under
sha256(email), no raw email on disk) → signIn#2 sent it → resetSession kept it → deleteAccount (`purged`) removed it;
push `/push/tokens` 2xx with `Authorization: Bearer`; link mint `lrt_…` kept → revoke body `{revokeToken}` → `final:
true`, forgotten. ⚠ Not live-testable here: the `SendoraCloud.init` wiring itself (needs a Context), Android's own
`org.json` null behaviour (JVM omits nulls — the raw-null request stands in), `cf-mitigated` (staging is nginx, no CF
challenge), 503/52x and MFA.

**T4 (real 429) must be deterministic (s58.403).** The staging ingest lane refills ~3 a second, so one SDK POST could
slip between raw requests and get a 201 — the 4.28.1 release gate failed that way. The harness keeps eight background
threads posting raw (no SDK code) and only then hands the SDK events, re-flushing ≤ 20 times until one of ITS OWN POSTs
is refused 429; a missing backoff timestamp prints "n/a" rather than a negative wait.

**⚠⚠ The B9 publish gate now drives THIS SDK (`LiveLifecycleTest` + `LiveStagingTest`, contract 2 of
`scripts/e2e/live-run-contract.mjs`).** The old marker came from the WEB SDK whatever `--sdk` said — Android 4.26–4.28
"passed" without one line of Kotlin meeting a server. `LiveLifecycleTest` ports `scripts/e2e/auth-lifecycle.mts` step for
step (A1–A7, B1–B5, W1-a/b/c/d/g/g2/e, B8, B9) over the real `SendoraCloudAuth` / `ApiClient`, with a `CookieManager`
installed as the default `CookieHandler` (a phone's jar — s58.360) and `RecordingStore` as the disk (one instance = one
device: the cold start and the withheld hydrate are real). Play Games stands in for Game Center in W1-g (iOS-only);
W1-e's "anonymous_id kept" is not portable (Android's device id lives in the Context-backed `Storage`). Both suites write
`SENDORA_LIVE_RESULT` after every step through `LiveReport` (`LiveSupport.kt`): merged by step id under the same nonce,
so suite order does not matter; `sdkReportedVersion` read by reflection off `SdkVersionKt`; details scrubbed of
emails / JWTs / keys / `kdt1.` / `lrt_`. `LiveEnv` refuses any host but `api-dev.sendoracloud.com` and any
`pk_prod_` / `pk_live_` / `sk_prod_` / `sk_live_` credential. `build.gradle.kts` forwards the `SENDORA_*` env to the test
JVM and marks a live run never up-to-date. Run:
`set -a; . ./.env.e2e.local; set +a; SENDORA_LIVE=1 SENDORA_API=https://api-dev.sendoracloud.com SENDORA_LIVE_NONCE=…
SENDORA_LIVE_RESULT=… ./gradlew testDebugUnitTest --tests '*Live*' --rerun --no-daemon -q`. First full run
(2026-10-19): `judgeLiveRun` ok — 28 / 28 required steps pass, none exempt.
⚠⚠ **It found a real bug on its first run: `claimHeldGuest()` / `merge()` had NEVER worked on Android.** `POST
/auth-service/merge` sent `{ anonRefreshToken, refreshToken }`; `authMergeSchema` is `{ anonymousRefreshToken,
targetRefreshToken }` → 400 VALIDATION_ERROR on every claim. Two unit suites asserted the wrong names (a test that
restates the wire contract only proves the SDK agrees with itself). Fixed; `WireSchemaContractTest` now reads the keys
out of `packages/shared/src/types/auth-service.ts` and compares the SENT body (merge + guest discard). Mutation S1
(revert the names) → 3 red. ⚠ The raw `projectId: null` probe in T1 is evidence only: staging refused it (422) on
10-18 and accepts it (201) on 10-19 — the server was made tolerant; the SDK's own guard is the no-null-in-the-map check.

**Mutation record** (cp backup → mutate → `testDebugUnitTest` → cp restore, `filecmp` byte-identical each time):

| # | mutation | red |
|---|---|---|
| M1 | whole queue as one batch | 9 |
| M2 | permanent 4xx kept (no DROP) | 8 |
| M4 | no attempt cap | 1 |
| M5 | offline spends the budget | 2 |
| M6 | backoff gate ignored | 2 |
| M7 | Retry-After ignored | 9 |
| M8 | server wait uncapped | 2 |
| M9 | no 60 s edge floor | 2 |
| M10 | fixed doubling, not full jitter | 2 |
| M11 | 429 holds nothing | 2 |
| M12 | 429 hold unclamped | 1 |
| M13 | 503 ignores Retry-After | 1 |
| M14 | cf challenge returned as a refusal | 2 |
| M15 | plain 4xx trips the breaker | 2 |
| M16 | null errorStream read (bodiless 4xx) | 1 |
| M17 | header-only Retry-After not stamped | 1 |
| M18 | kdt not sent on /login | 4 |
| M19 | kdt cleared by signOut | 4 |
| M21 | MFA email not remembered | 1 (0 in round 1 — the test fell back to `data.user.email`; strengthened) |
| M22 | email stored in clear | 1 |
| M23 | email not normalised | 1 |
| M24 | kdt map unbounded | 1 |
| M25 | oversized kdt kept | 1 |
| M26 | push without Bearer | 1 |
| M27 | revokeToken not kept | 6 |
| M28 | revoke ignores kept token | 2 |
| M29 | kept token not forgotten | 1 |
| M30 | edge challenge -> UNAUTHORIZED | 1 |
| M31 | revoke-token map unbounded | 1 |
| M32 | 4.27.0 constructor dropped | 1 |
| M33 | final not read | 1 |
| N1 | no byte budget | 4 |
| N2 | no bisection (multi-event 400/413/422 dropped) | 4 |
| N3 | IDENTITY_UNVERIFIED permanent | 1 |
| N4 | no null compaction in the queue | 1 |
| N5 | payload writes null projectId | 1 |
| N6 | reset clears kdt | 1 |
| N7 | deleteAccount keeps kdt | 1 |
| N8 | deleteAccount forgets every account | 1 |
| N9 | Retry-After overflow | 1 |
| N10 | screen names unbounded | 1 |
| P1 | identity-rejected not kept | 2 |
| P2 | code ignored | 1 |
| P3 | no reason fallback | 1 |
| P4 | reason read even with a code | 1 |
| P5 | kept events spend no attempt | 2 |
| P6 | pass continues after kept | 2 |
| R1 | edge challenge spends budget | 2 |
| R2 | 429 spends budget | 1 |
| R3 | Cloudflare 52x/530 spend budget | 1 |
| R4 | cap snaps back after a lone drop | 1 |
| R5 | no POST budget | 1 |
| R6 | no backoff after the budget | 1 |
| R7 | no 5xx bisection | 1 |
| R8 | 5xx halves on the first failure | 3 |
| R9 | no doubling back after success | 3 |
| R10 | token not attached at send | 1 |
| R11 | decorated bytes not counted | 1 |
| R12 | token attached to any user's event | 1 |
| R13 | lone event to /events | 1 |
| S1 | unreadable secure store left null (no recovery) | 2 |
| S2 | recreate without deleting | 2 |
| S3 | recreate more than once | 1 |
| S4 | wipe on any failure (platform errors too) | 1 |
| S5 | cause chain ignored | 1 |
| Q1 | no persist on add | 2 |
| Q2 | persist synchronously inside add | 1 |
| Q3 | no coalescing (a write per add) | 1 |
| G1 | handleBroadcast unguarded without play-services-location | 1 |

**60 / 60 red** — the WHOLE set re-run after round 3 at 112 tests (cp backup under a path-unique name → mutate → suite → restore, byte-identical each). M3 (cf → DROP) is superseded by R1; M20 / N11 by N6 / R9 (the rules they guarded changed). ⚠ Deviations: 429 whole-client hold clamped to 60 s (a per-route 429 — support's per-ticket 600 s —
must not black out events + refresh); offline does not spend the attempt budget; the new revoke overload takes
`revokeToken` without a default (a default would make `revoke(sc) { }` ambiguous with the 4.27.0 overload).
⚠ Not mirror-published; README pin / `SDK_RELEASES` / snippets / golden test are the coordinator's.

## 4.27.0 — Support parity with RN 1.42.0 (s58.376)

`SendoraCloudSupport.kt`: `createTicket` / `listMyTickets` / `getMyTicket` / `replyToMyTicket` (suspend, through
`SendoraCloud.supportTransport()` = the configured `ApiClient`; refusals → `SendoraSupportException`),
`getUnreadCount` now uses that client too (it opened its own `HttpURLConnection` to a HARDCODED production URL —
staging builds polled prod), `deviceContext()` (`SendoraCloud.supportDeviceContext()`: versionName, longVersionCode,
`Build.VERSION.RELEASE`, manufacturer + model, SDK), `sanitizeMetadata` (sorted keys, parity iOS), pure `contactUrl`
(`URLEncoder` = `URLSearchParams`-compatible; token + metadata in the FRAGMENT). Constructor seams
(`transportProvider`, `tokenProvider`, `contextProvider`) keep it unit-testable without Robolectric.
`presentContactWidget` gained `metadata` / `includeDeviceContext` / `attachSession` / `accent` (defaulted, before
`onResult`), `presentTicketHistory` `accent`. Guard `SupportTest.kt` (8); mutations all red.

## 4.26.2 — held-slot refresh identity tripwire (parity RN 1.41.2, s58.360)

Full write-up in the RN CLAUDE.md 1.41.2 section. A held guest's refresh must come back for that guest;
a response for anyone else → `HELD_GUEST_IDENTITY_MISMATCH` before the slot write (claim: no `/merge`;
restore: nothing installed, slot kept). Transport unchanged: `HttpURLConnection` attaches cookies only if the host app installed a default `CookieHandler`. Tests inside `AuthMachineConformanceTest` (claim + restore); tripwire mutation → red; full gate 42/42.

## 4.26.1 — dead session is `SESSION_EXPIRED` again; server detail in `SignedOut.endReason: String? = null` (same shape as `GuestReleased.endReason`; `AuthTx.Clear.endReason`) (RopoLabs, 2026-10-10)

4.26.0 mapped the B11 `endReason` onto `signed_out.reason` (`revoked` / `deleted`). Those are two
OLD situations ("account deleted elsewhere", "sessions revoked") that 4.25.0 reported as
`SESSION_EXPIRED`, so a listener matching `SESSION_EXPIRED` stopped seeing them — RopoLabs' template
(`auth-store.ts:665`) and our own `/docs/auth-errors` example both did. ⚠ **A new union value is
additive only for a NEW situation; re-labelling an existing one is a behaviour change**
(ADR-023), even though it compiles. Fix: `reason` is `SESSION_EXPIRED` for EVERY dead verdict; the
detail is `SignedOut.endReason: String? = null` (same shape as `GuestReleased.endReason`; `AuthTx.Clear.endReason`). The three values stay in the type (never emitted) so 1.41.0-era code compiles.
Shared table row `refresh_dead.current` now emits `signed_out{reason:'session_expired', endReason}`.
Guard `AuthMachineConformanceTest` `refresh_dead.current`; mutations: map revoked/deleted back onto `reason` → 1 red; drop the endReason → 1 red.

## ADR-033 wave 1 (4.26.0) — the auth state machine

Lockstep with RN 1.41.0 / web 3.24.0 / iOS 5.4.0. Spec: `docs/decisions/033-sdk-auth-mechanism.md`
§3.1–3.5, §5 wave 1, §8 defaults. The shared table (`packages/shared/src/auth-machine/`) is THE
spec; this SDK is an interpreter of it.

**Machine.** `SendoraCloudAuth` holds ONE slot (`AuthSlot` = `Empty | Session | Limbo | Withheld`)
→ `status()` = `SIGNED_OUT | ANONYMOUS/IDENTIFIED | UNKNOWN | WITHHELD`. Every write, slot
assignment, cron arm/disarm, emission and parent hook happens in the `commit(AuthTx.*)` arms at
the bottom of the file (INV-1). Identity commits CAS on the `sid` family (`identityKey()`), token
commits on the refresh token SENT (`AuthTx.Rotate.sent`); an unrouted rotation is DROPPED (P16).
`identityAttempt {}` awaits an in-flight refresh at start AND `commitIdentity` at commit.
Session-installing verbs `awaitSettledIfUnknown()` (queued in UNKNOWN, INV-5) and
`rejectIfWithheld()`. Seams: `internal/AuthStore.kt` (`AuthStore` / `AuthTransport` /
`RefreshCron`) — `Storage` / `ApiClient` / `CoroutineRefreshCron` in production, recording doubles
in the JVM suite (`AuthMachineHarness.kt`). This is what finally lets the auth class run
headless — no `Context`.

**Storage (`internal/AuthKeys.kt` is the ONLY file naming a key).** The four frozen keys
(format unchanged) + `auth_session` (dual-write; read-first; write-forward from legacy keys;
`schema_version` → `"2"`) + K=5 fixed held slots `auth_held_0..4` (`{v:1,userId,sid,refreshToken,
tokenAtHold,heldAt,project,autoRestore}`, no access token), all EncryptedSharedPreferences;
`auth_mint_key` (B10, plain tier). ⚠ **Downgrade cycle:** a 4.25.0 signOut/deleteAccount clears
only the frozen keys, so hydrate trusts `auth_session` ONLY when its refresh token equals the
frozen refresh key; anything else is a leftover → `AuthTx.DropLeftoverRecord`, silently. Hence
`writeSlot` writes the frozen keys FIRST and the record LAST (a crash can leave frozen-without-
record, which write-forward repairs, never record-without-frozen). A hydrate of a record the SDK
wrote itself writes NOTHING. ⚠ A held slot's `heldAt` is `max(now, newestHeld + 1)` — strictly
increasing, or two same-millisecond holds tie and "newest" is undefined.

**Guards.** `projectVerdict()` (`internal/ProjectVerdict.kt`, verbatim port, own base64url +
strict UTF-8 decoders): absent claim = UNKNOWN, explicit null = MISMATCH. Judged in
`commit(Install)` BEFORE assignment: hydrate mismatch → WITHHELD with ZERO writes; mint/sign-in
mismatch → `PROJECT_MISMATCH` + fire-and-forget revoke; refresh mismatch → persist the rotated
pair only, `SessionWithheld`; restore → `HeldGuestProjectMismatch` (slot project checked first,
no network). `AuthMachineSets.DEAD_CODES` / `RELEASE_HELD_ON_END_REASONS` are asserted EQUAL to
the fixture's. T = |held| + (current anonymous ? 1 : 0) ≤ K is enforced at MINT
(`totalGuests()`), so a HOLD never displaces.

**Lockstep rulings recorded here.**
- `onAuthStateChanged` emits `Initial(status,user,withheld)` THEN the 4.25.0 `SignedIn(user)`
  replay when a session exists (removing it is an event removal). Pinned by
  `AuthMachineBehaviourTest` "subscribe replays Initial and then the legacy SignedIn".
- **`SendoraCloud.reset()` is NOT an auth call on Android — case (b).** 4.25.0's `reset()` only
  forgot the analytics identity (user id, identity token, device id, session id) and never
  signed out, so 4.26.0 keeps exactly that. `reset(includeHeldGuests)` is accepted for parity
  and has no effect here. The machine's RESET transaction exists as internal
  `resetSession(includeHeldGuests)` (replayed by the conformance row `reset.keeps_held`) and is
  deliberately not wired to the public call.
- Restore emits `SignedIn(RESTORE)` THEN `GuestReleased(RESTORED)` on BOTH paths (explicit
  and the MINT auto-restore) — fixture corrected in packages/shared.
- A gap-fill that recovers an identity (UNKNOWN → session) emits the 4.12.0 `SignedIn` with no
  cause (RN `recover` parity); `UserUpdated(REFRESH)` only when an existing user object changed.

**Also fixed (pre-existing).** `getAccessToken(forceRefresh = true)` was a no-op on a token whose
deadline still claimed life — the re-check under `refreshMutex` handed the same token back; the
proactive anticipation tick had the same defect (it only ever refreshed in the last 30 s, via
the repair path). `refreshAccessToken(staleToken)` now never serves the token the caller
distrusts. UNKNOWN never serves its cached token (the call IS the gap-fill).

**Tests (JVM, `./gradlew testDebugUnitTest`).** `AuthMachineConformanceTest` replays EVERY row of
`auth-transitions.conformance.json` (36, totality both ways — a fixture row with no scenario
fails) + every `projectVerdictCases` entry (19) through the install path it names; the fixture is
found by walking up from `user.dir`, never copied; `emits` order is read off the row where it
was disputed. `AuthMachineBehaviourTest` covers INV-3 across 8 sign-in verbs, signUp routing,
B15 pending-report retry, INV-9 dedupe, B10 mint key, INV-14 bound `switchAccount`, deprecated
`merge`/takeover, integrator test 10, the downgrade cycle, write order, heldAt ordering.

**Pins converted (source text → behaviour, each with an in-file note).** All four
`RefreshUserAdoptionTest` pins and `AuthErrorCoercionTest`'s reuse-guard + "3 raw withLock sites"
pins. One property changed on purpose: "a live user is never overwritten by a rotation" is
superseded by fixture row `refresh_ok.current_match` (a changed user installs +
`UserUpdated(REFRESH)`). The CancellationException-ordering pin stays text (it measures exactly
the ordering it names).

**Mutation record (cp backup → RED → cp restore, md5-proven identical; harness kept out of
tree).** Every §5 Android-scoped mutation turned the suite red: delete identity CAS
(`sign_in.cas_mismatch`) · re-add `prevAnonRefreshToken` (`sign_in.switch`) · mint in unknown
(`unknown.queue`, `refresh_dead.current`) · second `signed_in` on `link()` upgrade · drop
`auth_session` half of dual-write (4 tests) · drop frozen-key half (4) · delete
await-refresh-before-hold (interleaving) · link:true+identified → `/login` · revoke on
alreadyLinked · drop switchAccount comparison · dynamic held key name (3) · `reset()` default
wipes held · no-arg verb with 2 held · mint at T == K · dead newest slot aborts ensureSession ·
claim without persisting rotation · release on reuse/absent (2) · auto-restore after
account_deleted · serve the withheld token · signUp in withheld · verdict only at hydrate · skip
verdict on refresh · absent claim = match (2) · explicit null = match · write `auth_session` in a
withheld hydrate (3) · RESET releases held in withheld · widen DEAD_CODES at call site (2) ·
forceRefresh re-check (2) · drop subscribe SignedIn replay · install an unrouted rotation (2) ·
keep the stale blob · sign-in does not hold (6) · trust a leftover `auth_session` · record before
frozen keys · `deleteAccount` discards held by default · `heldAt = now` tie. **36 / 36 red** (the first
stale-blob mutation did not compile and was replaced by a valid one — a non-compiling mutant proves nothing).

**Upgrade / downgrade experience.** 4.25.0 → 4.26.0: the four frozen keys are read, a coherent
session is written forward into `auth_session` (one write burst at first boot), nothing else
changes. 4.26.0 → 4.25.0: 4.25.0 reads the frozen keys (always dual-written) and ignores
`auth_session` / `auth_held_*`; held guests are invisible to it but survive on disk for a later
upgrade. 4.25.0 sign-out under a 4.26 record → the record is discarded on the next 4.26 boot.
⚠ Not mirror-published; JitPack tag, on-device smoke and the B9 staging live-run are operator
steps.

## 4.25.0 — signInAnonymously() over an identified session is a no-op (RopoLabs A2, parity RN 1.40.0)

Full write-up in the RN CLAUDE.md 1.40.0 section. The reuse guard in
`SendoraCloudAuth.kt` `signInAnonymously` was `existing?.isAnonymous == true &&
storage.authRefreshToken != null`, so over a LIVE ACCOUNT session it fell through, minted
a guest and persisted over the account's tokens with no state event. Now `existing != null
&& storage.authRefreshToken != null`: an identified session is returned as-is; `forceNew =
true` is the single explicit replace. All four SDKs carried the identical guard and ship
the fix in lockstep (RN 1.40.0 / web 3.23.0 / iOS 5.3.0). Version bumped in BOTH files
(4.25.0). ⚠ The 4.14.0 note says the reuse guard "is pinned by source assertions" — that
pin (if it asserts the `isAnonymous == true` text) must move with the guard; see the test
run in STATUS s58.355. ⚠ Not yet mirror-published — JitPack tag + on-device smoke are the
operator step.

## 4.24.0 — event-queue coroutine hardening + foreground flush (Word Hurdle audit)

Found during the RN 1.39.0 cross-SDK audit (RopoLabs reported RN leaking an unhandled
rejection on slow `/api/v1/events`). Android was **not** affected by that bug — its
`ApiClient` returns `null` on timeout/IOException (never throws), `performFlush` wraps
the handler, and the outer `SendoraCloud` scope carries a `CoroutineExceptionHandler`.
Two defence-in-depth / parity gaps closed:

- **Internal `EventQueue` scope now carries a `CoroutineExceptionHandler`** (it had only
  `Dispatchers.IO + SupervisorJob()`, unlike the outer scope). Dormant today — every
  throw point upstream is already caught — but if an unforeseen throw ever reached a
  `scope.launch` here it would hit the app's default handler and crash. Now it logs.
- **Foreground flush.** `ProcessLifecycleOwner` `onStart` now `scope.launch {
  eventQueue?.flush() }` — parity with RN 1.39.0 + iOS. Before, the queue flushed only
  on the 30 s timer, the size threshold, and consent-grant; returning to foreground (when
  the network is most likely back) is the natural moment to deliver a backlog banked while
  offline. Timer/threshold flushes are unchanged.

Additive; no frozen SharedPreferences key/header/route/wire shape touched (ADR-023), no
public signature changed. Version bumped in BOTH `build.gradle.kts` + `SdkVersion.kt`
(4.24.0). ⚠ Not yet mirror-published — the JitPack tag + on-device smoke are the
operator step (as with every native release).

## 4.23.0 — no device fingerprinting (parity with iOS 5.2.0, SudokuHurdle)

**Removed the capability.** `FingerprintGenerator` is **deleted**; the SDK no longer
computes or transmits a device fingerprint. Same fix + rationale as iOS 5.2.0 (see
there): `init()` (default `autoStartAttribution = true`) used to compute + auto-POST a
device-signal hash to `/attribution/install` on first launch. The auto install report
now carries deterministic signals only (`deviceId`/`appVersion`/`os`/`osVersion`);
`/attribution/deferred` drops the fingerprint. `autoStartAttribution` stays `true`
(it also gates session-start tracking). Less policy-critical off-Apple than iOS, but
kept in lockstep. ADR-023 safe (removed a body field the backend treats as optional).
`./gradlew :compileReleaseKotlin` BUILD SUCCESSFUL. Version bumped in BOTH files (4.23.0).

## 4.22.0 — deviceId survives identify/upgrade (SudokuHurdle r6)

Parity with RN 1.38.0 (full write-up there). The device (anonymous analytics) id
rotated on EVERY auth transition — including the anon→identified upgrade where the
server preserves the `sub`. It now survives identify/upgrade and rotates only at a
person-boundary. `onAnonymousWipe` gained a `Boolean` (rotateDeviceId);
`wipeLocalIdentity` passes `reason == WipeReason.USER || reason == WipeReason.ACCOUNT_DELETED`,
so `REPLACED` (sign-in/upgrade) and `SESSION_EXPIRED` clear the userId but KEEP the
`device_id` (same person → pre-auth analytics link to them), while an explicit
`signOut()` and the public `reset()` still rotate it (shared-device isolation:
`coalesce(user_id, anonymous_id)` makes the anon id the identity only while signed
out). ADR-023 safe: the `device_id` EncryptedSharedPreferences key is unchanged, only
the value's regeneration frequency drops. Alias/merge stays server-authoritative
(`prevAnonRefreshToken` → `user_upgraded`/`user_merged`). `./gradlew
:compileReleaseKotlin` BUILD SUCCESSFUL. Version bumped in BOTH `build.gradle.kts` +
`SdkVersion.kt` (4.22.0).

## 4.18.0 — getLastAnonRetirement(): did my guest account survive? (s58.278)

Parity: RN 1.33.0 / web 3.17.0 / iOS 4.18.0. Additive; no behaviour change to any existing call.

`retiredAnonUserId` is present-or-absent, and the absence covered two
situations that need opposite handling: the guest account was retired but not
named, versus nothing was retired and the guest is still alive and claimable.
A customer hit exactly that — saw no `retiredAnonUserId` after an adopt and
had to ask us which it was, because it is not answerable from outside (the
device-takeover's no-ops are silent by design).

Sign-in responses now carry `anonRetirement`, and `getLastAnonRetirement()`
returns the last value (cleared on sign-out):

- `retired` — the guest row was deleted; its id arrives via `onDeviceTakeover`.
- `preserved` — a guest token WAS sent and the guest was NOT retired. That
  account still exists, so "recover your other account" is a real offer.
- `none` — no guest token was sent; nothing to reconcile.

⚠ The value is recorded ONLY when the server states it. An older backend omits
the field entirely, and treating that as `none` would assert a fact we were
never told — absent and `none` are different answers.

## 4.17.0 — the collision default is now safe by construction (s58.274)

Parity: RN 1.32.0 / web 3.16.0 / iOS 4.17.0. **Behaviour change to the DEFAULT** — see below for who it affects (in practice: nobody with real users).

`onCredentialInUse` shipped in the previous release with a default of `adopt`, kept
for compatibility. That was the wrong call: the destructive path was what you got by
not knowing the option existed, and it succeeded silently, so there was no error to
prompt a second look. The next integrator would have had to lose an account to learn.

**The hazard was never "a collision happened" — it is "a collision happened AND
adopting would DELETE a live guest account on this device".** Those deserve different
answers, and now get them:

- **Fresh install / no guest session** → nothing to lose, so it adopts. This is the
  reinstall-recovery path, and it is never refused.
- **Live guest session** → adopting would retire it (row deleted). Refused with
  `CREDENTIAL_IN_USE` so the app can ask the player.

So the safe behaviour is now the behaviour, and `onCredentialInUse` becomes a pure
override: `"adopt"` to switch anyway (the old semantics), `"reject"` to fail on any
collision at all.

⚠ **If you relied on silent adopt** — i.e. you consume the device-takeover signal to
migrate progress on a returning player — pass `onCredentialInUse: "adopt"` explicitly.
Everything else is unchanged: the adopt path still retires the row and still fires the
takeover webhook.


## 4.16.0 — onDeviceTakeover doc fix: the account-deleting paths were missing (s58.273)

Parity: RN 1.31.0 / web 3.15.0 / iOS 4.16.0. **Documentation-only in the SDK; no behaviour change.**

Customer-reported (Word Hurdle). The doc comment on `onDeviceTakeover` enumerated
where the listener fires — signIn / loginSocial / verifyMagicLink / verifyEmailOtp
/ challengeMfa / passkey / SSO — and **omitted the Game Center and Play Games
paths, the only ones that can DELETE an account.** It does fire there (centrally,
from the persist path), so this was purely a doc defect; but an integrator reading
that list would reasonably conclude a gaming adopt produces no takeover and skip
the one handler that path most needs. That is the path that destroys accounts.

The comment now names the gaming sign-ins explicitly and states the consequence:
a takeover means the anonymous account was retired — its row DELETED server-side
— while **the call itself resolved successfully**, so this listener is the only
client-side signal. It also points at `onCredentialInUse: reject` for callers
who would rather it not happen.

Guarded so the list cannot drift again: `credential-collision.test.ts` asserts
each SDK's doc block (the 1600 chars immediately above the declaration, not the
whole file) names its gaming path. Mutation-proven — redacting the tokens from
all four doc windows fails 4.

## 4.15.0 — credential-collision policy + anonymous link promotion (s58.272)

Parity: RN 1.30.0 / web 3.14.0 / iOS 4.15.0. Full write-up in the RN CLAUDE.md 1.30.0 section.

- **`onCredentialInUse` (`adopt`|`reject`)** on the credentialed sign-in
  methods. **Omitted = adopt = every prior release** (no field is sent). On a
  collision the sign-in ADOPTS the owning account and — because the anon refresh
  hint is forwarded whenever the local user is anonymous — the server hard-deletes
  this device's anonymous row. That is a 200, so the wipe-ordering fix never
  covered it. `reject` fails with the credential-in-use error and changes nothing.
- **The collision error carries the taxonomy** (`kind`/`retryable`/`code`/`status`)
  plus `provider` + `collision` (`identity`|`email`).
- **Linking from an ANONYMOUS session** promotes the account in place (sub
  preserved) and the server ROTATES the session, because the `is_anonymous` JWT
  claim changed. The link path installs the returned `tokens` when the response
  carries `upgraded: true` — **not optional**, the old refresh token is revoked
  server-side. An identified link is unchanged (no tokens, cached user updated in
  place). Firebase `linkWithCredential` / Supabase `linkIdentity` parity.

`CredentialCollisionPolicy` is a defaulted (`null`) parameter on `loginSocial` +
`signInWithPlayGames`, so every existing call site compiles unchanged.
`:publishToMavenLocal` + `testDebugUnitTest` green.

## Public API

```kotlin
SendoraCloud.init(context, apiKey, projectId, options)
SendoraCloud.handleDeepLink(intent|uri)
SendoraCloud.checkDeferredDeepLink(callback)
SendoraCloud.trackEvent(name, properties)
SendoraCloud.identify(userId, traits, options)
SendoraCloud.consent.grant() / revoke()
SendoraCloud.auth?.signIn / signUp / sendMagicLink / verifyEmailOtp / enrollMfa / ...
SendoraCloud.passkeys?.register(activity) / authenticate(activity, email)   // API 28+
```

## Passkeys (s51)

`SendoraCloudPasskeys` wraps androidx.credentials Credential Manager. `register(activity)` enrolls a passkey for the signed-in user (Bearer auth → backend WebAuthn round-trip). `authenticate(activity)` is the LOGIN flow (no auth, optional email hint). `isAvailable()` returns true on API 28+ where Credential Manager + Play Services 23.40+ surface the system passkey UI; older devices fail-fast with `PlatformUnsupported`. SDK `minSdk` stays at 26 (gated at runtime).

## Security

- `SendoraValidator` refuses `sk_` keys, non-HTTPS URLs, bad event names.
- `EncryptedSharedPreferences` (AES256-GCM, AndroidKeyStore master) for userId + deviceId.
- Event queue persisted as sent (s58.405: `userId` kept; the identity token never written).
- `network_security_config.xml` disables cleartext.

## Geofences (s58.22)

Server-managed geofences via `GeofencingClient` (Google Play Services). Operator defines circular regions in the dashboard; SDK auto-fetches + registers up to **100** regions.

**Permission requirements:**
- `ACCESS_FINE_LOCATION` (runtime).
- `ACCESS_BACKGROUND_LOCATION` on API 29+ (background transitions).
- Host app must include `com.google.android.gms:play-services-location:21.3.0` (SDK declares `compileOnly` to avoid forcing the dep on customers without geofences).

**Host-app pattern:**
```kotlin
// Application.onCreate or after permission grant
SendoraCloud.geofences?.start(applicationContext)

// On app foreground
SendoraCloud.geofences?.refresh(applicationContext)
```

**BroadcastReceiver wiring** — the SDK uses an Intent action `com.sendoracloud.GEOFENCE_TRANSITION`. Add a receiver:
```kotlin
class MyGeofenceReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        SendoraCloud.geofences?.handleBroadcast(intent)
    }
}
```
+ in AndroidManifest.xml:
```xml
<receiver android:name=".MyGeofenceReceiver" android:exported="false">
    <intent-filter>
        <action android:name="com.sendoracloud.GEOFENCE_TRANSITION" />
    </intent-filter>
</receiver>
```

Enter / exit / dwell transitions emit `geofence.entered` / `.exited` / `.dwelled` events; wire workflows server-side to fire push.

**Notes:**
- Aggressive OEMs (Xiaomi, Huawei) may delay transitions until the user opens the app — Battery Optimization quirk.
- 100-region cap is per-app, shared with any other `GeofencingClient` registrations the host app makes.

## Live Updates (s58.21)

Cross-platform Live Activities. Android equivalent of iOS ActivityKit, implemented via FCM data-only push routed to host-app's `FirebaseMessagingService` which updates a `NotificationCompat` ongoing notification.

**Why FCM data-only:** Android has no APNs `push-type=liveactivity` equivalent. Persistent live UIs use a regular ongoing notification updated via `NotificationManager.notify()`. Data-only push wakes the app even in Doze (priority HIGH).

**Recommended surface:** `NotificationCompat.ProgressStyle` (API 34+) for delivery / install / countdown UIs; `BigTextStyle` fallback for older Android.

**Host-app pattern:**

```kotlin
// At app start
SendoraCloud.liveActivities?.ensureChannel(applicationContext)

// When opening a live notification
SendoraCloud.liveActivities?.start(
    fcmToken = currentFcmToken,
    activityType = "OrderTracker",
    attributes = mapOf("orderId" to "1234"),
    contentState = mapOf("status" to "preparing", "minutesAway" to 30),
    externalId = "order-1234",
    userId = "user-42",
) { activityId -> /* persist activityId for later end() */ }

// In FirebaseMessagingService.onMessageReceived
class MyFcm : FirebaseMessagingService() {
    override fun onMessageReceived(message: RemoteMessage) {
        SendoraCloud.liveActivities?.handleFcmMessage(
            applicationContext,
            message.data,
            buildNotification = { contentState ->
                NotificationCompat.Builder(this, "sendora_live_updates")
                    .setSmallIcon(R.drawable.ic_status)
                    .setContentTitle("Order #${contentState.optString("orderId")}")
                    .setContentText("Status: ${contentState.optString("status")}")
                    .setOngoing(true)
                    .setOnlyAlertOnce(true)
                    .build()
            },
        )
    }
}
```

**Server-side update + end** — same endpoints as iOS (`/push/live-activities/:id/update`, `DELETE /:id`). Backend routes to FCM when `platform=android`.

**Notable Android quirks:**
- POST_NOTIFICATIONS runtime permission required (API 33+). Host app handles.
- Battery Optimization may delay updates on aggressive OEMs (Xiaomi, Huawei). Android lacks Apple-style update budgets.
- ProgressStyle requires API 34+; older Android uses BigTextStyle.

## 4.14.0 — anonymous-session reuse + total error coercion (s58.271d)

Parity with RN 1.29.0 / web 3.13.0 / iOS 4.14.0.

- **A corrupt user blob is now actually recoverable.** Keeping the refresh token
  when the cached user fails to parse was only half a fix: nothing could turn
  that token back into an identity, because the refresh discarded the `user` the
  backend returns in the very same response — so the session sat live with a
  permanently null user and the next sign-in orphaned the account anyway. The
  refresh now adopts that user, but **only when there is none** (a refresh is a
  token rotation, not an identity change), only when it is well-formed (the
  route tolerates a missing user row), and it emits `signed_in` because
  recovering an identity IS a transition — while a plain rotation with a user
  already present still emits nothing.

- **`signInAnonymously()` reuses an existing anonymous session.** It minted a
  brand-new user unconditionally, and `persist()` overwrote the stored refresh
  token — the previous anonymous account's ONLY durable handle — with no
  takeover, no webhook and no state event. An app calling it defensively on
  every cold launch (the most natural thing to write) fragmented the player
  across a new `user_id` per launch: the same lost-progress outcome as a failed
  sign-in wiping the session, except on a **healthy** network. Now short-circuits
  when the cached user is anonymous AND a refresh token is on disk (Firebase's
  `signInAnonymously` does exactly this). Opt out with `forceNew`.
- **Every rejection carries a `kind`.** A new `asAuthError` coercion at the
  op boundary maps a timeout to `kind: network` and anything unmapped to
  `kind: unknown`. **The default must stay non-fatal** — that is what makes the
  one-code `isDeadRefreshError` allow-list safe rather than lucky: an unmapped
  failure can only become session-fatal through a deliberate edit. Firebase
  enforces the same rule at its HTTP boundary, with a comment warning that
  changing it logs users out on network errors. Typed errors shipped apps match
  with `instanceof` (`EmailAlreadyTaken` / `AlreadyIdentified` /
  `CredentialInUse`) pass through untouched.

Both gaps came from a cross-SDK architecture study (Firebase, Supabase, Auth0,
Clerk, Amplify/Cognito, RevenueCat) read against our own source. The anonymous
overwrite was independently flagged by the adversarial review of s58.271.

`forceNew: Boolean = false` is a defaulted third argument (source-compatible). Coercion is applied at three shapes, not one: `serialize` (mutex + coercion, so a newly added mutating op cannot miss it), `guardedResult` (the 9 unlocked `Result` ops), and `guardedValue`. **`CancellationException` is rethrown BEFORE the catch-all** — Kotlin structured concurrency requires it, and reporting a cancelled coroutine as a `Result.failure` would let abandoned work report back. Android's transport already returned `null` on timeout (→ `Network`), so as on web this is the general rule rather than a symptom fix. Tests: `AuthErrorCoercionTest` 8/8 + `ApiClientEnvelopeTest` 10/10. The reuse guard is pinned by source assertions (instantiating the class needs a Context-backed Storage); the pin was mutation-tested by deleting the guard.

## 4.14.0 — token refresh shape + the remaining loss routes (s58.271b)

Parity with RN 1.29.0 / web 3.13.0 / iOS 4.14.0. See the RN CLAUDE.md 1.29.0
section for the full write-up.

- **⚠ `/token/refresh` shape (CRITICAL, pre-existing).** `refreshAccessToken`
  read `data["accessToken"]`, but the rotated trio lives under `data.tokens`
  (flat was abandoned in s58.76). Refresh silently returned null forever — the
  session died at access-token expiry and the app minted a fresh guest, the same
  account loss 4.12.0 exists to prevent. Both levels accepted now.
- **A generic 401 no longer wipes the session.** `isDeadRefreshError` narrowed to
  `INVALID_REFRESH_TOKEN`; `UNAUTHORIZED`/`HTTP_401` is also what the API-key
  middleware returns for a rotated publishable key, so a key rotation would have
  wiped every install's anonymous account at once.
- **The refresh race, both directions** — gated by `tokenStillCurrent(sent)`.
- **Auth-state listeners are dispatched off the mutex.** `emitAuthState` ran
  inline while `mutex` was held, so a listener calling any suspend auth method
  (`signOut()` from an `onAuthStateChanged` handler) deadlocked permanently.

## 4.13.0 — ApiClient response parsing: two defects that made the whole SDK's nested reads dead

Two independent, PRE-EXISTING transport defects. Neither was introduced by
4.12.0; the taxonomy work simply made the first one impossible to ignore. Both
are fixed at the transport boundary, so every existing call site starts working
without being touched.

**1. A non-2xx response threw its own body away.** `ApiClient.request()` read
the error body and then returned `null`, so every 4xx/5xx reached
`SendoraCloudAuth.parseError` as `Network("Network request failed")` — no
`error.code`, no status, no `error.details.retryAfterSeconds`. The 4.12.0
taxonomy was therefore **inert against the real backend**: `NOT_ANONYMOUS`,
`CONFLICT`, `CREDENTIAL_IN_USE`, `ACCOUNT_LOCKED` and 429 were all unreachable,
and every failure classified as `NETWORK` (retryable) no matter what actually
happened. It also called `recordFailure()` on 4xx, so **a wrong password armed
the circuit breaker** and locked the client out of its own retry. Non-2xx now
returns the parsed body; the breaker is only tripped by a 5xx or a thrown
exception, because it guards the TRANSPORT and a 4xx means the server answered.

**2. Only the TOP level of the envelope was converted to a Map.** `org.json`
returns `JSONObject` / `JSONArray` for nested values, so `data`, `user`,
`tokens`, `error`, `error.details` all stayed `JSONObject`s — and every
`as? Map<String, Any?>` cast against them silently yielded null. The blast
radius is the whole SDK, not just auth: `parseSuccess` could never return a
user (so `callAuth` always failed "Malformed response" and `persist()` never
ran — **Android auth has never worked end-to-end**, consistent with the module
not compiling at all before 4.8.2), plus `parseLinkedUser`, `deleteAccount`,
`listLinkedIdentities` (also `JSONArray` vs `List`), `listMySessions`,
`enrollMfa`/`confirmMfa`, `SendoraCloudPasskeys`' start/finish envelopes, all
four `SendoraCloudLinks` rich paths, deferred-attribution `data.found`, the
geofence list, and the push `tokenId` read. The body is now deep-converted once
(`JSONObject`→`Map`, `JSONArray`→`List`, `JSONObject.NULL`→`null`) in BOTH
`request()` and `doRichRequest()`.

Also: `requestWithDetails`/`doRichRequest` gained the `extraHeaders` parameter
`request()` always had (it could not send a Bearer header, so it was unusable
for any authenticated route), and `parseError` reads the HTTP status that
`withErrorStatus` stamps onto the error envelope — so a failure the backend
gave no `code` for still classifies (5xx→`SERVER`, 429→`RATE_LIMITED`) instead
of collapsing to `UNKNOWN`. `withErrorStatus` deliberately does NOT synthesise
an `error` object when the body carries none: its absence is what makes a
caller fall back to its own default code, and shipped apps string-match those.

**Tests — the module's first.** `src/test/kotlin/.../ApiClientEnvelopeTest.kt`
(10 JVM tests) asserts the exact cast expressions the production parsers use,
against real backend envelope shapes: the login success envelope down to
`data.user.id` / `data.tokens.accessToken`, `retiredAnonUserId` +
`reactivatedFromDeletion`, a JSON `null` arriving as Kotlin null rather than the
`JSONObject.NULL` sentinel, `ACCOUNT_LOCKED` with `error.details.retryAfterSeconds`
+ the stamped status, the `listLinkedIdentities` array-of-objects, a top-level
array (geofences/sessions), deep nesting, and an unparseable body. Wired via a
new `src/test` source set — `testOptions.unitTests.isReturnDefaultValues` plus a
real `org.json:json` on the test classpath, because the mockable `android.jar`
stubs every `org.json` method to throw. **Verified they catch the regression:**
reverting `toDeepMap` to the old shallow form fails 7 of the 10.

`./gradlew testDebugUnitTest` → 10/10, and `./gradlew :publishToMavenLocal`
(JitPack's command) → BUILD SUCCESSFUL. ⚠ A live sign-in against a real project
is still the gate that matters and is operator-owned — these tests prove the
envelope contract, not the network. Additive — no frozen SharedPreferences key /
header / route / wire shape touched (ADR-023), no public signature changed.

## 4.12.0 — a failed sign-in can no longer destroy the account (s58.271)

**The bug (customer-reported, HIGH — silent permanent data loss).** Every
credentialed sign-in cleared local identity — *including the refresh token* —
BEFORE its network call, and no failure path restored it. For an anonymous user
that refresh token is the ONLY durable handle on the account, so once the wipe
landed and the call failed the account was unreachable from the device forever.
Offline it was not a race but a **guarantee**. Word Hurdle lost a real production
account this way on iOS (30 purchases incl. an active subscription, 3,355-gem
balance); Android carried the same defect at **seven** sites — the worst of the
four SDKs: `signIn`, `signInWithMfaSupport`, `loginSocial` (and all seven
`signInWith*` wrappers), `signInWithPlayGames`, `verifyMagicLink`,
`verifyEmailOtp`, and `passkeys.authenticate`, which wiped *before* the
Credential Manager sheet — where cancelling is a routine outcome, not an error.
`signInWithMfaSupport` was worse still: it never read `prevAnonRefreshToken` at
all, so even a **successful** MFA sign-in destroyed the anon refresh without
triggering device-takeover (anon row leaked server-side, `onDeviceTakeover` never
fired). It now forwards the hint exactly like `signIn`.

**The invariant now, everywhere: a failed auth attempt leaves the caller exactly
as it found them.** Each path reads the anon refresh into a local, makes the
call, validates the response, and only then wipes + persists — the shape
`challengeMfa` already used and which was simply never propagated to its
siblings. The shared executor carries it: `callAuth(path, body,
replacesIdentity)` does the wipe itself, between `parseSuccess` and `persist`.
`replacesIdentity` is deliberately FALSE for `/anonymous` and the in-place
`/upgrade` — those keep the same subject, so rotating the device id and dropping
the queued events under them would orphan attribution that legitimately belongs
to the user. The passkey path moved its wipe into the `installSession` lambda
(after `parseSuccess`), so the `wipe` constructor param is gone from
`SendoraCloudPasskeys`. `signOut()` still wipes first — the caller asked to lose
the session. Same fix in RN 1.28.0 / web 3.12.0 / iOS 4.13.0.

Four things ship alongside it:

- **Error taxonomy — `SendoraCloudAuthError.kind` / `.retryable` / `.code` /
  `.status` / `.retryAfterSeconds`.** New `SendoraCloudAuthErrorKind` enum
  (`NETWORK` · `SERVER` · `RATE_LIMITED` · `INVALID_CREDENTIAL` ·
  `ACCOUNT_LOCKED` · `CREDENTIAL_IN_USE` · `ALREADY_IDENTIFIED` · `CANCELLED` ·
  `CONFIG` · `UNKNOWN`) with `SendoraCloudAuthErrorKind.classify(code, status)`
  mirroring the RN classifier 1:1; retryable = network/server/rate_limited/
  account_locked. The error **classes are unchanged** (`when (err) { is
  Unauthorized -> … }` keeps working) and no message string was reworded —
  `Unknown` still reads `"$code: $message"`. `PasskeyError` gains the same `kind`
  so one taxonomy covers every sign-in path (`UserCancelled` → `CANCELLED`).
  `retryAfterSeconds` is read off `error.details` (429 backoff, the new backend
  `ACCOUNT_LOCKED` 403 cool-off).
- **`onAuthStateChanged(listener)`** — one stream (`AuthStateChange.SignedIn` /
  `SignedOut(reason)` / `DeviceTakeover` / `DeletionCancelled`) returning an
  unsubscribe lambda, same UUID-keyed `ConcurrentHashMap` + `runCatching` posture
  as `onDeviceTakeover`, which keeps firing unchanged alongside it. The
  load-bearing case is `AuthSignedOutReason.SESSION_EXPIRED`: a session killed in
  the background (server rejected the stored refresh) previously emitted
  **nothing**, so an app could not tell it from a deliberate sign-out and only
  noticed when `getAccessToken()` returned null. Replays `SignedIn` on subscribe
  once restore has run (never before — reporting "signed out" mid-restore would
  be a lie); a signed-out cold start emits nothing, and a FAILED sign-in emits
  nothing (no state changed). The internal wipe that precedes a successful
  `persist()` is `WipeReason.REPLACED` and emits no `SignedOut`, so one sign-in
  reads as one `SignedIn`, not a logout/login pair.
- **A rate limit is no longer treated as a dead session.** `isDeadRefreshError`
  dropped `RATE_LIMIT`/`RATE_LIMIT_EXCEEDED`: a 429 is transient throttling (a
  shared NAT/CGN egress, a refresh burst) and says nothing about token validity,
  yet it was wiping live sessions from the background refresh path. Kept:
  `INVALID_REFRESH_TOKEN`/`UNAUTHORIZED`/`HTTP_401`. Relatedly the constructor's
  corrupt-cache guard now calls a new `Storage.clearCachedUser()` (user + access
  token) instead of `clearAuthTokens()` — an unreadable `auth_user` blob says
  nothing about the refresh token, which is the only thing that can still recover
  the account.
- **`deleteAccount()` requires a confirmed success before wiping.** It keyed off
  the presence of an `error` object, so a `success:false` body with no error
  slipped through and wiped anyway — account alive server-side, credential gone
  from the device. Now gated on `success == true`.

**⚠ The taxonomy shipped INERT in this version — 4.13.0 is what makes it work.**
Two pre-existing `ApiClient` defects (a non-2xx response discarding its own body,
and only the top level of the envelope being converted to a Map) meant every
backend error reached `parseError` as a bare `Network(...)` and `parseSuccess`
never returned a user at all. `objectField()` here reads either shape wherever
the taxonomy needs the envelope, but the transport itself had to be fixed —
see the 4.13.0 section above. Anything below describing taxonomy behaviour is
only true from **4.13.0** onward.
`./gradlew :publishToMavenLocal` BUILD SUCCESSFUL. Additive — no frozen
SharedPreferences key / header / route / wire shape touched (ADR-023), no error
class or message renamed, no public signature changed.

## 4.11.0 — listLinkedIdentities() (read side of ADR-030, s58.270)

`auth.listLinkedIdentities(): Result<LinkedIdentitiesResult>` (suspend) where
`LinkedIdentitiesResult` = `{ identities: List<LinkedIdentity(provider, email?,
linkedAt)>, hasPassword }`. The full set of credentials on the current account —
the cross-device / reinstall-durable source of truth for a "Connected: Play
Games · Google" UI. Bearer-authenticated GET `/auth-service/me/identities` that
resolves a fresh access token first (mirrors `deleteAccount`; safe under `mutex`
since `getAccessToken` uses a separate `refreshMutex`); `Unauthorized` when
signed out. Firebase `user.providerData` / Supabase `user.identities` parity.
`build.gradle.kts` + `SdkVersion.kt` bumped in lockstep; `./gradlew
:publishToMavenLocal` BUILD SUCCESSFUL. Additive, SDK-only (not in the golden
contract). Parity with RN 1.27.0 / web 3.11.0 / iOS 4.12.0.

## 4.10.0 — onDeletionCancelled (account-restore listener, s58.269)

`auth.onDeletionCancelled(listener)` + `getLastDeletionCancelled()` (returns
`DeletionCancelledEvent`) — mirrors `onDeviceTakeover` (ConcurrentHashMap,
runCatching). Fired centrally from `persist()` when a sign-in cancelled a pending
self-service deletion within grace (account restored, same sub) — reads a new
`reactivatedFromDeletion` boolean off the response. Pairs with backend
`auth.deletion_cancelled`/`auth.deletion_scheduled` webhooks. BUILD SUCCESSFUL.
Additive, not in the golden contract. Parity with RN 1.26.0 / web 3.10.0 / iOS
4.11.0.

## 4.9.0 — identity linking on an identified session (ADR-030) + signUp() fix

Non-anonymous sibling of ADR-025. New `linkEmailPassword` / `linkSocial` (+
`linkGoogle`/`linkApple`) / `linkPlayGames` attach a 2nd credential to an
already-identified account (sub preserved), Bearer-authenticated (mirror
`deleteAccount`'s `getAccessToken` → Bearer POST; safe under `mutex` since
`getAccessToken` uses a separate `refreshMutex`), refresh the cached user in place
via `updateLocalUser` — NO token rotation. The link response carries no tokens, so
a dedicated `parseLinkedUser` (token-less) is used instead of `parseSuccess`.
Collision → new `SendoraCloudAuthError.CredentialInUse`. Game Center is iOS-only,
so Android ships `linkPlayGames` not `linkGameCenter`. **signUp() fix:** a non-anon
`signUp()` used to wipe + fresh-signup (= duplicate account); now returns the new
`AlreadyIdentified` error. `parseError` maps `NOT_ANONYMOUS` → `AlreadyIdentified`
and `CREDENTIAL_IN_USE` → `CredentialInUse`. Compiles (`./gradlew
:publishToMavenLocal` BUILD SUCCESSFUL). Additive, SDK-only (not in the golden
contract). Parity with RN 1.25.0 / web 3.9.0 / iOS 4.10.0.

## 4.8.2 — fix 3 latent Kotlin compile errors (first compiling release)

Once the 4.8.1 wrapper let JitPack reach the compiler, three never-caught compile errors surfaced (the SDK had literally never compiled): `SendoraCloud.kt` missing `import org.json.JSONObject`; a `SendoraCloudLinks.kt` prewarm waiter (non-suspend `(Result)->Unit` invoked via `forEach`) calling suspend `withContext` → switched to `scope.launch(Dispatchers.Main)`; `SendoraCloudLiveActivities.kt` `@SuppressWarnings` (java, not expression-applicable) → Kotlin `@Suppress`. **Verified with a real build** (local Android SDK + `ANDROID_HOME`): `./gradlew :publishToMavenLocal` → BUILD SUCCESSFUL, AAR published, `:compileReleaseKotlin` clean. 4.8.1's tag has a JitPack-cached failed build, so **4.8.2 is the first consumable release**. **CI now compiles this module** — the `Android SDK build` job in `.github/workflows/ci.yml` runs `./gradlew :publishToMavenLocal` (JitPack's exact command) on every PR against the runner's preinstalled Android SDK, so a Kotlin compile error fails CI instead of a JitPack publish. Still smart to build locally (`ANDROID_HOME=… ./gradlew :publishToMavenLocal`) before a mirror push, but the net is no longer open.

## 4.8.1 — JitPack build fix (commit the Gradle wrapper + settings)

Every version ≤4.8.0 failed to build on JitPack (`./gradlew: No such file or directory`, exit 127) — the package shipped `jitpack.yml` + `build.gradle.kts` but no wrapper, no `settings.gradle.kts`, no `gradle.properties`. Committed the canonical Gradle **8.2** wrapper (`gradlew`/`gradlew.bat`/`gradle/wrapper/*`, jar sha256 `a8451ee…46e4` from gradle/gradle@v8.2.0) + `settings.gradle.kts` (`pluginManagement` pins **AGP 8.2.2** + **Kotlin 1.9.22**) + `gradle.properties` (`android.useAndroidX=true`). Locally proven: `./gradlew projects` → BUILD SUCCESSFUL; `:publishToMavenLocal --dry-run` reaches the AGP graph, stops only at "SDK location not found" (JitPack supplies the SDK). Source-identical to 4.8.0; **4.8.1 is the first buildable release carrying the method fields.** (`ANDROID_HOME` + Android SDK are the only thing a local full build needs.)

## 4.8.0 — `signupMethod` + `lastLoginMethod` on the auth user

`SendoraCloudAuthUser` gains two optional read-only fields: `signupMethod` (how the account was first created, immutable) + `lastLoginMethod` (most recent auth). Free-form provider tokens (`password`/`anonymous`/`google`/`apple`/`gamecenter`/`playgames`/`magic_link`/`passkey`/`oidc`/…). Backend populates them on the login/signup/social/game response (s58.266, mig 0094). Nullable with `= null` defaults on the data class (a cached user from a pre-4.8.0 build still constructs); parsed from both the response map and the rehydrate JSON, and written to the persisted JSON. Display-only — never an authorization signal. No frozen SharedPreferences key/header/wire-shape touched (ADR-023); not in the golden wire contract. `build.gradle.kts` + `SdkVersion.kt` bumped in lockstep. Parity with RN 1.24.0 / web 3.8.0 / iOS 4.9.0.

## 4.7.0 — Play Games sign-in

`auth.signInWithPlayGames(serverAuthCode, link)` (suspend) — email-less, player-keyed sign-in. Pass the `serverAuthCode` from `PlayGames.getGamesSignInClient(activity).requestServerSideAccess(webClientId, false)`; forwards to `POST /auth-service/login/play-games`. Mirrors `loginSocial` (mutex, `isSecureAvailable` guard, anon-takeover hint → `prevAnonRefreshToken`, `link` → `linkAnonymous` for ADR-025 link-in-place, `callAuth`). Additive, SDK-only (not in golden wire contract). App obtains the auth-code via the Play Games SDK itself (no PGS dep forced). Ships alongside backend Phase 1 + RN 1.21.0.

## 4.6.0 — anon→social link-in-place (ADR-025)

`loginSocial` / `signInWithApple` / `signInWithGoogle` gain an opt-in `link: Boolean = false`. When anonymous + `link = true`, the anon→social upgrade sends `linkAnonymous` so the backend promotes the anon row IN PLACE — `sub` PRESERVED (fires `auth.user_upgraded`) instead of a device-takeover (new id); Firebase `linkWithCredential` parity. No effect off-anon or on a collision. Default-arg = source-compatible; additive. Design: `docs/decisions/025-anon-social-link-in-place.md`.

## 4.5.0 — SDK/API compatibility (ADR-023)

4.5.0 — ADR-023: single-source SDK_VERSION + X-Sendora-SDK-{Name,Version}
headers + schema_version marker; fix event-queue ACK-before-remove durability;
emit anonymousId for anon users (parity with iOS).

The version string used to be hardcoded as `"4.4.0"` in two places (the event
body `context.sdk` and `build.gradle.kts`) — drift risk. The ONLY source of
truth is now `internal/SdkVersion.kt` (`SDK_VERSION` / `SDK_NAME`); the event
body reads it and `build.gradle.kts` carries a comment to keep its `version` in
lockstep. `buildConfig` stays disabled — a single Kotlin const is the source of
truth (no BuildConfig machinery). Every HTTP request (`ApiClient`, both the
plain `request` and `doRichRequest` builders) now also sends
`X-Sendora-SDK-Name: sendora-android` + `X-Sendora-SDK-Version: <SDK_VERSION>`
so the backend gets a version signal on non-event routes too (auth/links/push)
— ignored today. On init, `Storage.ensureSchemaVersion()` writes plain
SharedPreferences (`sendora_sdk`) key `schema_version = "1"` if absent
(non-sensitive → plain tier, NOT EncryptedSharedPreferences), giving a future
in-place upgrade a hook to branch a local-storage migration. Read nowhere yet;
no existing key renamed (frozen per ADR-023 §3.4).

**Bug fix — event-queue durability (ACK-before-remove).**
`EventQueue.performFlush()` used to `events.clear()` BEFORE the HTTP call, so a
flush 5xx / network error permanently lost the batch. It now snapshots the
front of the queue under the lock, hands it to the flush handler OUTSIDE the
lock (so the HTTP round-trip never blocks `add()`), and only removes exactly
those snapshotted events from the FRONT (FIFO) AFTER the handler reports
success — re-persisting the remainder. On failure everything stays queued for
the next flush. An `isFlushing` guard prevents a timer-tick + threshold flush
from double-sending. The flush handler signature changed to
`suspend (events) -> Boolean` (true = backend accepted). Mirrors iOS
`EventQueue.swift`.

**Bug fix — emit anonymousId for anon users.** When there's no `userId`, the
event body now attaches `anonymousId = storage.deviceId` (only when no userId).
Matches sdk-ios. Without it the backend's `coalesce(user_id, anonymous_id)`
identity (s58.219) undercounted Android anonymous users.

## 4.4.0 — appVersion in device context (ADR-022)

`DeviceInfo.toMap()` now also emits `appVersion` (already collected from
`PackageManager.versionName`) alongside the existing `type` / `os` / `osVersion`
/ `model`. So every event's `context.device` carries the host app version,
powering the dashboard Analytics → Audience app-version breakdown. No config or
host-app change — auto-detected from the package info. The native SDKs already
led on device context; this just surfaces the app version that was being
collected but not sent.

## Engagement time (Wave 75 — 4.1.0)

`SendoraCloud.trackScreen(name, properties)` emits `screen.viewed` and flushes
the previous screen's `app.engagement { durationMs, screen, sessionId }`
(foreground-only). New `autoTrackEngagement` config flag (default on).
ProcessLifecycleOwner `onStop` flushes + pauses, `onStart` resumes. Durations
use `SystemClock.elapsedRealtime()` (monotonic — immune to wall-clock / NTP
jumps); state guarded by an `engLock` monitor; spans <250ms dropped, >6h
clamped, emit outside the lock. **No Activity/Fragment auto-instrumentation** —
you name real screens so the data stays clean. Matches GA4
`engagement_time_msec`; powers `/analytics/engagement`.

## Account deletion (s58.209)

`auth.deleteAccount()` (suspend, Bearer) deletes the signed-in user's account for
Apple App Store Guideline 5.1.1(v). `Result<AccountDeletionResult>` — `status` is
`"purged"` (grace 0) or `"pending"` (disabled + sessions revoked now; hard-deleted
at `scheduledPurgeAt`, cancellable by signing back in within grace). Wipes local
identity on success. Grace period is a per-project Auth setting.

**4.3.1 — refresh-before-delete.** `deleteAccount()` now resolves a fresh access
token via `getAccessToken()` (refreshing a past-expiry cached token) BEFORE the
`DELETE` instead of reading the raw cached token via `bearerHeaders()`. Safe
under the held `mutex` because `getAccessToken()`/`refreshAccessToken()` use a
separate `refreshMutex`. This is a one-shot destructive action — a 401 from a
stale token (typical when a user taps "delete" after the app sat idle past the
short access TTL) would silently strand them with an undeleted account (cause of
prod `DELETE /auth-service/me 401`s). **Host-app note:** wire your delete button
to `auth.deleteAccount()` — NOT `consent.requestDeletion()` (GDPR ledger only).

## Deep Links no-app routing mode (s58.208)

`LinkCreateInput` gains an optional `noAppMode: String?` (`"auto"`/`"store"`/`"web"`)
forwarded as `noAppMode` on `POST /sdk/links`. Controls what a **mobile visitor
without the app installed** gets: `auto` (default) = store-if-registered-else-web,
`store` = prefer store, `web` = force the web fallback even when a store URL
exists. `null` inherits the project default. Additive + backwards-compatible.
Desktop is always web.

## Publish

Native SDKs ship via a git tag on the **separate public mirror** `github.com/sendoracloud/sdk-android` (JitPack builds on first consumer request), not npm. From a monorepo checkout:

1. Guard the version: `node scripts/publish.mjs android` (verifies `build.gradle.kts` == `SdkVersion.kt`).
2. Mirror it (operator, needs a clone of the mirror + push creds):
   `node scripts/publish-native-mirror.mjs android --mirror-dir <clone> [--push] [--delete]` — rsyncs `packages/sdk-android/` → the mirror clone (excludes `build`/`.gradle`), commits, tags `<semver>`, pushes. **DRY by default**; `--push` executes; `--delete` makes the mirror an exact copy. It refuses a wrong/monorepo mirror dir or an existing tag. First time: `git clone https://github.com/sendoracloud/sdk-android.git <clone>`. The Gradle wrapper must be committed in the mirror.

Raw path (equivalent): rsync source into the mirror clone, then `git tag <semver> && git push origin main --tags`.
