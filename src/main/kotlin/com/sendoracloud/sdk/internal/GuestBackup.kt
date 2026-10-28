package com.sendoracloud.sdk.internal

import android.content.Context
import com.google.android.gms.auth.blockstore.Blockstore
import com.google.android.gms.auth.blockstore.BlockstoreClient
import com.google.android.gms.auth.blockstore.DeleteBytesRequest
import com.google.android.gms.auth.blockstore.RetrieveBytesRequest
import com.google.android.gms.auth.blockstore.StoreBytesData
import com.google.android.gms.tasks.Task
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withTimeoutOrNull
import java.util.concurrent.Executor
import kotlin.coroutines.resume

/**
 * (s58.415, zero guest-loss — operator decision D3) The seam the auth machine backs a GUEST's session up through, so a
 * guest survives a reinstall and moves to a new phone (Android's Keystore-bound store never does: Auto Backup carries
 * an undecryptable file, by design).
 *
 * Production: [BlockStoreGuestBackup] (Google Block Store, `shouldBackupToCloud = true`). The JVM suites use a fake —
 * there are no Play services in a unit test. ⚠ Best effort by contract: every call returns `false` / `null` on ANY
 * failure (no Play services, a timeout, an API error) and NEVER throws; the auth machine never waits on it except for
 * the one bounded read before a fresh install's first mint.
 */
internal interface GuestBackupStore {
    /** Store [bytes] under [key] (≤ 4 KB, Block Store's per-entry limit). `false` = not known to be stored. */
    suspend fun write(key: String, bytes: ByteArray): Boolean

    /** The entries present among [keys] (absent ones are missing from the map); `null` = the read FAILED (unknown). */
    suspend fun read(keys: List<String>): Map<String, ByteArray>?

    /** Remove [keys]. `true` when the removal is confirmed (an absent key counts as removed). */
    suspend fun delete(keys: List<String>): Boolean
}

/**
 * Google Block Store (`com.google.android.gms:play-services-auth-blockstore`). Each call is bounded by [timeoutMs]; a
 * device without Google Play services (or with an old one) fails every call — which the machine treats as "no backup".
 * Block Store data survives an app uninstall / reinstall on the same device, and with `shouldBackupToCloud` it rides
 * the device's Google backup to a new phone (restored during device setup); Google encrypts it, end-to-end when the
 * device has a screen lock (see Google's Block Store documentation).
 */
internal class BlockStoreGuestBackup(context: Context, private val timeoutMs: Long = 3_000L) : GuestBackupStore {
    private val appContext = context.applicationContext
    private val client: BlockstoreClient? by lazy { runCatching { Blockstore.getClient(appContext) }.getOrNull() }

    override suspend fun write(key: String, bytes: ByteArray): Boolean = guarded(false) { c ->
        val data = StoreBytesData.Builder().setKey(key).setBytes(bytes).setShouldBackupToCloud(true).build()
        c.storeBytes(data).awaitResult() != null
    }

    override suspend fun read(keys: List<String>): Map<String, ByteArray>? = guarded(null) { c ->
        val response = c.retrieveBytes(RetrieveBytesRequest.Builder().setKeys(keys).build()).awaitResult() ?: return@guarded null
        response.blockstoreDataMap.mapValues { it.value.bytes }
    }

    override suspend fun delete(keys: List<String>): Boolean = guarded(false) { c ->
        // `deleteBytes` answers false when nothing was there — that is a confirmed absence, not a failure.
        c.deleteBytes(DeleteBytesRequest.Builder().setKeys(keys).build()).awaitResult() != null
    }

    private suspend fun <T> guarded(fallback: T, block: suspend (BlockstoreClient) -> T): T {
        val c = client ?: return fallback
        return try {
            withTimeoutOrNull(timeoutMs) { block(c) } ?: fallback
        } catch (e: kotlinx.coroutines.CancellationException) {
            throw e
        } catch (t: Throwable) {
            SendoraCloudLogger.error("Block Store call failed (guest backup is best effort)", t)
            fallback
        }
    }

    private companion object {
        /** Run the listener on the completing thread — no main Looper needed. */
        val DIRECT = Executor { it.run() }

        /** The task's result, or `null` when it failed (the failure is logged). */
        suspend fun <T> Task<T>.awaitResult(): T? = suspendCancellableCoroutine { cont ->
            addOnCompleteListener(DIRECT) { t ->
                if (t.isSuccessful) cont.resume(t.result)
                else {
                    SendoraCloudLogger.error("Block Store task failed", t.exception)
                    cont.resume(null)
                }
            }
        }
    }
}
