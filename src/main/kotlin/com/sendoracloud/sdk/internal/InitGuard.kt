package com.sendoracloud.sdk.internal

/**
 * (s58.415, zero guest-loss — Android L4) Whether `SendoraCloud.init()` may build the SDK in this call.
 *
 * SharedPreferences are NOT multi-process safe and every write commits the writer's WHOLE in-memory map: a second auth
 * machine over the same file — a second `init()` in the process, or `Application.onCreate` running in a `:remote` /
 * `:service` process — rolls the file back to a refresh token the main machine already rotated, and then presents that
 * spent token itself (`reuse`). So: once per process, and only in the app's main process.
 */
internal object InitGuard {
    enum class Decision { INIT, ALREADY_CONFIGURED, NOT_MAIN_PROCESS }

    /**
     * [mainProcess] = `ApplicationInfo.processName` (honours `android:process` on `<application>`); [currentProcess] =
     * the running process's name. An UNKNOWN current process is treated as main — the SDK is never disabled on a guess.
     */
    fun decide(alreadyConfigured: Boolean, mainProcess: String?, currentProcess: String?): Decision = when {
        alreadyConfigured -> Decision.ALREADY_CONFIGURED
        !currentProcess.isNullOrEmpty() && !mainProcess.isNullOrEmpty() && currentProcess != mainProcess -> Decision.NOT_MAIN_PROCESS
        else -> Decision.INIT
    }
}
