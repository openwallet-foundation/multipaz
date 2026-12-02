package org.multipaz.mdoc.transport

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import org.multipaz.util.Logger
import org.multipaz.util.SynchronizedLock
import org.multipaz.util.withLock
import kotlin.time.Duration
import kotlin.time.Duration.Companion.seconds

/**
 * Coordinates deferred closing of BLE/L2CAP resources after a graceful shutdown so buffered
 * outbound frames can finish transmitting over the radio before teardown, while guaranteeing at
 * most one deferred resource remains open at any time.
 */
internal class DeferredCloseCoordinator(
    private val tag: String,
    private val delayDuration: Duration = 2.seconds,
    private val scope: CoroutineScope = CoroutineScope(Dispatchers.Default + SupervisorJob()),
) {
    private class PendingClose(
        val job: Job,
        val closeAction: () -> Unit,
    )

    private val lock = SynchronizedLock()
    private var pending: PendingClose? = null

    fun flushNow(reason: String = "init") {
        lock.withLock {
            flushNowLocked(reason)
        }
    }

    fun scheduleDeferredClose(closeAction: () -> Unit) {
        val jobToStart = lock.withLock {
            flushNowLocked(reason = "superseded")
            lateinit var entry: PendingClose
            val job = scope.launch(start = CoroutineStart.LAZY) {
                delay(delayDuration)
                lock.withLock {
                    if (pending === entry) {
                        pending = null
                        runCloseAction(closeAction, reason = "delay")
                    }
                }
            }
            entry = PendingClose(job, closeAction)
            pending = entry
            job
        }
        jobToStart.start()
    }

    private fun flushNowLocked(reason: String) {
        val entry = pending ?: return
        pending = null
        entry.job.cancel()
        runCloseAction(entry.closeAction, reason)
    }

    private fun runCloseAction(closeAction: () -> Unit, reason: String) {
        Logger.i(tag, "Closing deferred resource (via $reason)")
        try {
            closeAction()
        } catch (e: Exception) {
            if (e is CancellationException) throw e
            Logger.e(tag, "Error closing deferred resource (via $reason)", e)
        }
    }
}
