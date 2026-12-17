package org.multipaz.rpc.handler

import org.multipaz.cbor.DataItem
import kotlinx.coroutines.delay
import kotlin.time.Duration.Companion.seconds

/** An interface to represent a long poll. */
interface RpcPoll {
    /**
     * Waits for an event/notification on one of the specified poll keys. If the wait exceeds
     * certain implementation-specific duration [TimeoutException] is thrown. Otherwise the
     * index of the receiving poll and notification payload is returned. In addition,
     * consumeToken passed to the next [poll] call serves as an indication that the
     * notification was processed by the caller and should not be returned again.
     *
     * @param consumeToken token passed from the previous [poll] call indicating that its
     *   notification was processed.
     * @param pollKeys list of [PollKey]s to wait for notifications on.
     * @return a [PollResult] with the next consume token, receiving [pollKeys] index, and
     *   notification payload.
     */
    suspend fun poll(consumeToken: String, pollKeys: List<PollKey>): PollResult

    /**
     * Identifies a backend RPC object to poll for notifications.
     */
    data class PollKey(
        /** Target RPC endpoint name. */
        val target: String,
        /** Opaque CBOR [DataItem] identifying the backend object state. */
        val opaqueState: DataItem
    )

    /**
     * Notification result returned by [poll].
     */
    data class PollResult(
        /** Token to pass to the next [poll] call to acknowledge receipt of this notification. */
        val consumeToken: String,
        /** Zero-based index into `pollKeys` identifying the object that produced the notification. */
        val index: Int,
        /** CBOR [DataItem] payload of the notification. */
        val notification: DataItem
    )

    /**
     * Exception thrown by [poll] when no notification arrives before the poll timeout expires.
     */
    class TimeoutException : Exception()

    companion object {
        /** An [RpcPoll] implementation that emits no notifications and times out after 1 second. */
        val SILENT = object : RpcPoll {
            override suspend fun poll(consumeToken: String, pollKeys: List<PollKey>): PollResult {
                delay(1.seconds)
                throw TimeoutException()
            }
        }
    }
}