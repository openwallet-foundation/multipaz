package org.multipaz.mdoc.transport

import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.update
import kotlinx.io.IOException
import kotlinx.io.bytestring.ByteString

/**
 * Bounded incoming BLE message queue enforcing both a maximum message count and a maximum total
 * buffered byte budget across queued messages.
 */
internal class BoundedIncomingMessageQueue(
    maxMessages: Int = BleTransportConstants.MAX_INCOMING_MESSAGES,
    private val maxTotalBytes: Long = BleTransportConstants.MAX_QUEUED_INCOMING_BYTES,
) {
    private data class QueueState(
        val queuedBytes: Long = 0L,
        val closed: Boolean = false,
    )

    private val channel = Channel<ByteString>(maxMessages)
    private val state = MutableStateFlow(QueueState())

    /**
     * Attempts to enqueue [message] without suspending.
     *
     * Returns `false` if the queue is closed, the message count limit is reached, or adding
     * [message] would exceed [maxTotalBytes].
     */
    fun tryEnqueue(message: ByteString): Boolean {
        val size = message.size.toLong()
        if (size > maxTotalBytes) {
            return false
        }
        while (true) {
            val current = state.value
            if (current.closed || current.queuedBytes + size > maxTotalBytes) {
                return false
            }
            if (state.compareAndSet(current, current.copy(queuedBytes = current.queuedBytes + size))) {
                break
            }
        }
        if (!channel.trySend(message).isSuccess) {
            releaseReservation(size)
            return false
        }
        return true
    }

    /**
     * Suspends until [size] bytes are available within [maxTotalBytes] and reserves that capacity
     * for a subsequent [sendReserved] call.
     */
    suspend fun reserveForSend(size: Long) {
        require(size >= 0L) { "Size must be non-negative: $size" }
        if (size > maxTotalBytes) {
            throw IOException("Message size $size exceeds maximum queued incoming bytes $maxTotalBytes")
        }
        while (true) {
            val current = state.first { it.closed || it.queuedBytes + size <= maxTotalBytes }
            if (current.closed) {
                throw IllegalStateException("Incoming BLE message queue is closed")
            }
            if (state.compareAndSet(current, current.copy(queuedBytes = current.queuedBytes + size))) {
                return
            }
        }
    }

    /** Releases a previously reserved [size] bytes if [sendReserved] does not succeed. */
    fun releaseReservation(size: Long) {
        if (size <= 0L) {
            return
        }
        state.update { current ->
            current.copy(queuedBytes = (current.queuedBytes - size).coerceAtLeast(0L))
        }
    }

    /** Sends [message] whose byte size was already reserved via [reserveForSend]. */
    suspend fun sendReserved(message: ByteString) {
        channel.send(message)
    }

    /** Receives the next queued message and releases its byte budget. */
    suspend fun receive(): ByteString {
        val message = channel.receive()
        releaseReservation(message.size.toLong())
        return message
    }

    /** Closes the queue, drains any remaining buffered messages, and wakes any blocked senders. */
    fun close() {
        state.update { it.copy(closed = true) }
        channel.close()
        while (channel.tryReceive().isSuccess) {
            // Drain buffered messages so byte strings become eligible for GC immediately.
        }
        state.update { it.copy(queuedBytes = 0L, closed = true) }
    }
}
