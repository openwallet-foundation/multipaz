package org.multipaz.bthci

import kotlinx.coroutines.CancellationException
import kotlinx.io.IOException
import kotlinx.io.bytestring.ByteString

/**
 * Abstraction for reading and writing H4-framed Bluetooth HCI packets (`0x01` Command,
 * `0x02` ACL Data, `0x04` Event).
 */
interface HciPacketIo {
    /**
     * Reads the next H4-framed HCI packet from the controller, or returns `null` if closed.
     *
     * @return the next H4-framed HCI packet, or `null` if the transport is closed.
     * @throws IOException if reading from the underlying HCI transport fails.
     * @throws CancellationException if the coroutine is cancelled.
     */
    @Throws(IOException::class, CancellationException::class)
    suspend fun readPacket(): ByteString?

    /**
     * Writes an H4-framed HCI packet to the controller.
     *
     * @param packet the H4-framed HCI packet to write.
     * @throws IOException if writing to the underlying HCI transport fails.
     * @throws CancellationException if the coroutine is cancelled.
     */
    @Throws(IOException::class, CancellationException::class)
    suspend fun writePacket(packet: ByteString)

    /**
     * Whether the underlying transport keeps its descriptor open across [close] calls for reuse.
     */
    val keepsDescriptorOpenOnClose: Boolean
        get() = false

    /**
     * Whether [BleHciEngine] should issue `HCI_Reset` and await `HCI_Command_Complete` before
     * calling [close] so the controller cleanly stops advertising, scanning, and connections.
     *
     * Defaults to [keepsDescriptorOpenOnClose].
     */
    val requiresControllerResetOnClose: Boolean
        get() = keepsDescriptorOpenOnClose

    /**
     * Notifies the transport that `HCI_Reset` has already been executed and acknowledged prior to [close].
     */
    fun markControllerResetCompleted() {}

    /**
     * Closes the underlying HCI transport and unblocks any pending [readPacket] call.
     */
    fun close()
}
