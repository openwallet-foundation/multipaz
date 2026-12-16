package org.multipaz.nfc

import org.multipaz.util.appendUInt16
import org.multipaz.util.getUInt16
import org.multipaz.util.putUInt16
import kotlinx.coroutines.delay
import kotlinx.io.bytestring.ByteString
import kotlinx.io.bytestring.ByteStringBuilder
import kotlinx.io.bytestring.append
import kotlinx.io.bytestring.buildByteString
import org.multipaz.util.Logger
import org.multipaz.util.wrapAsByteStringUnsafe
import kotlin.math.min
import kotlin.time.Duration

/**
 * Class representing a ISO/IEC 14443-4 tag.
 *
 * This is an abstract super class intended for OS-specific code to implement the [transceive] method.
 *
 * Once you're done with the tag, [close] must be called to release all resources.
 */
abstract class NfcIsoTag {

    /**
     * The maximum size of an APDU that can be sent via [transceive].
     *
     * This varies depending on the NFC tag reader hardware.
     */
    abstract val maxTransceiveLength: Int

    internal fun effectiveCommandDataFieldMaxLength(peerMaxLength: Long): Int {
        val maxForTag = maxTransceiveLength - CommandApdu.MAX_OVERHEAD_SIZE
        require(maxForTag > 0) {
            "maxTransceiveLength ($maxTransceiveLength) must be greater than ${CommandApdu.MAX_OVERHEAD_SIZE}"
        }
        require(peerMaxLength > 0L) {
            "peerMaxLength ($peerMaxLength) must be positive"
        }
        return minOf(
            maxForTag.toLong(),
            peerMaxLength,
            CommandApdu.MAX_COMMAND_DATA_FIELD_LENGTH.toLong()
        ).toInt()
    }

    internal fun effectiveResponseDataFieldMaxLength(peerMaxLength: Long): Int {
        val maxForTag = maxTransceiveLength - CommandApdu.MAX_OVERHEAD_SIZE
        require(maxForTag > 0) {
            "maxTransceiveLength ($maxTransceiveLength) must be greater than ${CommandApdu.MAX_OVERHEAD_SIZE}"
        }
        require(peerMaxLength > 0L) {
            "peerMaxLength ($peerMaxLength) must be positive"
        }
        return minOf(
            maxForTag.toLong(),
            peerMaxLength,
            CommandApdu.MAX_RESPONSE_DATA_FIELD_LENGTH.toLong()
        ).toInt()
    }

    /**
     * Sends an APDU to the tag and waits for a response APDU.
     *
     * @param command the [CommandApdu] to send.
     * @return the [ResponseApdu] which was received.
     * @throws NfcTagLostException if the tag was lost.
     */
    abstract suspend fun transceive(command: CommandApdu): ResponseApdu

    /**
     * Closes the tag and releases all resources.
     */
    abstract suspend fun close()

    /**
     * Closes the tag and releases all resources, reporting that the interaction failed.
     *
     * On platforms where the operating system draws the scanning dialog, such as iOS, the dialog is
     * dismissed showing [errorMessage] with an error indication instead of a success indication. On
     * other platforms this is the same as [close].
     *
     * @param errorMessage the message to show in the dialog.
     */
    open suspend fun close(errorMessage: String) {
        close()
    }

    /**
     * Updates the message in the Scan NFC dialog
     *
     * @param message the new message to show.
     */
    abstract suspend fun updateDialogMessage(message: String)

    /**
     * Selects an application according to ISO 7816-4 clause 11.2.2.
     *
     * @param applicationId the application to select, e.g. [Nfc.NDEF_APPLICATION_ID].
     * @return the response APDU.
     * @throws NfcCommandFailedException if the command fails.
     */
    suspend fun selectApplication(applicationId: ByteString): ResponseApdu =
        selectApplication(
            applicationId = applicationId,
            p2 = Nfc.INS_SELECT_P2_APPLICATION,
            le = 0,
        )

    /**
     * Selects an application according to ISO 7816-4 clause 11.2.2 with explicit `P2` and `Le` values.
     *
     * @param applicationId the application to select, e.g. [Nfc.ISO_MDOC_NFC_DATA_TRANSFER_APPLICATION_ID].
     * @param p2 parameter byte 2 (e.g. [Nfc.INS_SELECT_P2_APPLICATION] or [Nfc.INS_SELECT_P2_NO_RESPONSE_DATA]).
     * @param le maximum expected length of response data field (`0` to omit `Le`, `0x100` for short `Le = 0x00`).
     * @return the response APDU.
     * @throws NfcCommandFailedException if the command fails.
     */
    suspend fun selectApplication(
        applicationId: ByteString,
        p2: Int,
        le: Int,
    ): ResponseApdu {
        // ISO 7816-4 clause 11.2.2
        val response = transceive(
            CommandApdu(
                cla = 0,
                ins = Nfc.INS_SELECT,
                p1 = Nfc.INS_SELECT_P1_APPLICATION,
                p2 = p2,
                payload = applicationId,
                le = le
            )
        )
        if (response.status != Nfc.RESPONSE_STATUS_SUCCESS) {
            throw NfcCommandFailedException("Error selecting application, status ${response.statusHexString}", response.status)
        }
        return response
    }

    /**
     * Selects a file according to ISO 7816-4 clause 11.2.2.
     *
     * @param fileId the identifier for the file to select, e.g. [Nfc.NDEF_CAPABILITY_CONTAINER_FILE_ID].
     * @throws NfcCommandFailedException if the command fails.
     */
    suspend fun selectFile(fileId: Int) {
        //
        val response = transceive(
            CommandApdu(
                cla = 0,
                ins = Nfc.INS_SELECT,
                p1 = Nfc.INS_SELECT_P1_FILE,
                p2 = Nfc.INS_SELECT_P2_FILE,
                payload = buildByteString { appendUInt16(fileId) },
                le = 0
            )
        )
        if (response.status != Nfc.RESPONSE_STATUS_SUCCESS) {
            throw NfcCommandFailedException("Error selecting file, status ${response.statusHexString}", response.status)
        }
    }

    /**
     * Reads binary data according to ISO 7816-4 clause 11.3.3.
     *
     * @param offset offset of where to read from.
     * @param length amount of data to read, must be positive.
     * @return the data which was read.
     * @throws NfcCommandFailedException if the command fails.
     */
    suspend fun readBinary(offset: Int, length: Int): ByteArray {
        require(length > 0) { "Length must be positive" }
        require(offset in 0..0xffff) { "Offset must be between 0 and 0x10000" }
        val response = transceive(
            CommandApdu(
                cla = 0,
                ins = Nfc.INS_READ_BINARY,
                p1 = offset / 0x100,
                p2 = offset.and(0xff),
                payload = ByteString(),
                le = length
            )
        )
        if (response.status != Nfc.RESPONSE_STATUS_SUCCESS) {
            throw NfcCommandFailedException("Error READ BINARY, status ${response.statusHexString}", response.status)
        }
        return response.payload.toByteArray()
    }

    /**
     * Updates binary data according to ISO 7816-4 clause 11.3.5.
     *
     * @param offset offset of where to update data.
     * @param data the data to write, cannot be larger than 255 bytes.
     * @throws NfcCommandFailedException if the command fails.
     */
    suspend fun updateBinary(offset: Int, data: ByteArray) {
        require(data.isNotEmpty()) { "Data to write must be non-empty" }
        require(data.size < 256) { "Data cannot be larger than 255 bytes" }

        //
        val response = transceive(
            CommandApdu(
                cla = 0,
                ins = 0xd6,
                p1 = offset / 0x100,
                p2 = offset.and(0xff),
                payload = ByteString(data),
                le = 0
            )
        )
        if (response.status != Nfc.RESPONSE_STATUS_SUCCESS) {
            throw NfcCommandFailedException("Error UPDATE BINARY, status ${response.statusHexString}", response.status)
        }
    }

    /**
     * Reads NDEF data according to NFC Forum Type 4 Tag section 7.5.4.
     *
     * @param wtInt Minimum waiting time as per NFC Forum Tag NDEF Exchange Protocol section 4.1.6.
     * @param nWait Maximum number of waiting time extensions as per NFC Forum Tag NDEF Exchange Protocol section 4.1.7.
     * @return the message that was read.
     */
    suspend fun ndefReadMessage(
        wtInt: Int = 0,
        nWait: Int = 0
    ): NdefMessage = ndefReadMessage(
        wtInt = wtInt,
        nWait = nWait,
        maxLe = CommandApdu.MAX_RESPONSE_DATA_FIELD_LENGTH,
    )

    internal suspend fun ndefReadMessage(
        wtInt: Int = 0,
        nWait: Int = 0,
        maxLe: Int,
    ): NdefMessage {
        val maxChunkLen = effectiveResponseDataFieldMaxLength(maxLe.toLong())
        var nWaitCounter = nWait
        var replyLen: Int
        do {
            replyLen = readBinary(0x0000, 2).getUInt16(0).toInt()
            if (replyLen > 0) {
                break
            }

            // As per [TNEP] 4.1.7 if the tag sends an empty NDEF message it means that
            // it's requesting extra time... honor this if we can.
            if (nWaitCounter > 0) {
                val tWait = Duration.fromWtInt(wtInt)
                delay(tWait)
                nWaitCounter--
            } else {
                throw IllegalStateException("NDEF message with length 0 but no time extensions left")
            }
        } while (true)
        if (replyLen <= maxChunkLen) {
            return NdefMessage.fromEncoded(readBinary(2, replyLen))
        }
        val builder = ByteStringBuilder()
        var offset = 2
        var remaining = replyLen
        while (remaining > 0) {
            val toRead = min(remaining, maxChunkLen)
            val chunk = readBinary(offset, toRead)
            check(chunk.isNotEmpty()) { "READ BINARY returned empty data while $remaining bytes remained" }
            check(chunk.size <= remaining) {
                "READ BINARY returned ${chunk.size} bytes, exceeding remaining $remaining bytes"
            }
            builder.append(chunk)
            offset += chunk.size
            remaining -= chunk.size
        }
        return NdefMessage.fromEncoded(builder.toByteString().toByteArray())
    }

    /**
     * Exchanges NDEF messages according to NFC Forum Tag NDEF Exchange Protocol section 5.
     *
     * @param ndefMessage the message to write.
     * @param wtInt Minimum waiting time as per NFC Forum Tag NDEF Exchange Protocol section 4.1.6.
     * @param nWait Maximum number of waiting time extensions as per NFC Forum Tag NDEF Exchange Protocol section 4.1.7.
     * @param onMessageSent Optional callback to make when the message has been sent.
     * @return the message which was read.
     */
    suspend fun ndefTransact(
        ndefMessage: NdefMessage,
        wtInt: Int,
        nWait: Int,
        onMessageSent: (suspend () -> Unit)? = null
    ): NdefMessage = ndefTransact(
        ndefMessage = ndefMessage,
        wtInt = wtInt,
        nWait = nWait,
        maxLc = 255,
        maxLe = CommandApdu.MAX_RESPONSE_DATA_FIELD_LENGTH,
        onMessageSent = onMessageSent,
    )

    internal suspend fun ndefTransact(
        ndefMessage: NdefMessage,
        wtInt: Int,
        nWait: Int,
        maxLc: Int,
        maxLe: Int,
        onMessageSent: (suspend () -> Unit)? = null
    ): NdefMessage {
        require(maxLc > 0) { "maxLc ($maxLc) must be positive" }
        effectiveResponseDataFieldMaxLength(maxLe.toLong())
        val maxUpdateDataSize = minOf(
            255,
            maxTransceiveLength - CommandApdu.SHORT_COMMAND_DATA_OVERHEAD_SIZE,
            maxLc
        )
        require(maxUpdateDataSize >= 2) {
            "Effective UPDATE BINARY data size ($maxUpdateDataSize) must be at least 2"
        }

        val encodedNdefMessage = ndefMessage.encode()
        Logger.dHex(TAG, "ndefTransact: Sending NDEF message", encodedNdefMessage.wrapAsByteStringUnsafe())

        // See Type 4 Tag Technical Specification Version 1.2 section 7.5.5 NDEF Write Procedure
        // for how this is done.

        // Check to see if we can merge the three UPDATE_BINARY messages into a single message.
        // This is allowed as per [T4T] 7.5.5 NDEF Write Procedure:
        //
        //   If the entire NDEF Message can be written with a single UPDATE_BINARY
        //   Command, the Reader/Writer MAY write NLEN and ENLEN (Symbol 6), as
        //   well as the entire NDEF Message (Symbol 5) using a single
        //   UPDATE_BINARY Command. In this case the Reader/Writer SHALL
        //   proceed to Symbol 5 and merge Symbols 5 and 6 operations into a single
        //   UPDATE_BINARY Command.
        //
        // For debugging, this optimization can be turned off by setting this to |true|:
        if (!NDEF_TRANSACT_BYPASS_UPDATE_BINARY_OPTIMIZATION && encodedNdefMessage.size + 2 <= maxUpdateDataSize) {
            updateBinary(
                0, buildByteString { appendUInt16(encodedNdefMessage.size).append(encodedNdefMessage) }.toByteArray()
            )
        } else {
            // First command is UPDATE_BINARY to reset length
            updateBinary(0, buildByteString { appendUInt16(0) }.toByteArray())

            // Subsequent commands are UPDATE_BINARY with payload, chopped into bits no longer
            // than maxUpdateDataSize bytes each
            var offset = 0
            var remaining = encodedNdefMessage.size
            while (remaining > 0) {
                val numBytesToWrite = remaining.coerceAtMost(maxUpdateDataSize)
                val bytesToWrite = encodedNdefMessage.copyOfRange(offset, offset + numBytesToWrite)
                updateBinary(offset + 2, bytesToWrite)
                remaining -= numBytesToWrite
                offset += numBytesToWrite
            }

            // Final command is UPDATE_BINARY to write the length
            updateBinary(
                0, buildByteString { appendUInt16(encodedNdefMessage.size) }.toByteArray()
            )
        }
        val tWait = Duration.fromWtInt(wtInt)
        delay(tWait)

        if (onMessageSent != null) {
            onMessageSent()
        }

        // Now read NDEF file...
        val responseMessage = ndefReadMessage(wtInt = wtInt, nWait = nWait, maxLe = maxLe)
        if (Logger.isDebugEnabled) {
            Logger.dHex(TAG, "ndefTransact: Received NDEF message", responseMessage.encode().wrapAsByteStringUnsafe())
        }
        return responseMessage
    }

    companion object {
        private const val TAG = "NfcIsoTag"

        // Only used for debugging
        private const val NDEF_TRANSACT_BYPASS_UPDATE_BINARY_OPTIMIZATION = false
    }
}

