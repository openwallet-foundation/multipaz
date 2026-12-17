package org.multipaz.mdoc.transport

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.io.bytestring.ByteString
import kotlinx.io.bytestring.ByteStringBuilder
import kotlinx.io.bytestring.append
import kotlinx.io.bytestring.buildByteString
import kotlinx.io.bytestring.isNotEmpty
import org.multipaz.mdoc.connectionmethod.MdocConnectionMethod
import org.multipaz.mdoc.role.MdocRole
import org.multipaz.nfc.CommandApdu
import org.multipaz.nfc.Nfc
import org.multipaz.nfc.NfcCommandFailedException
import org.multipaz.nfc.NfcIsoTag
import org.multipaz.nfc.ResponseApdu
import org.multipaz.util.ByteDataReader
import org.multipaz.util.Logger
import org.multipaz.util.appendByteString
import org.multipaz.util.appendUInt16
import org.multipaz.util.appendUInt8
import kotlin.math.min
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds

/**
 * Transport for ISO/IEC 18013-5:2021 NFC data transfer on the mdoc reader side.
 *
 * Call [setTag] to provide the [NfcIsoTag] before calling [open].
 *
 * @property role the [MdocRole] for this transport.
 * @param options options configuring the transport behavior.
 * @property connectionMethod the [MdocConnectionMethod.Nfc] associated with this transport.
 */
class NfcTransportMdocReader(
    override val role: MdocRole,
    private val options: MdocTransportOptions,
    override val connectionMethod: MdocConnectionMethod.Nfc
) : MdocTransport() {
    companion object {
        private const val TAG = "NfcTransportMdocReader"
    }

    private val mutex = Mutex()

    private lateinit var tag: NfcIsoTag
    private var tagClosed = false

    private suspend fun closeTag() {
        if (!tagClosed && ::tag.isInitialized) {
            tagClosed = true
            withContext(NonCancellable) {
                tag.close()
            }
        }
    }

    private val _state = MutableStateFlow<State>(State.IDLE)
    override val state: StateFlow<State> = _state.asStateFlow()

    override val scanningTime: Duration?
        get() = null

    private var _bytesSent: Long = 0
    private var _bytesReceived: Long = 0
    private var _numMessagesSent: Int = 0
    private var _numMessagesReceived: Int = 0

    override val stats: MdocTransportStats
        get() = MdocTransportStats(
            transportType = MdocTransportType.NFC_DATA_TRANSFER_MODE,
            role = role,
            bytesSent = _bytesSent,
            bytesReceived = _bytesReceived,
            numMessagesSent = _numMessagesSent,
            numMessagesReceived = _numMessagesReceived,
        )

    override suspend fun advertise() {
    }

    private var commandDataFieldMaxLength: Int = connectionMethod.commandDataFieldMaxLength.toInt()
    private var responseDataFieldMaxLength: Int = connectionMethod.responseDataFieldMaxLength.toInt()

    /**
     * Set underlying [NfcIsoTag] to use
     *
     * @param tag the tag to use.
     */
    fun setTag(tag: NfcIsoTag) {
        this.tag = tag
        this.tagClosed = false
        commandDataFieldMaxLength = tag.effectiveCommandDataFieldMaxLength(
            connectionMethod.commandDataFieldMaxLength
        )
        responseDataFieldMaxLength = tag.effectiveResponseDataFieldMaxLength(
            connectionMethod.responseDataFieldMaxLength
        )
    }

    /**
     * Updates the message on the NFC scanning dialog
     *
     * @param message the message to show.
     */
    suspend fun updateDialogMessage(message: String) {
        tag.updateDialogMessage(message)
    }

    private var ioJob: Job? = null

    override suspend fun open(eSenderKeyBytes: ByteString) {
        mutex.withLock {
            check(_state.value == State.IDLE) { "Expected state IDLE, got ${_state.value}" }
            try {
                _state.value = State.CONNECTING
                tag.selectApplication(
                    applicationId = Nfc.ISO_MDOC_NFC_DATA_TRANSFER_APPLICATION_ID,
                    p2 = Nfc.INS_SELECT_P2_NO_RESPONSE_DATA,
                    le = 0,
                )
                _state.value = State.CONNECTED
            } catch (error: Exception) {
                failTransport(error)
                throw error.wrapUnlessCancellationException("Failed while opening transport")
            }
        }

        ioJob = CoroutineScope(currentCoroutineContext()).launch {
            try {
                for (messageToSend in writingQueue) {
                    val responseMessage = nfcTransceive(messageToSend)
                    incomingMessages.send(responseMessage)
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                Logger.i(TAG, "Error while waiting for message to send", e)
                e.printStackTrace()
                mutex.withLock {
                    failTransport(e)
                }
            }
        }
    }

    private val writingQueue = Channel<ByteString>(MAX_NFC_INCOMING_MESSAGES)
    private val incomingMessages = Channel<ByteString>(MAX_NFC_INCOMING_MESSAGES)

    override suspend fun sendMessage(message: ByteString) {
        mutex.withLock {
            check(_state.value == State.CONNECTED) { "Expected state CONNECTED, got ${_state.value}" }
            Logger.i(TAG, "sendMessage")
            if (message.isNotEmpty()) {
                _bytesSent += message.size
                _numMessagesSent += 1
            }
        }
        writingQueue.send(message)
    }

    private suspend fun nfcTransceive(message: ByteString): ByteString =
        tag.transceiveDo53Message(
            tag = TAG,
            message = message,
            commandDataFieldMaxLength = commandDataFieldMaxLength,
            responseDataFieldMaxLength = responseDataFieldMaxLength,
        )

    override suspend fun waitForMessage(): ByteString {
        mutex.withLock {
            if (_state.value == State.FAILED) {
                throw MdocTransportException("Transport already failed")
            }
            check(_state.value == State.CONNECTED) { "Expected state CONNECTED, got ${_state.value}" }
            Logger.i(TAG, "waitForMessage")
        }
        try {
            val msg = incomingMessages.receive()
            if (msg.isNotEmpty()) {
                _bytesReceived += msg.size
                _numMessagesReceived += 1
            }
            return msg
        } catch (error: CancellationException) {
            throw error
        } catch (error: Exception) {
            if (_state.value == State.CLOSED) {
                throw MdocTransportClosedException("Transport was closed while waiting for message")
            } else {
                mutex.withLock {
                    failTransport(error)
                }
                throw MdocTransportException("Failed while waiting for message", error)
            }
        }
    }

    override suspend fun close() {
        val jobToJoin = mutex.withLock {
            if (_state.value == State.FAILED || _state.value == State.CLOSED) {
                closeTag()
                return
            }
            Logger.i(TAG, "close")
            writingQueue.close()
            ioJob
        }
        if (jobToJoin != null) {
            withTimeoutOrNull(500.milliseconds) {
                jobToJoin.join()
            }
        }
        mutex.withLock {
            if (_state.value == State.FAILED || _state.value == State.CLOSED) {
                closeTag()
                return
            }
            ioJob?.cancel()
            ioJob = null
            incomingMessages.close()
            closeTag()
            _state.value = State.CLOSED
        }
    }

    private var inError = false

    private suspend fun failTransport(error: Throwable) {
        check(mutex.isLocked) { "failTransport called without holding lock" }
        inError = true
        if (_state.value == State.FAILED || _state.value == State.CLOSED) {
            return
        }
        Logger.w(TAG, "Failing transport with error", error)
        Error().printStackTrace()
        incomingMessages.close(error)
        closeTag()
        ioJob?.cancel()
        ioJob = null
        incomingMessages.close()
        _state.value = State.FAILED
    }

}

internal const val MAX_NFC_MESSAGE_BYTES = 16 * 1024 * 1024
internal const val MAX_NFC_INCOMING_MESSAGES = 64
private const val MAX_GET_RESPONSE_ITERATIONS = 65536

internal suspend fun NfcIsoTag.transceiveDo53Message(
    tag: String,
    message: ByteString,
    commandDataFieldMaxLength: Int,
    responseDataFieldMaxLength: Int,
    onMessageSent: (suspend () -> Unit)? = null,
): ByteString {
    check(commandDataFieldMaxLength > 0 && responseDataFieldMaxLength > 0) {
        "Invalid APDU max lengths: cmd=$commandDataFieldMaxLength, resp=$responseDataFieldMaxLength"
    }
    val encMessage = encapsulateInDo53(message)
    val offsets = 0 until encMessage.size step commandDataFieldMaxLength
    var lastEnvelopeResponse: ResponseApdu? = null
    for (offset in offsets) {
        val moreDataComing = (offset != offsets.last)
        val size = min(commandDataFieldMaxLength, encMessage.size - offset)
        val le = if (!moreDataComing) responseDataFieldMaxLength else 0
        val response = transceive(
            CommandApdu(
                cla = if (moreDataComing) Nfc.CLA_CHAIN_NOT_LAST else Nfc.CLA_CHAIN_LAST,
                ins = Nfc.INS_ENVELOPE,
                p1 = 0x00,
                p2 = 0x00,
                payload = encMessage.substring(offset, offset + size),
                le = le
            )
        )
        if (response.status != Nfc.RESPONSE_STATUS_SUCCESS && response.status.and(0xff00) != 0x6100) {
            throw NfcCommandFailedException(
                "Unexpected ENVELOPE status ${response.statusHexString}",
                response.status
            )
        }
        lastEnvelopeResponse = response
    }
    Logger.i(tag, "Successfully sent message, waiting for response")
    onMessageSent?.invoke()

    check(lastEnvelopeResponse != null)
    if (lastEnvelopeResponse.payload.size > MAX_NFC_MESSAGE_BYTES) {
        throw IllegalStateException(
            "Incoming NFC response exceeds maximum size ($MAX_NFC_MESSAGE_BYTES bytes)"
        )
    }
    val encapsulatedMessageBuilder = ByteStringBuilder()
    encapsulatedMessageBuilder.append(lastEnvelopeResponse.payload)
    if (lastEnvelopeResponse.status == Nfc.RESPONSE_STATUS_SUCCESS) {
        Logger.i(tag, "Entire response fits")
    } else {
        var leForGetResponse = responseDataFieldMaxLength
        if (lastEnvelopeResponse.status.and(0xff) != 0) {
            leForGetResponse = min(lastEnvelopeResponse.status.and(0xff), responseDataFieldMaxLength)
        }
        var iterations = 0
        while (true) {
            if (++iterations > MAX_GET_RESPONSE_ITERATIONS) {
                throw IllegalStateException(
                    "Exceeded max GET RESPONSE iterations ($MAX_GET_RESPONSE_ITERATIONS)"
                )
            }
            Logger.i(tag, "Sending GET RESPONSE")
            val response = transceive(
                CommandApdu(
                    cla = 0x00,
                    ins = Nfc.INS_GET_RESPONSE,
                    p1 = 0x00,
                    p2 = 0x00,
                    payload = ByteString(),
                    le = leForGetResponse
                )
            )
            if (encapsulatedMessageBuilder.size + response.payload.size > MAX_NFC_MESSAGE_BYTES) {
                throw IllegalStateException(
                    "Incoming NFC response exceeds maximum size ($MAX_NFC_MESSAGE_BYTES bytes)"
                )
            }
            encapsulatedMessageBuilder.append(response.payload)
            if (response.status == Nfc.RESPONSE_STATUS_SUCCESS) {
                break
            } else if (response.status.and(0xff00) == 0x6100) {
                if (response.payload.size == 0) {
                    throw NfcCommandFailedException(
                        "Peer returned chaining status ${response.statusHexString} with empty payload",
                        response.status
                    )
                }
                leForGetResponse = if (response.status == 0x6100) {
                    responseDataFieldMaxLength
                } else {
                    min(response.status.and(0xff), responseDataFieldMaxLength)
                }
            } else {
                throw NfcCommandFailedException(
                    "Unexpected GET RESPONSE status ${response.statusHexString}",
                    response.status
                )
            }
        }
    }
    return extractFromDo53(encapsulatedMessageBuilder.toByteString())
}

internal fun extractFromDo53(encapsulatedData: ByteString): ByteString {
    check(encapsulatedData.size >= 2) {
        "DO53 length ${encapsulatedData.size}, expected at least 2"
    }
    with (ByteDataReader(encapsulatedData)) {
        val tag = getUInt8()
        check(tag == 0x53.toUByte()) { "DO53 first byte is $tag, expected 0x53" }

        val length = getUInt8()
        check(length <= 0x83u) {
            "DO53 first byte of length is $length"
        }
        val newLength: Int = when (length.toUInt()) {
            0x80u -> throw IllegalStateException("DO53 first byte of length is 0x80")
            0x81u -> getUInt8().toInt()
            0x82u -> getUInt16().toInt()
            0x83u -> (getUInt8() * 0x10000u + getUInt16()).toInt()
            else -> length.toInt()
        }
        check(newLength <= MAX_NFC_MESSAGE_BYTES) {
            "DO53 length $newLength exceeds maximum $MAX_NFC_MESSAGE_BYTES"
        }
        if (newLength == 0) {
            return ByteString()
        }
        if (newLength != numBytesRemaining()) {
            throw IllegalStateException("Malformed BER-TLV encoding. " +
                    "Data length expected: $newLength, actual: ${numBytesRemaining()}")
        }
        return getByteString(newLength)
    }
}

internal fun encapsulateInDo53(data: ByteString): ByteString {
    return buildByteString {
        appendUInt8(0x53)
        if (data.size < 0x80) {
            appendUInt8(data.size)
        } else if (data.size < 0x100) {
            appendUInt8(0x81)
            appendUInt8(data.size)
        } else if (data.size < 0x10000) {
            appendUInt8(0x82)
            appendUInt16(data.size)
        } else if (data.size < 0x1000000) {
            appendUInt8(0x83)
            appendUInt8(data.size / 0x10000)
            appendUInt16(data.size.and(0xFFFF))
        } else {
            throw IllegalStateException("Data length cannot be bigger than 0x1000000")
        }
        appendByteString(data)
    }
}
