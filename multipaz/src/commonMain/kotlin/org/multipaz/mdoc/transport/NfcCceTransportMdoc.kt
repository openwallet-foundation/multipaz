package org.multipaz.mdoc.transport

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.io.bytestring.ByteString
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.CborMap
import org.multipaz.mdoc.connectionmethod.MdocConnectionMethod
import org.multipaz.mdoc.role.MdocRole
import org.multipaz.nfc.NfcDeactivationReason
import org.multipaz.util.Logger
import kotlin.concurrent.Volatile
import kotlin.coroutines.cancellation.CancellationException
import kotlin.time.Duration

internal data class CceSessionMessageInfo(
    val seq: Int?,
    val disconnectNfc: Boolean,
)

internal fun parseCceSessionMessageInfo(message: ByteString): CceSessionMessageInfo {
    if (message.size == 0) {
        return CceSessionMessageInfo(seq = null, disconnectNfc = false)
    }
    return try {
        val item = Cbor.decode(message.toByteArray())
        if (item is CborMap) {
            val seqNum = item.getOrNull("seq")?.asNumber
            val seq = if (seqNum != null) {
                if (seqNum in 0L..Int.MAX_VALUE.toLong()) seqNum.toInt() else -1
            } else {
                null
            }
            val disconnectNfc = item.getOrNull("disconnectNfc")?.asBoolean ?: false
            CceSessionMessageInfo(seq = seq, disconnectNfc = disconnectNfc)
        } else {
            CceSessionMessageInfo(seq = null, disconnectNfc = false)
        }
    } catch (_: Exception) {
        CceSessionMessageInfo(seq = null, disconnectNfc = false)
    }
}

/**
 * Transport for ISO/IEC 18013-5 Second Edition NFC Concurrent Channel Engagement (CCE) on the mdoc side.
 *
 * @param sendMessageViaNfc a function to send a message via NFC, returns `false` if the NFC connection is no longer up.
 */
class NfcCceTransportMdoc(
    private val sendMessageViaNfc: suspend (message: ByteString) -> Boolean,
): MdocTransport() {
    companion object {
        private const val TAG = "NfcCceTransportMdoc"
        private const val MAX_TRACKED_SEQ_MESSAGES = 64
    }

    private val _state = MutableStateFlow<State>(State.IDLE)
    override val state: StateFlow<State> = _state.asStateFlow()

    private val _isNfcConnected = MutableStateFlow(true)

    /**
     * Whether the NFC connection is currently active.
     */
    val isNfcConnected: StateFlow<Boolean> = _isNfcConnected.asStateFlow()

    private var expectTransport: Boolean = false
    private var expectedConnectionMethod: MdocConnectionMethod? = null

    override val role: MdocRole
        get() = MdocRole.MDOC

    override val connectionMethod: MdocConnectionMethod?
        get() = transport?.connectionMethod ?: expectedConnectionMethod

    override val scanningTime: Duration?
        get() = null

    override suspend fun advertise() {}

    private var transport: MdocTransport? = null
    private var transportReady = false
    private var transportMessageBacklog = mutableListOf<ByteString>()
    private var transportListenMessageJob: Job? = null

    @Volatile
    private var disconnectNfcSent = false

    @Volatile
    private var disconnectNfcReceived = false

    /**
     * Whether the next outgoing session message should include `"disconnectNfc": true`
     * because the secondary transport is connected and NFC is still active.
     */
    val shouldSendDisconnectNfc: Boolean
        get() = transport != null && !disconnectNfcSent && !disconnectNfcReceived && _isNfcConnected.value

    /**
     * Sets whether a [setTransport] is expected to be called.
     *
     * @param expectTransport `true` if it's expected that [setTransport] will be called, `false` if not.
     * @param connectionMethod optional expected [MdocConnectionMethod] for the secondary transport.
     */
    fun setExpectTransport(
        expectTransport: Boolean,
        connectionMethod: MdocConnectionMethod? = null,
    ) {
        this.expectTransport = expectTransport
        if (connectionMethod != null) {
            this.expectedConnectionMethod = connectionMethod
        }
    }

    /**
     * Whether this CCE transport is operating in NFC-only mode without a secondary transport.
     */
    val isNfcOnly: Boolean
        get() = !expectTransport && transport == null && closedSecondaryStats == null

    @Volatile
    internal var isResponsePending = false
        private set

    @Volatile
    private var lastRetapMessage: ByteString? = null

    internal fun consumeLastRetapMessage(): ByteString? {
        val msg = lastRetapMessage
        lastRetapMessage = null
        return msg
    }

    @Volatile
    internal var numNfcReTaps: Int = 0
        private set

    /**
     * Marks that a response is pending transmission for the current request.
     */
    fun markResponsePending() {
        isResponsePending = true
    }

    /**
     * Called when a message has been received via NFC.
     *
     * @param message the message that was received.
     */
    suspend fun onMessageReceivedViaNfc(message: ByteString) {
        Logger.i(TAG, "Received message over NFC of length ${message.size}")
        if (!_isNfcConnected.value) {
            numNfcReTaps += 1
            addWarning(TransportWarning(TransportWarningCode.NFC_DISCONNECTED_WAITING_FOR_RETAP))
            if (isNfcOnly) {
                mutex.withLock {
                    receivedMessagesBySeq.clear()
                    maxReceivedSeq = -1
                }
            }
        }
        if (isResponsePending) {
            lastRetapMessage = message
            _isNfcConnected.value = true
            Logger.i(TAG, "Ignoring reader message of ${message.size} bytes received on re-tap while response is pending")
            return
        }
        _isNfcConnected.value = true
        conveyMessage(message, true)
    }

    /**
     * Called when a deactivation event on NFC has occurred.
     *
     * @param reason the reason for the deactivation event.
     */
    fun onNfcDeactivated(reason: NfcDeactivationReason) {
        _isNfcConnected.value = false
        // For NFC-only connections, leaving the field is expected during multi-tap presentment.
        // We do not fail the transport so the presentment session can resume when re-tapped.
    }

    /**
     * Called when the negotiated transport is connected.
     *
     * @param transport the negotiated transport which connected.
     */
    suspend fun setTransport(transport: MdocTransport) {
        val accepted = mutex.withLock {
            if (_state.value == State.CLOSED || _state.value == State.FAILED) {
                false
            } else {
                this.transport = transport
                true
            }
        }
        if (!accepted) {
            transport.close()
            return
        }
        while (true) {
            val backlog = mutex.withLock {
                if (_state.value == State.CLOSED || _state.value == State.FAILED) {
                    return
                }
                if (transportMessageBacklog.isEmpty()) {
                    transportReady = true
                    null
                } else {
                    val list = transportMessageBacklog.map { it.toByteArray() }
                    transportMessageBacklog.clear()
                    list
                }
            } ?: break
            Logger.i(TAG, "Connected to transport, sending backlog of ${backlog.size} messages")
            backlog.forEachIndexed { idx, message ->
                transport.sendMessage(message)
                Logger.i(TAG, "Sending message over Transport of length ${message.size} (backlog index $idx)")
                numSentViaTransport += 1
            }
        }

        val listenJob = CoroutineScope(Dispatchers.Default).launch {
            try {
                while (true) {
                    val message = transport.waitForMessage()
                    Logger.i(TAG, "Received message over Transport of length ${message.size}")
                    conveyMessage(ByteString(message), false)
                }
            } catch (e: Exception) {
                if (e is CancellationException) throw e
                Logger.e(TAG, "Caught exception while waiting for message on transport", e)
            }
        }
        val shouldClose = mutex.withLock {
            if (_state.value == State.CLOSED || _state.value == State.FAILED) {
                this.transport = null
                transportReady = false
                true
            } else {
                transportListenMessageJob = listenJob
                false
            }
        }
        if (shouldClose) {
            listenJob.cancel()
            transport.close()
        }
    }

    override suspend fun open(eSenderKeyBytes: ByteString) {
        mutex.withLock {
            check(_state.value == State.IDLE) { "Expected state IDLE, got ${_state.value}" }
            _state.value = State.CONNECTED
        }
    }

    private val mutex = Mutex()
    private val writingQueue = Channel<ByteString>(MAX_NFC_INCOMING_MESSAGES)
    private val incomingMessages = Channel<ByteString>(MAX_NFC_INCOMING_MESSAGES)
    private val receivedMessagesBySeq = mutableMapOf<Int, ByteString>()
    private var maxEvictedSeq: Int = -1
    private var maxReceivedSeq: Int = -1
    private var incomingMessagesNumViaNfc = 0
    private var incomingMessagesNumViaTransport = 0
    private var incomingMessagesNumConveyed = 0
    private var incomingMessagesNumConveyedWasViaNfc = 0
    private var incomingMessagesNumConveyedWasViaTransport = 0

    private var numSent = 0
    private var numSentViaNfc = 0
    private var numSentViaTransport = 0
    private var bytesSent = 0L
    private var bytesReceived = 0L
    @Volatile
    private var nfcDisconnected = false
    private val _warnings = MutableStateFlow<List<TransportWarning>>(emptyList())
    @Volatile
    private var closedSecondaryStats: MdocTransportStats? = null
    @Volatile
    private var closedSecondaryConnectionMethod: MdocConnectionMethod? = null

    internal fun addWarning(warning: TransportWarning) {
        _warnings.update { it + warning }
    }

    private fun resolveTransportType(secondaryStats: MdocTransportStats?): MdocTransportType {
        if (isNfcOnly) {
            return MdocTransportType.NFC_CCE_NFC_ONLY
        }
        when (secondaryStats?.transportType) {
            MdocTransportType.MDOC_CENTRAL_CLIENT_MODE -> return MdocTransportType.NFC_CCE_MDOC_CENTRAL_CLIENT_MODE
            MdocTransportType.MDOC_PERIPHERAL_SERVER_MODE -> return MdocTransportType.NFC_CCE_MDOC_PERIPHERAL_SERVER_MODE
            else -> {}
        }
        val cm = transport?.connectionMethod
            ?: closedSecondaryConnectionMethod
            ?: expectedConnectionMethod
        if (cm is MdocConnectionMethod.Ble) {
            if (cm.isMdocCentral) {
                return MdocTransportType.NFC_CCE_MDOC_CENTRAL_CLIENT_MODE
            }
            if (cm.isMdocPeripheral) {
                return MdocTransportType.NFC_CCE_MDOC_PERIPHERAL_SERVER_MODE
            }
        }
        return MdocTransportType.OTHER
    }

    /**
     * Statistics about the [NfcCceTransportMdoc].
     */
    override val stats: MdocTransportStats
        get() {
            val secondaryStats = transport?.stats ?: closedSecondaryStats
            return MdocTransportStats(
                transportType = resolveTransportType(secondaryStats),
                role = role,
                bytesSent = bytesSent,
                bytesReceived = bytesReceived,
                numMessagesSent = numSent,
                numMessagesReceived = incomingMessagesNumConveyed,
                warnings = (_warnings.value + (secondaryStats?.warnings ?: emptyList())).distinct(),
                bleScanningTime = secondaryStats?.bleScanningTime,
                bleConnectingTime = secondaryStats?.bleConnectingTime,
                bleUsingL2cap = secondaryStats?.bleUsingL2cap,
                bleL2capPsmInEngagement = secondaryStats?.bleL2capPsmInEngagement,
                bleUsedPeripheralAddress = secondaryStats?.bleUsedPeripheralAddress,
                bleNegotiatedMtu = secondaryStats?.bleNegotiatedMtu,
                bleMtuInferredFromWrite = secondaryStats?.bleMtuInferredFromWrite,
                bleNumScanRestarts = secondaryStats?.bleNumScanRestarts,
                bleNumGattConnectRetries = secondaryStats?.bleNumGattConnectRetries,
                bleNumMtuRequestRetries = secondaryStats?.bleNumMtuRequestRetries,
                bleNumServiceDiscoveryRetries = secondaryStats?.bleNumServiceDiscoveryRetries,
                bleNumCharacteristicDiscoveryRetries = secondaryStats?.bleNumCharacteristicDiscoveryRetries,
                bleNumCharacteristicReadRetries = secondaryStats?.bleNumCharacteristicReadRetries,
                bleNumDescriptorWriteRetries = secondaryStats?.bleNumDescriptorWriteRetries,
                bleNumL2capConnectRetries = secondaryStats?.bleNumL2capConnectRetries,
                bleNumChunksSent = secondaryStats?.bleNumChunksSent,
                bleNumChunksReceived = secondaryStats?.bleNumChunksReceived,
                nfcHybridNumSentViaNfc = numSentViaNfc,
                nfcHybridNumSentViaTransport = numSentViaTransport,
                nfcHybridNumReceivedFirstOnNfc = incomingMessagesNumConveyedWasViaNfc,
                nfcHybridNumReceivedFirstOnTransport = incomingMessagesNumConveyedWasViaTransport,
                nfcDisconnectedDuringTransaction = nfcDisconnected,
            )
        }

    private suspend fun conveyMessage(message: ByteString, fromNfc: Boolean) {
        if (message.size > MAX_NFC_MESSAGE_BYTES) {
            val err = MdocTransportException(
                "Received CCE message exceeding max size (${message.size} > $MAX_NFC_MESSAGE_BYTES)"
            )
            mutex.withLock {
                failTransport(err)
            }
            throw err
        }
        val info = parseCceSessionMessageInfo(message)
        if (info.seq != null && info.seq < 0) {
            val err = MdocTransportException("Received CCE message with invalid seq=${info.seq}")
            mutex.withLock {
                failTransport(err)
            }
            throw err
        }
        val shouldConveyMessage = mutex.withLock {
            if (info.disconnectNfc) {
                disconnectNfcReceived = true
            }
            if (info.seq != null) {
                if (info.seq > maxReceivedSeq) {
                    maxReceivedSeq = info.seq
                }
                // Confirm receipt of any queued messages with a lower sequence number (Clause 9.5.5 Note 1)
                transportMessageBacklog.removeAll { queued ->
                    val queuedSeq = parseCceSessionMessageInfo(queued).seq
                    queuedSeq != null && queuedSeq < maxReceivedSeq
                }
                val existing = receivedMessagesBySeq[info.seq]
                if (existing != null) {
                    if (fromNfc) {
                        incomingMessagesNumViaNfc += 1
                    } else {
                        incomingMessagesNumViaTransport += 1
                    }
                    if (existing != message) {
                        val err = MdocTransportException(
                            "Received non-identical messages with seq=${info.seq} on NFC and secondary transport"
                        )
                        failTransport(err)
                        throw err
                    }
                    false
                } else if (info.seq <= maxEvictedSeq) {
                    val err = MdocTransportException("Received stale CCE message seq=${info.seq}")
                    failTransport(err)
                    throw err
                } else {
                    if (receivedMessagesBySeq.size >= MAX_TRACKED_SEQ_MESSAGES) {
                        receivedMessagesBySeq.keys.minOrNull()?.let { minSeq ->
                            receivedMessagesBySeq.remove(minSeq)
                            if (minSeq > maxEvictedSeq) {
                                maxEvictedSeq = minSeq
                            }
                        }
                    }
                    receivedMessagesBySeq[info.seq] = message
                    if (fromNfc) {
                        incomingMessagesNumViaNfc += 1
                        incomingMessagesNumConveyedWasViaNfc += 1
                    } else {
                        incomingMessagesNumViaTransport += 1
                        incomingMessagesNumConveyedWasViaTransport += 1
                    }
                    incomingMessagesNumConveyed += 1
                    if (message.size > 0) {
                        bytesReceived += message.size
                    }
                    true
                }
            } else {
                val shouldConvey = if (fromNfc) {
                    incomingMessagesNumViaNfc++ == incomingMessagesNumConveyed
                } else {
                    incomingMessagesNumViaTransport++ == incomingMessagesNumConveyed
                }
                if (shouldConvey) {
                    incomingMessagesNumConveyed += 1
                    if (fromNfc) {
                        incomingMessagesNumConveyedWasViaNfc += 1
                    } else {
                        incomingMessagesNumConveyedWasViaTransport += 1
                    }
                    if (message.size > 0) {
                        bytesReceived += message.size
                    }
                }
                shouldConvey
            }
        }
        val (conveyanceName, otherName) = if (fromNfc) Pair("NFC", "Transport") else Pair("Transport", "NFC")
        if (shouldConveyMessage) {
            Logger.i(TAG, "Conveying message of ${message.size} bytes received via " +
                    "$conveyanceName (not yet received via $otherName)")
            incomingMessages.send(message)
        } else {
            Logger.i(TAG, "Not conveying message of ${message.size} bytes received via " +
                    "$conveyanceName (already received via $otherName)")
        }
    }

    override suspend fun sendMessage(message: ByteArray) {
        isResponsePending = false
        lastRetapMessage = null
        val messageBs = ByteString(message)
        val info = parseCceSessionMessageInfo(messageBs)
        val activeTransport = mutex.withLock {
            check(_state.value == State.CONNECTED) { "Expected state CONNECTED, got ${_state.value}" }
            val readyTransport = if (transportReady) transport else null
            if (readyTransport == null && (info.seq == null || info.seq > maxReceivedSeq)) {
                if (transportMessageBacklog.size >= MAX_NFC_INCOMING_MESSAGES) {
                    val err = MdocTransportException("CCE outgoing backlog exceeded $MAX_NFC_INCOMING_MESSAGES messages")
                    failTransport(err)
                    throw err
                }
                transportMessageBacklog.add(messageBs)
            }
            readyTransport
        }
        val canSendViaNfc = !disconnectNfcSent && !disconnectNfcReceived
        if (info.disconnectNfc) {
            disconnectNfcSent = true
        }
        if (message.isNotEmpty()) {
            numSent += 1
            bytesSent += message.size
        }
        writingQueue.send(messageBs)
        if (canSendViaNfc) {
            if (sendMessageViaNfc(messageBs)) {
                Logger.i(TAG, "Sending message over NFC of length ${messageBs.size}")
                numSentViaNfc += 1
            } else {
                if (expectTransport) {
                    Logger.i(TAG, "Error sending message over NFC of length ${messageBs.size} - " +
                            "NFC is disconnected, continuing on non-NFC transport")
                    nfcDisconnected = true
                } else {
                    Logger.i(TAG, "NFC disconnected while sending message. Waiting for re-tap...")
                    addWarning(TransportWarning(TransportWarningCode.NFC_DISCONNECTED_WAITING_FOR_RETAP))
                    _isNfcConnected.value = false
                    _isNfcConnected.first { it }
                    if (sendMessageViaNfc(messageBs)) {
                        Logger.i(TAG, "Successfully sent message over NFC after re-tap of length ${messageBs.size}")
                        numSentViaNfc += 1
                    } else {
                        val e = MdocTransportException(
                            "Error sending on NFC after re-tap and no non-NFC transport is expected"
                        )
                        mutex.withLock {
                            failTransport(e)
                        }
                        throw e
                    }
                }
            }
        } else {
            Logger.i(
                TAG,
                "Not sending message of length ${messageBs.size} over NFC because disconnectNfc was sent or received"
            )
        }

        if (activeTransport != null) {
            activeTransport.sendMessage(message)
            Logger.i(TAG, "Sending message over Transport of length ${message.size}")
            numSentViaTransport += 1
        }
    }

    override suspend fun waitForMessage(): ByteArray {
        mutex.withLock {
            if (_state.value == State.FAILED) {
                throw MdocTransportException("Transport already failed")
            }
            check(_state.value == State.CONNECTED) { "Expected state CONNECTED, got ${_state.value}" }
        }
        try {
            return incomingMessages.receive().toByteArray()
        } catch (error: CancellationException) {
            throw error
        } catch (error: Throwable) {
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
        mutex.withLock {
            if (_state.value == State.CLOSED) {
                return
            }
            if (_isNfcConnected.value && !disconnectNfcSent && !disconnectNfcReceived) {
                try {
                    sendMessageViaNfc(ByteString())
                } catch (_: Throwable) {
                    // Ignore
                }
            }
            incomingMessages.close()
            writingQueue.close()
            transportListenMessageJob?.cancel()
            transportListenMessageJob = null
            transport?.let {
                closedSecondaryStats = it.stats
                closedSecondaryConnectionMethod = it.connectionMethod
                it.close()
            }
            transport = null
            transportReady = false
            if (_state.value != State.FAILED) {
                _state.value = State.CLOSED
            }
        }
    }

    private var inError = false

    private fun failTransport(error: Throwable) {
        check(mutex.isLocked) { "failTransport called without holding lock" }
        inError = true
        if (_state.value == State.FAILED || _state.value == State.CLOSED) {
            return
        }
        Logger.w(TAG, "Failing transport with error", error)
        incomingMessages.close(error)
        _state.value = State.FAILED
    }
}
