package org.multipaz.mdoc.transport

import kotlinx.coroutines.CancellableContinuation
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.flow.updateAndGet
import kotlinx.coroutines.launch
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.io.bytestring.ByteString
import kotlinx.io.bytestring.ByteStringBuilder
import org.multipaz.mdoc.connectionmethod.BlePeripheralAddress
import org.multipaz.util.Logger
import org.multipaz.util.UUID
import org.multipaz.util.toHex
import org.multipaz.util.wrapAsByteStringUnsafe
import kotlin.concurrent.Volatile
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException
import kotlin.math.min
import kotlin.time.Duration

/**
 * Shared multiplatform implementation of [BlePeripheralManager] backed by a platform-specific [BlePeripheralHal].
 *
 * @param hal The platform-specific [BlePeripheralHal] implementation.
 * @param partialMessageTimeout Idle timeout for incomplete multi-chunk GATT messages, or `null` to disable.
 */
internal class BlePeripheralManagerImpl(
    private val hal: BlePeripheralHal,
    private val partialMessageTimeout: Duration? = BleTransportConstants.DEFAULT_PARTIAL_GATT_MESSAGE_TIMEOUT,
) : BlePeripheralManager {
    companion object {
        private const val TAG = "BlePeripheralManagerImpl"
        private const val DEFAULT_MTU = 23
        private const val MAX_CHARACTERISTIC_SIZE_CAP = 512
    }

    private lateinit var stateCharacteristicUuid: UUID
    private lateinit var client2ServerCharacteristicUuid: UUID
    private lateinit var server2ClientCharacteristicUuid: UUID
    private var identCharacteristicUuid: UUID? = null
    private var l2capCharacteristicUuid: UUID? = null
    private var startL2capServer = false

    @Volatile
    private var _negotiatedMtu = -1
    override val negotiatedMtu: Int?
        get() = if (_negotiatedMtu != -1) _negotiatedMtu else null

    @Volatile
    private var _mtuInferredFromWrite = false
    override val mtuInferredFromWrite: Boolean
        get() = _mtuInferredFromWrite

    @Volatile
    private var _numChunksSent = 0
    override val numChunksSent: Int
        get() = _numChunksSent

    @Volatile
    private var _numChunksReceived = 0
    override val numChunksReceived: Int
        get() = _numChunksReceived

    private val _warnings = MutableStateFlow<List<TransportWarning>>(emptyList())
    override val warnings: List<TransportWarning>
        get() = _warnings.value

    override val peripheralAddress: BlePeripheralAddress?
        get() = hal.peripheralAddress

    private fun addWarning(warning: TransportWarning) {
        _warnings.update { it + warning }
    }

    private var maxCharacteristicSizeMemoized = 0
    internal val maxCharacteristicSize: Int
        get() {
            if (maxCharacteristicSizeMemoized > 0) {
                return maxCharacteristicSizeMemoized
            }
            var mtuSize = _negotiatedMtu
            if (mtuSize == -1) {
                Logger.w(TAG, "MTU not negotiated, defaulting to $DEFAULT_MTU. Performance will suffer.")
                addWarning(TransportWarning(TransportWarningCode.BLE_MTU_NOT_NEGOTIATED))
                mtuSize = DEFAULT_MTU
            }
            maxCharacteristicSizeMemoized = min(MAX_CHARACTERISTIC_SIZE_CAP, mtuSize - 3)
            Logger.i(TAG, "Using maxCharacteristicSize $maxCharacteristicSizeMemoized")
            return maxCharacteristicSizeMemoized
        }

    override fun setUuids(
        stateCharacteristicUuid: UUID,
        client2ServerCharacteristicUuid: UUID,
        server2ClientCharacteristicUuid: UUID,
        identCharacteristicUuid: UUID?,
        l2capCharacteristicUuid: UUID?,
        startL2capServer: Boolean
    ) {
        this.stateCharacteristicUuid = stateCharacteristicUuid
        this.client2ServerCharacteristicUuid = client2ServerCharacteristicUuid
        this.server2ClientCharacteristicUuid = server2ClientCharacteristicUuid
        this.identCharacteristicUuid = identCharacteristicUuid
        this.l2capCharacteristicUuid = l2capCharacteristicUuid
        this.startL2capServer = startL2capServer
    }

    private lateinit var onError: (error: Throwable) -> Unit
    private lateinit var onClosed: () -> Unit

    override fun setCallbacks(
        onError: (error: Throwable) -> Unit,
        onClosed: () -> Unit
    ) {
        this.onError = onError
        this.onClosed = onClosed
    }

    internal enum class WaitState {
        POWER_ON,
        PUBLISH_L2CAP_CHANNEL,
        SERVICE_ADDED,
        START_ADVERTISING,
        STATE_CHARACTERISTIC_WRITTEN_OR_L2CAP_CLIENT,
        CHARACTERISTIC_WRITE_COMPLETED,
    }

    private data class WaitFor(
        val state: WaitState,
        val continuation: CancellableContinuation<Boolean>,
        val onResumedSuccess: (() -> Unit)? = null,
    )

    private val waitFor = MutableStateFlow<WaitFor?>(null)

    private fun setWaitCondition(
        state: WaitState,
        continuation: CancellableContinuation<Boolean>,
        onResumedSuccess: (() -> Unit)? = null,
    ) {
        val entry = WaitFor(state, continuation, onResumedSuccess)
        check(waitFor.compareAndSet(null, entry)) {
            "waitFor is already set to ${waitFor.value?.state}"
        }
        continuation.invokeOnCancellation {
            waitFor.compareAndSet(entry, null)
        }
    }

    private fun claimWaitCondition(expectedState: WaitState): WaitFor? {
        while (true) {
            val current = waitFor.value
            if (current == null || current.state != expectedState) {
                return null
            }
            if (waitFor.compareAndSet(current, null)) {
                return current
            }
        }
    }

    private fun resumeWait(expectedState: WaitState): Boolean {
        val entry = claimWaitCondition(expectedState) ?: return false
        entry.onResumedSuccess?.invoke()
        entry.continuation.resume(true)
        return true
    }

    private fun resumeWaitWithException(expectedState: WaitState, exception: Throwable): Boolean {
        val entry = claimWaitCondition(expectedState) ?: return false
        entry.continuation.resumeWithException(exception)
        return true
    }

    override val incomingMessages = BoundedIncomingMessageQueue(
        maxMessages = BleTransportConstants.MAX_INCOMING_MESSAGES,
        maxTotalBytes = BleTransportConstants.MAX_QUEUED_INCOMING_BYTES,
    )

    private var incomingMessage = ByteStringBuilder()
    private val timeoutScope = CoroutineScope(Dispatchers.Default + SupervisorJob())
    private val partialMessageGeneration = MutableStateFlow(0L)
    @Volatile
    private var partialMessageTimerJob: Job? = null

    private fun resetPartialMessageTimer() {
        partialMessageGeneration.update { it + 1 }
        partialMessageTimerJob?.cancel()
        partialMessageTimerJob = null
    }

    private fun armPartialMessageTimer() {
        val timeout = partialMessageTimeout ?: return
        if (isClosed) {
            return
        }
        val gen = partialMessageGeneration.updateAndGet { it + 1 }
        partialMessageTimerJob?.cancel()
        partialMessageTimerJob = timeoutScope.launch {
            delay(timeout)
            if (!isClosed && partialMessageGeneration.compareAndSet(gen, gen + 1)) {
                onError(IllegalStateException("Timed out waiting for remaining GATT message chunks"))
            }
        }
    }
    @Volatile
    private var identValue: ByteArray? = null
    @Volatile
    private var _l2capPsm: Int? = null
    @Volatile
    private var l2capChannel: BleL2capChannel? = null
    @Volatile
    private var l2capReaderJob: Job? = null
    @Volatile
    private var isClosed = false
    @Volatile
    private var clientConnected = false

    override val l2capPsm: Int?
        get() = _l2capPsm

    override val usingL2cap: Boolean
        get() = l2capChannel != null

    private val halCallback = object : BlePeripheralHal.Callback {
        override fun onPowerOn(error: Throwable?) {
            val resumed = if (error != null) {
                resumeWaitWithException(WaitState.POWER_ON, error)
            } else {
                resumeWait(WaitState.POWER_ON)
            }
            if (!resumed) {
                Logger.w(TAG, "onPowerOn callback but not waiting")
            }
        }

        override fun onL2capPublished(psm: Int?, error: Throwable?) {
            if (error != null) {
                if (!resumeWaitWithException(WaitState.PUBLISH_L2CAP_CHANNEL, error)) {
                    Logger.w(TAG, "onL2capPublished but not waiting")
                }
            } else {
                _l2capPsm = psm
                if (!resumeWait(WaitState.PUBLISH_L2CAP_CHANNEL)) {
                    Logger.w(TAG, "onL2capPublished but not waiting")
                }
            }
        }

        override fun onServiceAdded(error: Throwable?) {
            val resumed = if (error != null) {
                resumeWaitWithException(WaitState.SERVICE_ADDED, error)
            } else {
                resumeWait(WaitState.SERVICE_ADDED)
            }
            if (!resumed) {
                Logger.w(TAG, "onServiceAdded but not waiting")
            }
        }

        override fun onAdvertisingStarted(error: Throwable?) {
            val resumed = if (error != null) {
                resumeWaitWithException(WaitState.START_ADVERTISING, error)
            } else {
                resumeWait(WaitState.START_ADVERTISING)
            }
            if (!resumed) {
                Logger.w(TAG, "onAdvertisingStarted but not waiting")
            }
        }

        override fun onMtuChanged(mtu: Int) {
            _negotiatedMtu = mtu
            _mtuInferredFromWrite = false
            maxCharacteristicSizeMemoized = 0
            Logger.d(TAG, "Negotiated MTU $mtu")
        }

        override fun onCharacteristicReadRequest(requestId: Int, uuid: UUID) {
            if (isClosed || l2capChannel != null) {
                Logger.w(TAG, "Rejecting GATT characteristic read on $uuid while closed or using L2CAP")
                hal.sendReadResponse(requestId, statusSuccess = false, value = byteArrayOf())
                return
            }
            if (uuid == identCharacteristicUuid) {
                val ident = identValue
                if (ident == null) {
                    Logger.w(TAG, "Received request for ident before it's set; rejecting read so central can retry")
                    hal.sendReadResponse(requestId, statusSuccess = false, value = byteArrayOf())
                } else {
                    hal.sendReadResponse(requestId, statusSuccess = true, value = ident)
                }
            } else if (uuid == l2capCharacteristicUuid) {
                val psm = _l2capPsm
                val encodedPsm = if (psm != null) encodeL2capPsm(psm) else byteArrayOf()
                hal.sendReadResponse(requestId, statusSuccess = true, value = encodedPsm)
            } else {
                Logger.w(TAG, "Read on unexpected characteristic with UUID $uuid")
                addWarning(TransportWarning(TransportWarningCode.BLE_UNEXPECTED_CALLBACK))
                hal.sendReadResponse(requestId, statusSuccess = false, value = byteArrayOf())
            }
        }

        override fun onCharacteristicWriteRequest(
            uuid: UUID,
            value: ByteArray,
            maxWriteSizeForCentral: Int?
        ) {
            if (isClosed) {
                return
            }
            if (l2capChannel != null) {
                Logger.w(TAG, "Ignoring GATT write to $uuid after L2CAP connection was established")
                addWarning(TransportWarning(TransportWarningCode.BLE_UNEXPECTED_CALLBACK))
                return
            }
            if (uuid == stateCharacteristicUuid) {
                if (value contentEquals byteArrayOf(BleTransportConstants.STATE_CHARACTERISTIC_START.toByte())) {
                    if (!clientConnected || waitFor.value?.state == WaitState.STATE_CHARACTERISTIC_WRITTEN_OR_L2CAP_CLIENT) {
                        if (maxWriteSizeForCentral != null) {
                            maxCharacteristicSizeMemoized = min(maxWriteSizeForCentral, MAX_CHARACTERISTIC_SIZE_CAP)
                            if (_negotiatedMtu == -1) {
                                _negotiatedMtu = maxWriteSizeForCentral + 3
                            }
                        }
                        clientConnected = true
                        hal.stopAdvertising()
                        hal.closeL2capServer()
                        resumeWait(WaitState.STATE_CHARACTERISTIC_WRITTEN_OR_L2CAP_CLIENT)
                    }
                } else if (!clientConnected) {
                    Logger.w(TAG, "Ignoring pre-Start write ${value.wrapAsByteStringUnsafe().toHex()} to state characteristic")
                    addWarning(TransportWarning(TransportWarningCode.BLE_UNEXPECTED_CALLBACK))
                    return
                } else if (value contentEquals byteArrayOf(BleTransportConstants.STATE_CHARACTERISTIC_END.toByte())) {
                    Logger.i(TAG, "Received transport-specific termination message")
                    if (!incomingMessages.tryEnqueue(byteArrayOf()) && !isClosed) {
                        onError(IllegalStateException("Incoming BLE message queue is full"))
                    }
                } else {
                    if (waitFor.value?.state == WaitState.STATE_CHARACTERISTIC_WRITTEN_OR_L2CAP_CLIENT) {
                        Logger.w(TAG, "Ignoring unexpected write ${value.wrapAsByteStringUnsafe().toHex()} to state characteristic")
                    } else {
                        Logger.w(TAG, "Ignoring unexpected write to state characteristic")
                    }
                    addWarning(TransportWarning(TransportWarningCode.BLE_UNEXPECTED_CALLBACK))
                }
            } else if (uuid == client2ServerCharacteristicUuid) {
                if (!clientConnected) {
                    Logger.w(TAG, "Ignoring pre-Start write to Client2Server characteristic")
                    addWarning(TransportWarning(TransportWarningCode.BLE_UNEXPECTED_CALLBACK))
                    return
                }
                try {
                    handleIncomingData(value)
                } catch (e: Exception) {
                    if (e is CancellationException) throw e
                    onError(IllegalStateException("Error processing incoming data", e))
                }
            } else {
                Logger.w(TAG, "Unexpected write to characteristic with UUID $uuid")
                addWarning(TransportWarning(TransportWarningCode.BLE_UNEXPECTED_CALLBACK))
            }
        }

        override fun onNotificationSent(uuid: UUID, error: Throwable?) {
            val resumed = if (error != null) {
                resumeWaitWithException(WaitState.CHARACTERISTIC_WRITE_COMPLETED, error)
            } else {
                resumeWait(WaitState.CHARACTERISTIC_WRITE_COMPLETED)
            }
            if (!resumed) {
                Logger.w(TAG, "onNotificationSent but not waiting")
                addWarning(TransportWarning(TransportWarningCode.BLE_UNEXPECTED_CALLBACK))
            }
        }

        override fun onL2capClientConnected(channel: BleL2capChannel) {
            if (isClosed || clientConnected) {
                Logger.w(TAG, "Rejecting duplicate or late L2CAP client connection")
                channel.close()
                return
            }
            l2capChannel = channel
            clientConnected = true
            hal.closeL2capServer()
            hal.stopAdvertising()
            resumeWait(WaitState.STATE_CHARACTERISTIC_WRITTEN_OR_L2CAP_CLIENT)
            l2capReaderJob?.cancel()
            l2capReaderJob = CoroutineScope(Dispatchers.Default).launch {
                readFromL2capChannel(channel, incomingMessages) { error ->
                    if (!isClosed) {
                        onError(IllegalStateException("Accepting/reading from L2CAP socket failed", error))
                    }
                }
            }
        }

        override fun onCentralDisconnected() {
            resetPartialMessageTimer()
            if (!clientConnected) {
                Logger.w(TAG, "Central disconnected before completing handshake; resetting per-connection state")
                _negotiatedMtu = -1
                _mtuInferredFromWrite = false
                maxCharacteristicSizeMemoized = 0
                incomingMessage = ByteStringBuilder()
                return
            }
            onError(IllegalStateException("Central unexpectedly disconnected"))
        }

        override fun onError(error: Throwable) {
            this@BlePeripheralManagerImpl.onError(error)
        }
    }

    init {
        hal.setCallback(halCallback)
    }

    private fun handleIncomingData(chunk: ByteArray) {
        if (isClosed) {
            return
        }
        if (chunk.isEmpty()) {
            resetPartialMessageTimer()
            throw IllegalStateException("Invalid data length ${chunk.size} for Client2Server characteristic")
        }
        val payloadSize = chunk.size - 1
        if (incomingMessage.size + payloadSize > BleTransportConstants.MAX_GATT_MESSAGE_BYTES) {
            incomingMessage = ByteStringBuilder()
            resetPartialMessageTimer()
            throw IllegalStateException(
                "Incoming GATT message exceeds maximum size of ${BleTransportConstants.MAX_GATT_MESSAGE_BYTES} bytes"
            )
        }
        _numChunksReceived += 1
        // In Android's Bluetooth stack (com.android.bluetooth), ATT MTU is shared per LE ACL link,
        // and BluetoothGattServerCallback.onMtuChanged() is only invoked when the remote peer's
        // GATT client initiates the ATT_EXCHANGE_MTU_REQ against the local GATT server. If the
        // local device's own GATT client stack (e.g. from a system service or a leaked clientIf)
        // already exchanged the MTU on the ACL link before the peer's requestMtu() arrived,
        // onMtuChanged() may never be delivered to the BluetoothGattServer even though the link's
        // ATT MTU was negotiated above the 23-byte default.
        //
        // Receiving a chunk larger than DEFAULT_MTU - 3 (20 bytes) on Client2Server proves that
        // the link's ATT MTU is at least chunk.size + 3, so we infer the negotiated MTU here to
        // avoid false chunk-size warnings and to allow subsequent Server2Client notifications
        // (such as DeviceResponse in peripheral server mode) to use full-sized chunks.
        if ((_negotiatedMtu == -1 || _mtuInferredFromWrite) &&
            chunk.size > DEFAULT_MTU - 3 &&
            chunk.size + 3 > _negotiatedMtu
        ) {
            _negotiatedMtu = chunk.size + 3
            _mtuInferredFromWrite = true
            maxCharacteristicSizeMemoized = 0
            addWarning(TransportWarning(TransportWarningCode.BLE_MTU_INFERRED_FROM_WRITE))
            Logger.i(
                TAG,
                "Inferred negotiated MTU of at least $_negotiatedMtu from ${chunk.size}-byte Client2Server write"
            )
        }
        incomingMessage.append(chunk, 1, chunk.size)
        when (chunk[0].toInt()) {
            0x00 -> {
                resetPartialMessageTimer()
                val newMessage = incomingMessage.toByteString().toByteArray()
                incomingMessage = ByteStringBuilder()
                if (!incomingMessages.tryEnqueue(newMessage) && !isClosed) {
                    throw IllegalStateException("Incoming BLE message queue is full")
                }
            }
            0x01 -> {
                armPartialMessageTimer()
                if (chunk.size != maxCharacteristicSize) {
                    Logger.w(
                        TAG,
                        "Client2Server received ${chunk.size} bytes which is not the " +
                                "expected $maxCharacteristicSize bytes"
                    )
                    addWarning(TransportWarning(TransportWarningCode.BLE_UNEXPECTED_CHUNK_SIZE))
                }
            }
            else -> {
                resetPartialMessageTimer()
                throw IllegalStateException(
                    "Invalid first byte ${chunk[0]} in Client2Server data chunk, expected 0 or 1"
                )
            }
        }
    }

    override suspend fun waitForPowerOn() {
        suspendCancellableCoroutine { continuation ->
            setWaitCondition(WaitState.POWER_ON, continuation)
            hal.waitForPowerOn()
        }
    }

    override suspend fun advertiseService(uuid: UUID) {
        if (l2capCharacteristicUuid != null || startL2capServer) {
            suspendCancellableCoroutine { continuation ->
                setWaitCondition(WaitState.PUBLISH_L2CAP_CHANNEL, continuation)
                hal.publishL2capChannel()
            }
        }
        val encodedPsm = _l2capPsm?.let { encodeL2capPsm(it) }
        suspendCancellableCoroutine { continuation ->
            setWaitCondition(WaitState.SERVICE_ADDED, continuation)
            hal.setupGattServerAndAddService(
                serviceUuid = uuid,
                stateCharacteristicUuid = stateCharacteristicUuid,
                client2ServerCharacteristicUuid = client2ServerCharacteristicUuid,
                server2ClientCharacteristicUuid = server2ClientCharacteristicUuid,
                identCharacteristicUuid = identCharacteristicUuid,
                l2capCharacteristicUuid = l2capCharacteristicUuid,
                encodedL2capPsm = encodedPsm
            )
        }
        suspendCancellableCoroutine { continuation ->
            setWaitCondition(WaitState.START_ADVERTISING, continuation)
            hal.startAdvertising(uuid)
        }
    }

    override suspend fun setESenderKeyBytes(eSenderKeyBytes: ByteString) {
        identValue = deriveBleIdent(eSenderKeyBytes)
    }

    override suspend fun waitForStateCharacteristicWriteOrL2CAPClient() {
        if (clientConnected) {
            Logger.i(TAG, "The device is already connected, no need to wait")
            return
        }
        suspendCancellableCoroutine { continuation ->
            setWaitCondition(WaitState.STATE_CHARACTERISTIC_WRITTEN_OR_L2CAP_CLIENT, continuation)
            if (clientConnected) {
                resumeWait(WaitState.STATE_CHARACTERISTIC_WRITTEN_OR_L2CAP_CLIENT)
            }
        }
    }

    @Volatile
    private var _lastSendCompleted = false
    override val lastSendCompleted: Boolean
        get() = _lastSendCompleted

    override fun resetLastSendCompleted() {
        _lastSendCompleted = false
    }

    private suspend fun writeToCharacteristic(
        characteristicUuid: UUID,
        value: ByteArray,
        onCompleted: (() -> Unit)? = null,
    ) {
        suspendCancellableCoroutine { continuation ->
            setWaitCondition(WaitState.CHARACTERISTIC_WRITE_COMPLETED, continuation, onCompleted)
            hal.notifyCharacteristicChanged(characteristicUuid, value)
        }
    }

    override suspend fun writeToStateCharacteristic(value: Int) {
        _lastSendCompleted = false
        writeToCharacteristic(stateCharacteristicUuid, byteArrayOf(value.toByte())) {
            _lastSendCompleted = true
        }
    }

    override suspend fun sendMessage(message: ByteArray) {
        _lastSendCompleted = false
        val channel = l2capChannel
        if (channel != null) {
            l2capSendMessage(channel, message)
            _lastSendCompleted = true
            return
        }
        Logger.i(TAG, "sendMessage ${message.size} length")
        val maxChunkSize = maxCharacteristicSize - 1
        check(maxChunkSize > 0) { "Invalid maxCharacteristicSize $maxCharacteristicSize" }
        val offsets = 0 until message.size step maxChunkSize
        for (offset in offsets) {
            val moreDataComing = (offset != offsets.last)
            val size = min(maxChunkSize, message.size - offset)
            val builder = ByteStringBuilder(size + 1)
            builder.append(if (moreDataComing) 0x01 else 0x00)
            builder.append(message, offset, offset + size)
            val chunk = builder.toByteString().toByteArray()
            writeToCharacteristic(server2ClientCharacteristicUuid, chunk) {
                _numChunksSent += 1
                if (!moreDataComing) {
                    _lastSendCompleted = true
                }
            }
        }
        Logger.i(TAG, "sendMessage completed")
    }

    override suspend fun shutdown() {
        hal.shutdown()
    }

    override fun close() {
        isClosed = true
        clientConnected = false
        resetPartialMessageTimer()
        timeoutScope.cancel()
        incomingMessage = ByteStringBuilder()
        l2capReaderJob?.cancel()
        l2capReaderJob = null
        hal.close()
        l2capChannel = null
        incomingMessages.close()
    }
}
