package org.multipaz.mdoc.transport

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.io.bytestring.ByteString
import org.multipaz.mdoc.connectionmethod.MdocConnectionMethod
import org.multipaz.mdoc.role.MdocRole
import org.multipaz.util.Logger

private const val TAG = "connectionHelper"

/**
 * A helper for advertising a number of connections to a remote peer.
 *
 * For each [MdocConnectionMethod] this creates a [MdocTransport] which is advertised.
 *
 * @param role the role to use when creating connections.
 * @param transportFactory the [MdocTransportFactory] used to create [MdocTransport] instances.
 * @param options the [MdocTransportOptions] to use when creating [MdocTransport] instances.
 * @return a list of [MdocTransport] methods that are being advertised.
 * @throws BluetoothNotEnabledException if Bluetooth is required and not enabled.
 * @throws BluetoothPermissionException if a required Bluetooth permission is missing.
 * @throws MdocTransportException if an unrecoverable error occurs while advertising.
 */
@Throws(
    CancellationException::class,
    BluetoothNotEnabledException::class,
    BluetoothPermissionException::class,
    MdocTransportException::class,
)
suspend fun List<MdocConnectionMethod>.advertise(
    role: MdocRole,
    transportFactory: MdocTransportFactory,
    options: MdocTransportOptions
): List<MdocTransport> = transportFactory.createTransports(
    connectionMethods = this,
    role = role,
    options = options,
).also { transports ->
    try {
        for (transport in transports) {
            transport.advertise()
        }
    } catch (error: Exception) {
        withContext(NonCancellable) {
            for (transport in transports) {
                try {
                    transport.close()
                } catch (closeError: Exception) {
                    if (closeError is CancellationException) throw closeError
                    Logger.e(
                        TAG,
                        "Caught exception while closing connection ${transport.connectionMethod}",
                        closeError
                    )
                }
            }
        }
        throw error
    }
}

/**
 * A helper for waiting until someone connects to a transport.
 *
 * The list of transports must contain transports that are all in the state
 * [MdocTransport.State.ADVERTISING] or [MdocTransport.State.IDLE].
 *
 * The first connection which a remote peer connects to is returned and the other ones are closed.
 *
 * @param eSenderKeyBytes The exact wire-encoded `EDeviceKeyBytes` if using forward engagement or
 *   `EReaderKeyBytes` if using reverse engagement, including the `#6.24` CBOR tag.
 * @return the [MdocTransport] a remote peer connected to, will be in [MdocTransport.State.CONNECTED] state.
 * @throws IllegalArgumentException if the list contains duplicate transports.
 * @throws BluetoothNotEnabledException if all transports failed with Bluetooth disabled or permission
 *   errors and [BluetoothNotEnabledException] was reported first.
 * @throws BluetoothPermissionException if all transports failed with Bluetooth disabled or permission
 *   errors and [BluetoothPermissionException] was reported first.
 * @throws IllegalStateException if no transport connected or if a transport is not in
 *   [MdocTransport.State.ADVERTISING] or [MdocTransport.State.IDLE] state.
 */
@Throws(
    CancellationException::class,
    IllegalArgumentException::class,
    BluetoothNotEnabledException::class,
    BluetoothPermissionException::class,
    IllegalStateException::class,
)
suspend fun List<MdocTransport>.waitForConnection(
    eSenderKeyBytes: ByteString,
): MdocTransport {
    require(distinct().size == size) {
        "Transport list must not contain duplicates"
    }
    val resultingTransportLock = Mutex()
    var resultingTransport: MdocTransport? = null
    val failureErrors = mutableListOf<Exception>()

    forEach { transport ->
        check(
            transport.state.value == MdocTransport.State.ADVERTISING ||
                    transport.state.value == MdocTransport.State.IDLE
        ) {
            "Expected state ADVERTISING or IDLE state for $transport, got ${transport.state.value}"
        }
    }

    var completedNormally = false
    try {
        coroutineScope {
            lateinit var jobs: Map<MdocTransport, Job>
            jobs = associateWith { transport ->
                launch(start = CoroutineStart.LAZY) {
                    try {
                        Logger.i(TAG, "opening connection ${transport.connectionMethod}")
                        transport.open(eSenderKeyBytes)
                        // Most transports reach State.CONNECTED before open() returns, but
                        // NfcTransportMdoc.open() returns in State.IDLE and transitions to
                        // State.CONNECTED later when the SELECT APDU is received.
                        transport.state.first {
                            it == MdocTransport.State.CONNECTED ||
                                    it == MdocTransport.State.FAILED ||
                                    it == MdocTransport.State.CLOSED
                        }
                    } catch (error: Exception) {
                        if (error is CancellationException) throw error
                        Logger.e(TAG, "Caught exception while opening connection ${transport.connectionMethod}", error)
                        resultingTransportLock.withLock {
                            failureErrors.add(error)
                        }
                        return@launch
                    }
                    if (transport.state.value == MdocTransport.State.CONNECTED) {
                        resultingTransportLock.withLock {
                            if (resultingTransport == null) {
                                resultingTransport = transport
                                // Close the transports that didn't get connected
                                for (otherTransport in this@waitForConnection) {
                                    if (otherTransport != transport) {
                                        Logger.i(TAG, "Closing other transport ${otherTransport.connectionMethod}")
                                        jobs[otherTransport]?.cancel()
                                        try {
                                            otherTransport.close()
                                        } catch (error: Exception) {
                                            if (error is CancellationException) throw error
                                            Logger.e(
                                                TAG,
                                                "Caught exception while closing connection ${otherTransport.connectionMethod}",
                                                error
                                            )
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            jobs.values.forEach { it.start() }
        }
        completedNormally = true
    } finally {
        withContext(NonCancellable) {
            resultingTransportLock.withLock {
                for (transport in this@waitForConnection) {
                    if (!completedNormally || transport != resultingTransport) {
                        try {
                            transport.close()
                        } catch (error: Exception) {
                            if (error is CancellationException) throw error
                            Logger.e(TAG, "Caught exception while closing connection ${transport.connectionMethod}", error)
                        }
                    }
                }
            }
        }
    }
    if (resultingTransport == null) {
        if (failureErrors.isNotEmpty() &&
            failureErrors.size == size &&
            failureErrors.all { it is BluetoothNotEnabledException || it is BluetoothPermissionException }
        ) {
            throw failureErrors.first()
        }
        throw IllegalStateException("Unexpected resultingTransport is null")
    }
    return resultingTransport
}
