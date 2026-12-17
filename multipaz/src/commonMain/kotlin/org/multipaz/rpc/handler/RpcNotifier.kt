package org.multipaz.rpc.handler

import org.multipaz.cbor.DataItem
import kotlinx.coroutines.flow.MutableSharedFlow

/** A low-level interface to register and unregister for notifications on the client. */
interface RpcNotifier {
    /**
     * Registers to receive notifications for the RPC object identified by [target] and [opaqueState].
     *
     * @param target the target RPC endpoint name.
     * @param opaqueState CBOR [DataItem] identifying the backend object state.
     * @param notifications [MutableSharedFlow] into which deserialized notifications are emitted.
     * @param deserializer function that deserializes a CBOR [DataItem] into a [NotificationT].
     */
    suspend fun<NotificationT: Any> register(
        target: String,
        opaqueState: DataItem,
        notifications: MutableSharedFlow<NotificationT>,
        deserializer: (DataItem) -> NotificationT
    )

    /**
     * Unregisters from notifications for the RPC object identified by [target] and [opaqueState].
     *
     * @param target the target RPC endpoint name.
     * @param opaqueState CBOR [DataItem] identifying the backend object state.
     */
    suspend fun unregister(target: String, opaqueState: DataItem)

    companion object {
        /** An [RpcNotifier] implementation that ignores registrations and emits no notifications. */
        val SILENT = object : RpcNotifier {
            override suspend fun<NotificationT: Any> register(
                target: String,
                opaqueState: DataItem,
                notifications: MutableSharedFlow<NotificationT>,
                deserializer: (DataItem) -> NotificationT
            ) {
            }

            override suspend fun unregister(target: String, opaqueState: DataItem) {
            }
        }
    }
}