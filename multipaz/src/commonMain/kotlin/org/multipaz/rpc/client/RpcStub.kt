package org.multipaz.rpc.client

import kotlinx.io.bytestring.ByteString
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.buildCborArray
import org.multipaz.cbor.buildCborMap
import org.multipaz.rpc.handler.RpcDispatcher
import org.multipaz.rpc.handler.RpcNotifier
import kotlin.concurrent.Volatile

/**
 * Base class for generated RPC stubs.
 *
 * Should only be used by the generated code.
 */
abstract class RpcStub(
    /** RPC endpoint name from the `RpcState` annotation's `endpoint` parameter. */
    val rpcEndpoint: String,
    /** [RpcDispatcher] used to dispatch RPC method calls for this stub. */
    val rpcDispatcher: RpcDispatcher,
    /** [RpcNotifier] used to manage server notifications for this stub. */
    val rpcNotifier: RpcNotifier,
    /** Opaque back-end state data associated with this stub instance. */
    @Volatile var rpcState: DataItem
) {
    /**
     * Encodes this stub reference as CBOR bytes.
     *
     * @return CBOR-encoded [ByteString] representing this stub reference.
     */
    fun toCbor(): ByteString = Cbor.encode(toDataItem())

    /**
     * Encodes this stub reference as a CBOR [DataItem] map containing `"endpoint"` and `"state"`.
     *
     * @return a CBOR [DataItem] representing this stub reference.
     */
    fun toDataItem(): DataItem = buildCborMap {
        put("endpoint", rpcEndpoint)
        put("state", rpcState)
    }

    companion object {
        /**
         * Serializes an [RpcStub] instance into a CBOR array for passing as an RPC method parameter.
         *
         * [obj] must be an [RpcStub] instance.
         *
         * @param obj the [RpcStub] instance to serialize.
         * @return a CBOR array containing the stub's endpoint name and opaque state.
         */
        fun rpcParameter(obj: Any) = buildCborArray {
            // If this fails, non-RPC-stub is being passed as a parameter of RPC stub method
            obj as RpcStub
            add(obj.rpcEndpoint)
            add(obj.rpcState)
        }
    }
}