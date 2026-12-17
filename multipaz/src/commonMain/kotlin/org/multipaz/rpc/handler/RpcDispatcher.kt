package org.multipaz.rpc.handler

import org.multipaz.cbor.DataItem

/**
 * Generated flow interface implementations use this interface to dispatch
 * method calls to the flow implementations, potentially across the network.
 */
interface RpcDispatcher {
    /** The [RpcExceptionMap] used to serialize and deserialize RPC exceptions. */
    val exceptionMap: RpcExceptionMap

    /**
     * Dispatches an RPC method call to the specified [target] endpoint and returns the encoded response items.
     *
     * @param target the target RPC endpoint name.
     * @param method the name of the RPC method to invoke.
     * @param args CBOR [DataItem] containing the serialized state, call arguments, and optional authorization data.
     * @return a list of CBOR [DataItem]s representing the updated state, optional nonce, return code, and
     *   method result or serialized exception.
     */
    suspend fun dispatch(target: String, method: String, args: DataItem): List<DataItem>
}