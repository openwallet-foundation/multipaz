package org.multipaz.rpc.handler

import org.multipaz.cbor.annotation.CborSerializable
import org.multipaz.rpc.annotation.RpcException

/** RPC authorization failure. */
@RpcException
@CborSerializable
class RpcAuthException(
    override val message: String?,
    /** Specific [RpcAuthError] reason code for this authorization failure. */
    val rpcAuthError: RpcAuthError
) : RuntimeException(message) {
    companion object
}