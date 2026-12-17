package org.multipaz.rpc.handler

import org.multipaz.cbor.annotation.CborSerializable
import org.multipaz.rpc.annotation.RpcException

/**
 * Exception thrown when an RPC request is malformed or violates the expected call sequence.
 *
 * @property message optional detail message describing why the request is invalid.
 */
@RpcException
@CborSerializable
class InvalidRequestException(override val message: String?) : RuntimeException(message) {
    companion object
}
