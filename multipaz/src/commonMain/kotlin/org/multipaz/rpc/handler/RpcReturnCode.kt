package org.multipaz.rpc.handler

/** Constants to determine the result kind in Cbor serialization of the method call response. */
enum class RpcReturnCode {
    /** Method succeeded; followed by a CBOR data item representing the result. */
    RESULT,
    /** Method threw an exception; followed by the exception ID and serialized exception data item. */
    EXCEPTION,
    /** Authorization nonce was rejected; nothing follows, and the client should retry with the refreshed nonce. */
    NONCE_RETRY
}