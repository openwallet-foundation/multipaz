package org.multipaz.rpc.handler

import kotlinx.io.bytestring.ByteString

/**
 * RPC authorization failure with nonce for retry.
 */
class RpcAuthNonceException(
    /** Fresh server-issued nonce to use when retrying the RPC call. */
    val nonce: ByteString
) : RuntimeException()