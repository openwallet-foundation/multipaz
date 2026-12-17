package org.multipaz.rpc.handler

import kotlinx.io.bytestring.ByteString
import kotlin.coroutines.CoroutineContext

/**
 * Coroutine context element holding client-side RPC authorization session state across calls.
 *
 * Must be installed in the coroutine context (for example via `withContext(RpcAuthClientSession())`)
 * when dispatching calls through [RpcDispatcherAuth].
 */
class RpcAuthClientSession: CoroutineContext.Element {
    /** [CoroutineContext.Key] for looking up [RpcAuthClientSession] in a [CoroutineContext]. */
    object Key : CoroutineContext.Key<RpcAuthClientSession>

    override val key: CoroutineContext.Key<RpcAuthClientSession>
        get() = Key

    /**
     * Current session nonce sent on the next authorized RPC request, updated by [RpcDispatcherAuth].
     */
    var nonce: ByteString = EMPTY_NONCE
        internal set

    companion object {
        /** Empty [ByteString] used as the initial [nonce] before a server nonce is issued. */
        val EMPTY_NONCE = ByteString()
    }
}
