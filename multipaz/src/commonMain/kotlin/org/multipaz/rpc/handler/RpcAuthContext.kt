package org.multipaz.rpc.handler

import kotlinx.coroutines.currentCoroutineContext
import kotlinx.io.bytestring.ByteString
import org.multipaz.device.DeviceAttestation
import kotlin.coroutines.CoroutineContext

/**
 * An object added to the current coroutine context based on the successful processing of RPC
 * call authorization.
 *
 * @param [clientId] client instance identifier; could be device, user, or authorization context
 *     identifier, depending on the specific authorization method.
 * @param [sessionId] session identifier for the RPC call sequence, empty string indicates
 *     that the authorization method does not maintain a session.
 * @param [nextNonce] nonce to be used by the client in next call in the session (if any).
 *
 * See [RpcAuthInspector].
 */
class RpcAuthContext(
    private val clientId: String,
    private val sessionId: String,
    internal val nextNonce: ByteString? = null
): CoroutineContext.Element {
    /** [CoroutineContext.Key] for looking up [RpcAuthContext] in a [CoroutineContext]. */
    object Key: CoroutineContext.Key<RpcAuthContext>

    override val key: CoroutineContext.Key<RpcAuthContext>
        get() = Key

    companion object {
        /**
         * Returns the authenticated client identifier from the current coroutine context's [RpcAuthContext].
         *
         * Requires an [RpcAuthContext] to be present in the current coroutine context.
         *
         * @return the client identifier from the current [RpcAuthContext].
         */
        suspend fun getClientId(): String {
            return currentCoroutineContext()[Key]!!.clientId
        }

        /**
         * Retrieves the stored [DeviceAttestation] for the client in the current [RpcAuthContext].
         *
         * Requires an [RpcAuthContext] and a [org.multipaz.rpc.backend.BackendEnvironment] providing
         * [org.multipaz.storage.Storage] in the current coroutine context.
         *
         * @return the client's [DeviceAttestation], or `null` if no record exists in storage.
         */
        suspend fun getClientDeviceAttestation(): DeviceAttestation? =
            RpcAuthInspectorAssertion.getClientDeviceAttestation(getClientId())

        /**
         * Returns the authorization session identifier from the current coroutine context's [RpcAuthContext].
         *
         * Requires an [RpcAuthContext] to be present in the current coroutine context.
         *
         * @return the session identifier, or an empty string if sessions are not used.
         */
        suspend fun getSessionId(): String {
            return currentCoroutineContext()[Key]!!.sessionId
        }
    }
}