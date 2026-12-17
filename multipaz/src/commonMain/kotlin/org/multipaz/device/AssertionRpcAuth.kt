package org.multipaz.device

import kotlin.time.Instant
import kotlinx.io.bytestring.ByteString
import org.multipaz.rpc.handler.RpcAuthInspectorAssertion
import org.multipaz.rpc.handler.RpcAuthIssuerAssertion

/**
 * A subclass of [Assertion] that authorizes a single RPC call.
 *
 * This is primarily for use by [RpcAuthInspectorAssertion] and [RpcAuthIssuerAssertion].
 *
 * @property target the identifier of the target RPC endpoint.
 * @property method the name of the RPC method being invoked.
 * @property nonce the freshness nonce for the RPC session.
 * @property timestamp the instant when this authorization assertion was created.
 * @property clientId the identifier of the client making the RPC call.
 * @property payloadHash the SHA-256 digest of the serialized RPC payload bytes.
 */
class AssertionRpcAuth(
    val target: String,
    val method: String,
    val nonce: ByteString,
    val timestamp: Instant,
    val clientId: String,
    val payloadHash: ByteString
): Assertion()