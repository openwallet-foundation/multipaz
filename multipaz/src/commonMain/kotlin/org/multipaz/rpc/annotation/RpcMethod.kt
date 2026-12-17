package org.multipaz.rpc.annotation

/**
 * Marks a method in an [RpcInterface]-annotated interface as an RPC-callable method.
 */
@Target(AnnotationTarget.FUNCTION)
@Retention(AnnotationRetention.BINARY)
annotation class RpcMethod(
    /** Path component for the URL used for this method. Must not contain '/'. */
    val endpoint: String = ""
)
