package org.multipaz.rpc.annotation

/**
 * Marks an exception class that can be serialized and propagated across RPC calls.
 */
@Target(AnnotationTarget.CLASS)
@Retention(AnnotationRetention.BINARY)
annotation class RpcException(
    /** Unique identifier for this exception (simple class name by default). */
    val exceptionId: String = ""
)
