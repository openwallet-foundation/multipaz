package org.multipaz.rpc.backend

import kotlinx.coroutines.currentCoroutineContext
import kotlin.coroutines.CoroutineContext
import kotlin.reflect.KClass

/**
 * Interface to access server-provided interfaces from within the RPC methods.
 *
 * An instance of this class is added to coroutine context by RPC dispatcher and can be extracted
 * using [BackendEnvironment.get] method.
 */
interface BackendEnvironment: CoroutineContext.Element {
    /** [CoroutineContext.Key] for looking up [BackendEnvironment] in a [CoroutineContext]. */
    object Key: CoroutineContext.Key<BackendEnvironment>

    override val key: CoroutineContext.Key<BackendEnvironment>
        get() = Key

    /**
     * Returns a server-provided service or interface implementation for [clazz], or `null` if unavailable.
     *
     * @param clazz the [KClass] of the requested interface.
     * @return the implementation of [clazz], or `null` if not provided by this environment.
     */
    fun<T: Any> getInterface(clazz: KClass<T>): T?

    companion object {
        /** A [BackendEnvironment] that provides no interfaces and always returns `null`. */
        val EMPTY = object: BackendEnvironment {
            override fun <T : Any> getInterface(clazz: KClass<T>): T? {
                return null
            }
        }

        /**
         * Retrieves the [BackendEnvironment] from [coroutineContext].
         *
         * @param coroutineContext the [CoroutineContext] to look up [BackendEnvironment] in.
         * @return the [BackendEnvironment] stored in [coroutineContext].
         * @throws BackendNotAvailable if [coroutineContext] does not contain a [BackendEnvironment].
         */
        fun get(coroutineContext: CoroutineContext): BackendEnvironment {
            return coroutineContext[Key] ?: throw BackendNotAvailable()
        }

        /**
         * Returns the server-provided implementation for [clazz] from the current coroutine context's
         * [BackendEnvironment], or `null` if unavailable.
         *
         * @param clazz the [KClass] of the requested interface.
         * @return the implementation of [clazz], or `null` if not provided by the environment.
         * @throws BackendNotAvailable if the current coroutine context does not contain a [BackendEnvironment].
         */
        suspend fun <T: Any> getInterface(clazz: KClass<T>): T? =
            get(currentCoroutineContext()).getInterface(clazz)
    }
}