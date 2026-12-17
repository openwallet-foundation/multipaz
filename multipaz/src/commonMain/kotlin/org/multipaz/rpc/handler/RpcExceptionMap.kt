package org.multipaz.rpc.handler

import kotlinx.io.bytestring.ByteString
import org.multipaz.cbor.Bstr
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.Simple
import org.multipaz.cbor.toDataItem
import kotlin.reflect.KClass
import kotlin.reflect.cast

/**
 * An object that serializes and deserializes exceptions marked with FlowException annotations.
 * All exceptions must be registered using generated ExceptionName.register method both on the
 * client and on the server.
 */
class RpcExceptionMap private constructor(
    private val byClass: Map<KClass<out Throwable>, Item<*>>,
    private val byId: Map<String, Item<*>>
) {
    /**
     * Builder for constructing an [RpcExceptionMap] with registered RPC exception types.
     */
    class Builder {
        private val byClass = mutableMapOf<KClass<out Throwable>, Item<*>>()
        private val byId = mutableMapOf<String, Item<*>>()

        init {
            // These exceptions are the part of the framework and are always supported.
            // TODO: consider adding some Kotlin exceptions (they'd need cbor serialization).
            InvalidRequestException.register(this)
            RpcAuthException.register(this)
        }

        /**
         * Registers an exception type and its CBOR serializer/deserializer under [exceptionId].
         *
         * @param exceptionId unique identifier string for this exception entry.
         * @param serializer function that serializes an [ExceptionT] instance to a CBOR [DataItem].
         * @param deserializer function that deserializes a CBOR [DataItem] into an [ExceptionT] instance.
         * @param exceptionClasses exception [KClass]es mapped to this entry (primary class first).
         * @throws IllegalStateException if [exceptionId] or any class in [exceptionClasses] is already registered.
         */
        fun <ExceptionT : Throwable> addException(
            exceptionId: String,
            serializer: (ExceptionT) -> DataItem,
            deserializer: (DataItem) -> ExceptionT,
            exceptionClasses: List<KClass<out ExceptionT>>,
        ) {
            val item = Item(
                exceptionId = exceptionId,
                exceptionClass = exceptionClasses[0],
                serializer = serializer,
                deserializer = deserializer
            )
            check(!byId.contains(exceptionId))
            byId[exceptionId] = item
            for (exceptionClass in exceptionClasses) {
                check(!byClass.contains(exceptionClass))
                byClass[exceptionClass] = item
            }
        }

        /**
         * Builds an immutable [RpcExceptionMap] containing all registered exception entries.
         *
         * @return the constructed [RpcExceptionMap].
         */
        fun build(): RpcExceptionMap {
            return RpcExceptionMap(
                byClass = byClass.toMap(),
                byId = byId.toMap()
            )
        }
    }

    internal class Item<ExceptionT : Throwable>(
        val exceptionId: String,
        val exceptionClass: KClass<out ExceptionT>,
        val serializer: (ExceptionT) -> DataItem,
        val deserializer: (DataItem) -> ExceptionT
    ) {
        fun serialize(exception: Throwable): DataItem {
            return serializer(exceptionClass.cast(exception))
        }
    }

    /**
     * Serializes a registered [exception] into an RPC exception response list.
     *
     * @param state CBOR [DataItem] representing the updated RPC state blob.
     * @param exception the [Throwable] thrown by the RPC handler.
     * @param nonce optional next session nonce to include in the response, or `null`.
     * @return a list of CBOR [DataItem]s encoding the exception response.
     * @throws Throwable if [exception]'s class is not registered in this map (rethrows [exception]).
     */
    fun exceptionReturn(
        state: DataItem,
        exception: Throwable,
        nonce: ByteString? = null
    ): List<DataItem> {
        val item = byClass[exception::class] ?: throw exception
        return listOf(
            state,
            if (nonce == null) Simple.NULL else Bstr(nonce),
            RpcReturnCode.EXCEPTION.ordinal.toDataItem(),
            item.exceptionId.toDataItem(),
            item.serialize(exception)
        )
    }

    /**
     * Deserializes and throws the exception encoded in an RPC error response [returnList].
     *
     * @param returnList CBOR [DataItem] list returned by an RPC call whose result code is not [RpcReturnCode.RESULT].
     * @throws RpcAuthException if the result code is [RpcReturnCode.NONCE_RETRY] without authorization handling.
     * @throws IllegalStateException if the result code is neither [RpcReturnCode.EXCEPTION] nor
     *   [RpcReturnCode.NONCE_RETRY].
     * @throws Throwable the deserialized RPC exception when the result code is [RpcReturnCode.EXCEPTION].
     */
    fun handleExceptionReturn(returnList: List<DataItem>) {
        val code = returnList[2].asNumber
        if (code != RpcReturnCode.EXCEPTION.ordinal.toLong()) {
            if (code == RpcReturnCode.NONCE_RETRY.ordinal.toLong()) {
                throw RpcAuthException(
                    "RPC authorization is absent or mismatched between the client and the back-end",
                    RpcAuthError.CONFIG
                )
            }
            throw IllegalStateException("Unknown RPC result code: $code")
        }
        throw (byId[returnList[3].asTstr]!!.deserializer)(returnList[4])
    }
}