package org.multipaz.mdoc.request

import org.multipaz.cbor.DataItem
import org.multipaz.cbor.addCborMap
import org.multipaz.cbor.buildCborMap
import org.multipaz.cbor.putCborArray
import org.multipaz.cbor.putCborMap
import org.multipaz.mdoc.zkp.ZkSystemSpec

/**
 * Request parameters for Zero-Knowledge Proof (ZKP) presentation in a [DocRequestInfo].
 *
 * @property systemSpecs non-empty list of supported [ZkSystemSpec]s accepted by the reader.
 * @property zkRequired `true` if a Zero-Knowledge Proof is mandatory for the response, `false`
 *   if falling back to a standard mdoc presentation is allowed.
 * @throws IllegalArgumentException if [systemSpecs] is empty.
 */
data class ZkRequest(
    val systemSpecs: List<ZkSystemSpec>,
    val zkRequired: Boolean
) {
    init {
        require(systemSpecs.isNotEmpty()) { "ZkRequest systemSpecs must not be empty" }
    }

    /**
     * Encodes this [ZkRequest] as a CBOR [DataItem].
     *
     * @return a CBOR map [DataItem] containing `systemSpecs` and `zkRequired`.
     */
    fun toDataItem() = buildCborMap {
        putCborArray("systemSpecs") {
            systemSpecs.forEach { systemSpec ->
                addCborMap {
                    put("zkSystemId", systemSpec.id)
                    put("system", systemSpec.system)
                    if (systemSpec.params.isNotEmpty()) {
                        putCborMap("params") {
                            systemSpec.params.forEach { param ->
                                put(param.key, param.value.toDataItem())
                            }
                        }
                    }
                }
            }
        }
        put("zkRequired", zkRequired)
    }

    companion object {
        internal fun fromDataItem(dataItem: DataItem): ZkRequest {
            val systemSpecsArray = dataItem["systemSpecs"].asArray
            require(systemSpecsArray.isNotEmpty()) { "ZkRequest systemSpecs must not be empty" }
            val systemSpecs = systemSpecsArray.map { spec ->
                val id = spec["zkSystemId"].asTstr
                val system = spec["system"].asTstr
                val systemSpec = ZkSystemSpec(
                    id = id,
                    system = system
                )
                spec.getOrNull("params")?.asMap?.forEach { (paramKey, paramValue) ->
                    systemSpec.addParam(paramKey.asTstr, paramValue)
                }
                systemSpec
            }
            val zkRequired = dataItem["zkRequired"].asBoolean
            return ZkRequest(
                systemSpecs = systemSpecs,
                zkRequired = zkRequired
            )
        }
    }
}