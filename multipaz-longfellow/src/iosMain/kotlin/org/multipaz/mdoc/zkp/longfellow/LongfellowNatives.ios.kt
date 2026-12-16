package org.multipaz.mdoc.zkp.longfellow

import Longfellow.MDOC_PROVER_SUCCESS
import Longfellow.RequestedAttribute
import Longfellow.ZkSpecStruct
import Longfellow.run_mdoc_prover
import Longfellow.run_mdoc_verifier
import kotlinx.cinterop.ByteVar
import kotlinx.cinterop.CPointer
import kotlinx.cinterop.CPointerVar
import kotlinx.cinterop.CValuesRef
import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.cinterop.UByteVar
import kotlinx.cinterop.ULongVar
import kotlinx.cinterop.addressOf
import kotlinx.cinterop.alloc
import kotlinx.cinterop.allocArray
import kotlinx.cinterop.cstr
import kotlinx.cinterop.get
import kotlinx.cinterop.memScoped
import kotlinx.cinterop.pointed
import kotlinx.cinterop.ptr
import kotlinx.cinterop.readBytes
import kotlinx.cinterop.refTo
import kotlinx.cinterop.usePinned
import kotlinx.cinterop.value
import kotlinx.io.bytestring.ByteString
import platform.posix.free
import platform.posix.memcpy
import platform.posix.memset

private const val MAX_NAMESPACE_BYTES = 64
private const val MAX_ATTR_ID_BYTES = 32
private const val MAX_ATTR_VALUE_BYTES = 64

internal actual object LongfellowNatives {
    actual suspend fun initialize() {}

    actual fun getLongfellowZkSystemSpec(numAttributes: Int): LongfellowZkSystemSpec = TODO()

    actual fun generateCircuit(jzkSpec: LongfellowZkSystemSpec): ByteString = TODO()

    @OptIn(ExperimentalForeignApi::class)
    private fun kotlinx.cinterop.AutofreeScope.populateRequestedAttributes(
        statements: List<NativeAttribute>,
    ): CPointer<RequestedAttribute> {
        require(statements.isNotEmpty()) { "statements must not be empty" }
        val requestedAttributesArray: CPointer<RequestedAttribute> = allocArray(statements.size)
        statements.forEachIndexed { index, s ->
            val ra = requestedAttributesArray.get(index)
            val nsBytes = s.namespace.encodeToByteArray()
            val idBytes = s.key.encodeToByteArray()
            val valBytes = s.value.toByteArray()

            require(nsBytes.size <= MAX_NAMESPACE_BYTES) {
                "Attribute namespace length ${nsBytes.size} exceeds $MAX_NAMESPACE_BYTES bytes"
            }
            require(idBytes.size <= MAX_ATTR_ID_BYTES) {
                "Attribute identifier length ${idBytes.size} exceeds $MAX_ATTR_ID_BYTES bytes"
            }
            require(valBytes.size <= MAX_ATTR_VALUE_BYTES) {
                "Attribute CBOR value length ${valBytes.size} exceeds $MAX_ATTR_VALUE_BYTES bytes"
            }

            if (nsBytes.isNotEmpty()) {
                nsBytes.usePinned { pinnedArray ->
                    memcpy(
                        __dst = ra.namespace_id.pointed.ptr,
                        __src = pinnedArray.addressOf(0),
                        __n = nsBytes.size.toULong()
                    )
                }
            }
            ra.namespace_len = nsBytes.size.toULong()

            if (idBytes.isNotEmpty()) {
                idBytes.usePinned { pinnedArray ->
                    memcpy(
                        __dst = ra.id.pointed.ptr,
                        __src = pinnedArray.addressOf(0),
                        __n = idBytes.size.toULong()
                    )
                }
            }
            ra.id_len = idBytes.size.toULong()

            if (valBytes.isNotEmpty()) {
                valBytes.usePinned { pinnedArray ->
                    memcpy(
                        __dst = ra.cbor_value.pointed.ptr,
                        __src = pinnedArray.addressOf(0),
                        __n = valBytes.size.toULong()
                    )
                }
            }
            ra.cbor_value_len = valBytes.size.toULong()
        }
        return requestedAttributesArray
    }

    @OptIn(ExperimentalForeignApi::class)
    private fun kotlinx.cinterop.AutofreeScope.buildZkSpecStruct(
        zkSpec: LongfellowZkSystemSpec,
    ): ZkSpecStruct {
        val systemName: CValuesRef<ByteVar> = "longfellow-libzk-v1".cstr
        val zkSpecStruct: ZkSpecStruct = alloc()
        zkSpecStruct.system = systemName.getPointer(this)
        memset(zkSpecStruct.circuit_hash, 0, 65UL)
        val hashBytes = zkSpec.circuitHash.encodeToByteArray()
        require(hashBytes.size <= 64) {
            "Circuit hash length ${hashBytes.size} exceeds 64 bytes"
        }
        if (hashBytes.isNotEmpty()) {
            hashBytes.usePinned { pinned ->
                memcpy(zkSpecStruct.circuit_hash, pinned.addressOf(0), hashBytes.size.toULong())
            }
        }
        zkSpecStruct.num_attributes = zkSpec.numAttributes.toULong()
        zkSpecStruct.version = zkSpec.version.toULong()
        zkSpecStruct.block_enc_hash = zkSpec.blockEncHash.toULong()
        zkSpecStruct.block_enc_sig = zkSpec.blockEncSig.toULong()
        return zkSpecStruct
    }

    @OptIn(ExperimentalForeignApi::class)
    actual fun runMdocProver(
        circuit: ByteString,
        circuitSize: Int,
        mdoc: ByteString,
        mdocSize: Int,
        pkx: String,
        pky: String,
        transcript: ByteString,
        transcriptSize: Int,
        now: String,
        docType: String,
        zkSpec: LongfellowZkSystemSpec,
        statements: List<NativeAttribute>
    ): ByteArray {
        require(circuitSize > 0 && circuitSize == circuit.size) { "Invalid circuit size" }
        require(mdocSize > 0 && mdocSize == mdoc.size) { "Invalid mdoc size" }
        require(transcriptSize > 0 && transcriptSize == transcript.size) { "Invalid transcript size" }
        memScoped {
            val requestedAttributesArray = populateRequestedAttributes(statements)
            val zkSpecStruct = buildZkSpecStruct(zkSpec)

            val proofPtr = alloc<CPointerVar<UByteVar>>().ptr
            val proofLenPtr = alloc<ULongVar>().ptr

            val rc = run_mdoc_prover(
                bcp = circuit.toByteArray().toUByteArray().refTo(0),
                bcsz = circuitSize.toULong(),
                mdoc = mdoc.toByteArray().toUByteArray().refTo(0),
                mdoc_len = mdocSize.toULong(),
                pkx = pkx,
                pky = pky,
                transcript = transcript.toByteArray().toUByteArray().refTo(0),
                tr_len = transcriptSize.toULong(),
                attrs = requestedAttributesArray,
                attrs_len = statements.size.toULong(),
                now = now,
                prf = proofPtr,
                proof_len = proofLenPtr,
                docType = docType,
                zk_spec_version = zkSpecStruct.ptr
            )
            if (rc == MDOC_PROVER_SUCCESS) {
                val proofBufferPointer: CPointer<UByteVar>? = proofPtr.pointed.value
                try {
                    val proofLengthULong = proofLenPtr.pointed.value
                    if (proofBufferPointer != null &&
                        proofLengthULong > 0UL &&
                        proofLengthULong <= Int.MAX_VALUE.toULong()
                    ) {
                        return proofBufferPointer.readBytes(proofLengthULong.toInt())
                    } else {
                        throw ProofGenerationException("Proof generation returned MDOC_PROVER_SUCCESS but proof is empty")
                    }
                } finally {
                    if (proofBufferPointer != null) {
                        free(proofBufferPointer)
                    }
                }
            } else {
                throw ProofGenerationException("Proof generation failed with error code $rc")
            }
        }
    }

    @OptIn(ExperimentalForeignApi::class)
    actual fun runMdocVerifier(
        circuit: ByteString,
        circuitSize: Int,
        pkx: String,
        pky: String,
        transcript: ByteString,
        transcriptSize: Int,
        now: String,
        proof: ByteString,
        proofSize: Int,
        docType: String,
        zkSpec: LongfellowZkSystemSpec,
        statements: Array<NativeAttribute>
    ): Int {
        require(circuitSize > 0 && circuitSize == circuit.size) { "Invalid circuit size" }
        require(transcriptSize > 0 && transcriptSize == transcript.size) { "Invalid transcript size" }
        require(proofSize > 0 && proofSize == proof.size) { "Invalid proof size" }
        memScoped {
            val requestedAttributesArray = populateRequestedAttributes(statements.toList())
            val zkSpecStruct = buildZkSpecStruct(zkSpec)

            return run_mdoc_verifier(
                bcp = circuit.toByteArray().toUByteArray().refTo(0),
                bcsz = circuitSize.toULong(),
                pkx = pkx,
                pky = pky,
                transcript = transcript.toByteArray().toUByteArray().refTo(0),
                tr_len = transcriptSize.toULong(),
                attrs = requestedAttributesArray,
                attrs_len = statements.size.toULong(),
                now = now,
                zkproof = proof.toByteArray().toUByteArray().refTo(0),
                proof_len = proofSize.toULong(),
                docType = docType,
                zk_spec_version = zkSpecStruct.ptr
            ).toInt()
        }
    }
}