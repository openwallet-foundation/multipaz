package org.multipaz.mdoc.zkp.longfellow

import kotlinx.io.Buffer
import kotlinx.io.bytestring.ByteString
import kotlinx.io.readByteArray

private const val MAX_CIRCUIT_HASH_BYTES = 64
private const val MAX_NAMESPACE_BYTES = 64
private const val MAX_ATTR_ID_BYTES = 32
private const val MAX_ATTR_VALUE_BYTES = 64

private fun Buffer.writeU32Le(value: Int) {
    writeByte((value and 0xFF).toByte())
    writeByte(((value ushr 8) and 0xFF).toByte())
    writeByte(((value ushr 16) and 0xFF).toByte())
    writeByte(((value ushr 24) and 0xFF).toByte())
}

private fun Buffer.writeBytesWithLen(bytes: ByteArray) {
    writeU32Le(bytes.size)
    write(bytes)
}

private fun Buffer.writeStrWithLen(value: String) {
    writeBytesWithLen(value.encodeToByteArray())
}

private fun requireU31(name: String, value: Long): Int {
    require(value in 0L..Int.MAX_VALUE.toLong()) {
        "$name value $value is out of 32-bit signed integer bounds"
    }
    return value.toInt()
}

private fun Buffer.writeSpecAndStatements(
    zkSpec: LongfellowZkSystemSpec,
    statements: List<NativeAttribute>,
) {
    val hashBytes = zkSpec.circuitHash.encodeToByteArray()
    require(hashBytes.size <= MAX_CIRCUIT_HASH_BYTES) {
        "Circuit hash length ${hashBytes.size} exceeds $MAX_CIRCUIT_HASH_BYTES bytes"
    }
    writeBytesWithLen(hashBytes)
    writeU32Le(requireU31("version", zkSpec.version))
    writeU32Le(requireU31("numAttributes", zkSpec.numAttributes))
    writeU32Le(requireU31("blockEncHash", zkSpec.blockEncHash))
    writeU32Le(requireU31("blockEncSig", zkSpec.blockEncSig))

    writeU32Le(statements.size)
    for (s in statements) {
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

        writeBytesWithLen(nsBytes)
        writeBytesWithLen(idBytes)
        writeBytesWithLen(valBytes)
    }
}

private class ByteReader(private val bytes: ByteArray) {
    private var pos: Int = 0

    fun readU32Le(): Int {
        require(pos + 4 <= bytes.size) { "Unexpected EOF reading u32 from WASM response" }
        val v = (bytes[pos].toInt() and 0xFF) or
            ((bytes[pos + 1].toInt() and 0xFF) shl 8) or
            ((bytes[pos + 2].toInt() and 0xFF) shl 16) or
            ((bytes[pos + 3].toInt() and 0xFF) shl 24)
        pos += 4
        return v
    }

    fun readStr(): String {
        val len = readU32Le()
        require(len >= 0 && len <= bytes.size - pos) { "Invalid string length $len in WASM response" }
        val s = bytes.decodeToString(startIndex = pos, endIndex = pos + len)
        pos += len
        return s
    }

    fun requireEnd() {
        require(pos == bytes.size) { "Trailing bytes in WASM response" }
    }
}

internal actual object LongfellowNatives {
    actual suspend fun initialize() {
        LongfellowWasmBridge.initialize()
    }

    actual fun getLongfellowZkSystemSpec(numAttributes: Int): LongfellowZkSystemSpec {
        require(numAttributes > 0) { "numAttributes must be positive" }
        val respBytes = LongfellowWasmBridge.findZkSpec(numAttributes, 0)
            ?: error("Could not find ZkSpec for $numAttributes attributes")
        val reader = ByteReader(respBytes)
        val system = reader.readStr()
        val circuitHash = reader.readStr()
        val numAttrs = reader.readU32Le().toUInt().toLong()
        val version = reader.readU32Le().toUInt().toLong()
        val blockEncHash = reader.readU32Le().toUInt().toLong()
        val blockEncSig = reader.readU32Le().toUInt().toLong()
        reader.requireEnd()
        return LongfellowZkSystemSpec(
            system = system,
            circuitHash = circuitHash,
            numAttributes = numAttrs,
            version = version,
            blockEncHash = blockEncHash,
            blockEncSig = blockEncSig,
        )
    }

    actual fun generateCircuit(jzkSpec: LongfellowZkSystemSpec): ByteString {
        throw UnsupportedOperationException("Circuit generation is not supported on Web targets")
    }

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
        require(statements.isNotEmpty()) { "statements must not be empty" }

        val buffer = Buffer().apply {
            writeBytesWithLen(circuit.toByteArray())
            writeBytesWithLen(mdoc.toByteArray())
            writeStrWithLen(pkx)
            writeStrWithLen(pky)
            writeBytesWithLen(transcript.toByteArray())
            writeStrWithLen(now)
            writeStrWithLen(docType)
            writeSpecAndStatements(zkSpec, statements)
        }
        return LongfellowWasmBridge.runProver(buffer.readByteArray())
    }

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
        require(statements.isNotEmpty()) { "statements must not be empty" }

        val buffer = Buffer().apply {
            writeBytesWithLen(circuit.toByteArray())
            writeStrWithLen(pkx)
            writeStrWithLen(pky)
            writeBytesWithLen(transcript.toByteArray())
            writeStrWithLen(now)
            writeStrWithLen(docType)
            writeBytesWithLen(proof.toByteArray())
            writeSpecAndStatements(zkSpec, statements.toList())
        }
        return LongfellowWasmBridge.runVerifier(buffer.readByteArray())
    }
}
