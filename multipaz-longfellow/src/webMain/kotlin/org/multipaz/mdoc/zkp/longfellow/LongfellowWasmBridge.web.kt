@file:OptIn(ExperimentalWasmJsInterop::class)

package org.multipaz.mdoc.zkp.longfellow

import js.promise.Promise
import js.promise.await
import js.typedarrays.Uint8Array
import js.typedarrays.toByteArray
import js.typedarrays.toUint8Array
import kotlin.coroutines.cancellation.CancellationException
import kotlin.js.ExperimentalWasmJsInterop
import kotlin.js.JsAny
import kotlin.js.js

private fun createWasmStateRef(): JsAny = js("({ module: null, memory: null })")

private fun readStateModule(stateRef: JsAny): JsAny? = js("stateRef.module")

private fun createWasmImports(stateRef: JsAny): JsAny = js(
    """({
        env: {
            longfellow_getrandom: function(ptr, len) {
                try {
                    var mem = stateRef.memory;
                    var c = globalThis.crypto;
                    if (!mem || !c || typeof c.getRandomValues !== 'function') {
                        return -1;
                    }
                    var uPtr = ptr >>> 0;
                    var uLen = len >>> 0;
                    if (uPtr + uLen > mem.buffer.byteLength) {
                        return -1;
                    }
                    var view = new Uint8Array(mem.buffer, uPtr, uLen);
                    for (var offset = 0; offset < uLen; offset += 65536) {
                        var chunkLen = Math.min(65536, uLen - offset);
                        c.getRandomValues(view.subarray(offset, offset + chunkLen));
                    }
                    return 0;
                } catch (e) {
                    return -1;
                }
            }
        }
    })"""
)

private fun instantiateWasmAsync(
    wasmBytes: Uint8Array<*>,
    imports: JsAny,
    stateRef: JsAny,
): Promise<JsAny> = js(
    """WebAssembly.instantiate(wasmBytes, imports).then(function(res) {
        stateRef.module = res.module;
        stateRef.memory = res.instance.exports.memory;
        return res.instance;
    })"""
)

private fun instantiateModuleAsync(
    module: JsAny,
    imports: JsAny,
    stateRef: JsAny,
): Promise<JsAny> = js(
    """WebAssembly.instantiate(module, imports).then(function(instance) {
        stateRef.module = module;
        stateRef.memory = instance.exports.memory;
        return instance;
    })"""
)

private fun instantiateWasmSync(
    wasmBytes: Uint8Array<*>,
    imports: JsAny,
    stateRef: JsAny,
): JsAny = js(
    """(function() {
        var mod = new WebAssembly.Module(wasmBytes);
        var instance = new WebAssembly.Instance(mod, imports);
        stateRef.module = mod;
        stateRef.memory = instance.exports.memory;
        return instance;
    })()"""
)

private fun instantiateModuleSync(
    module: JsAny,
    imports: JsAny,
    stateRef: JsAny,
): JsAny = js(
    """(function() {
        var instance = new WebAssembly.Instance(module, imports);
        stateRef.module = module;
        stateRef.memory = instance.exports.memory;
        return instance;
    })()"""
)

private fun wasmAlloc(instance: JsAny, size: Int): Int =
    js("(instance.exports.wasm_alloc(size >>> 0) | 0)")

private fun wasmDealloc(instance: JsAny, ptr: Int, size: Int): Unit = js(
    """(function() {
        var uPtr = ptr >>> 0;
        var uLen = size >>> 0;
        var buf = instance.exports.memory.buffer;
        if (uPtr > 0 && uLen > 0 && uPtr + uLen <= buf.byteLength) {
            new Uint8Array(buf, uPtr, uLen).fill(0);
        }
        instance.exports.wasm_dealloc(uPtr, uLen);
    })()"""
)

private fun wasmWriteBytes(instance: JsAny, ptr: Int, bytes: Uint8Array<*>): Unit =
    js("(function() { new Uint8Array(instance.exports.memory.buffer, ptr >>> 0, bytes.length).set(bytes); })()")

private fun wasmReadBytes(instance: JsAny, ptr: Int, len: Int): Uint8Array<*> =
    js("new Uint8Array(instance.exports.memory.buffer, ptr >>> 0, len >>> 0).slice()")

private fun wasmRunVerifier(instance: JsAny, reqPtr: Int, reqLen: Int): Int =
    js("(instance.exports.wasm_run_mdoc_verifier(reqPtr >>> 0, reqLen >>> 0) | 0)")

private fun wasmRunProver(instance: JsAny, reqPtr: Int, reqLen: Int, outMetaPtr: Int): Int =
    js("(instance.exports.wasm_run_mdoc_prover(reqPtr >>> 0, reqLen >>> 0, outMetaPtr >>> 0) | 0)")

private fun wasmFindZkSpec(instance: JsAny, numAttrs: Int, version: Int, outMetaPtr: Int): Int =
    js("(instance.exports.wasm_find_zk_spec_by_attributes(numAttrs >>> 0, version >>> 0, outMetaPtr >>> 0) | 0)")

internal object LongfellowWasmBridge {
    private var cachedModule: JsAny? = null
    private var cachedInstance: JsAny? = null
    private var initPromise: Promise<JsAny>? = null
    private var pendingStateRef: JsAny? = null

    private fun resetInstance() {
        cachedInstance = null
        initPromise = null
        pendingStateRef = null
    }

    private fun isTrapException(e: Throwable): Boolean =
        e !is CancellationException &&
            e !is ProofGenerationException &&
            e !is IllegalArgumentException

    suspend fun initialize() {
        if (cachedInstance != null) {
            return
        }
        val promise = initPromise ?: run {
            val stateRef = createWasmStateRef()
            val imports = createWasmImports(stateRef)
            val existingModule = cachedModule
            val p = if (existingModule != null) {
                instantiateModuleAsync(existingModule, imports, stateRef)
            } else {
                instantiateWasmAsync(wasmPayload.toUint8Array(), imports, stateRef)
            }
            pendingStateRef = stateRef
            initPromise = p
            p
        }
        try {
            val instance = promise.await()
            if (initPromise === promise) {
                pendingStateRef?.let { ref ->
                    readStateModule(ref)?.let { cachedModule = it }
                }
                cachedInstance = instance
                initPromise = null
                pendingStateRef = null
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Throwable) {
            if (initPromise === promise) {
                initPromise = null
                pendingStateRef = null
            }
            throw e
        }
    }

    private fun getOrInitInstanceSync(): JsAny {
        cachedInstance?.let { return it }
        return try {
            val stateRef = createWasmStateRef()
            val imports = createWasmImports(stateRef)
            val existingModule = cachedModule
            val instance = if (existingModule != null) {
                instantiateModuleSync(existingModule, imports, stateRef)
            } else {
                instantiateWasmSync(wasmPayload.toUint8Array(), imports, stateRef)
            }
            readStateModule(stateRef)?.let { cachedModule = it }
            cachedInstance = instance
            initPromise = null
            pendingStateRef = null
            instance
        } catch (e: Throwable) {
            throw IllegalStateException(
                "Failed to synchronously initialize Longfellow WASM; call LongfellowZkSystem.initialize() before calling proof APIs.",
                e
            )
        }
    }

    private fun allocateOrThrow(instance: JsAny, size: Int): Int {
        val ptr = wasmAlloc(instance, size)
        if (ptr == 0) {
            throw IllegalStateException("Longfellow WASM memory allocation of $size bytes failed")
        }
        return ptr
    }

    private fun readIntLe(bytes: ByteArray, offset: Int): Int =
        (bytes[offset].toInt() and 0xFF) or
            ((bytes[offset + 1].toInt() and 0xFF) shl 8) or
            ((bytes[offset + 2].toInt() and 0xFF) shl 16) or
            ((bytes[offset + 3].toInt() and 0xFF) shl 24)

    private inline fun <T> withInstance(block: (JsAny) -> T): T {
        val instance = getOrInitInstanceSync()
        return try {
            block(instance)
        } catch (e: Throwable) {
            if (isTrapException(e)) {
                resetInstance()
            }
            throw e
        }
    }

    private fun runWithMetaOutput(
        instance: JsAny,
        invoke: (outMetaPtr: Int) -> Int,
    ): Pair<Int, ByteArray?> {
        val outMetaPtr = allocateOrThrow(instance, 8)
        var outPtr = 0
        var outLen = 0
        var trapped = false
        try {
            val rc = invoke(outMetaPtr)
            if (rc != 0) {
                return rc to null
            }
            val metaBytes = wasmReadBytes(instance, outMetaPtr, 8).toByteArray()
            outPtr = readIntLe(metaBytes, 0)
            outLen = readIntLe(metaBytes, 4)
            if (outPtr == 0 || outLen <= 0) {
                throw IllegalStateException("Longfellow WASM returned invalid output buffer ($outPtr, $outLen)")
            }
            return 0 to wasmReadBytes(instance, outPtr, outLen).toByteArray()
        } catch (e: Throwable) {
            if (isTrapException(e)) {
                trapped = true
            }
            throw e
        } finally {
            if (!trapped) {
                if (outPtr != 0 && outLen > 0) {
                    wasmDealloc(instance, outPtr, outLen)
                }
                wasmDealloc(instance, outMetaPtr, 8)
            }
        }
    }

    fun runVerifier(requestBytes: ByteArray): Int = withInstance { instance ->
        val reqPtr = allocateOrThrow(instance, requestBytes.size)
        var trapped = false
        try {
            wasmWriteBytes(instance, reqPtr, requestBytes.toUint8Array())
            wasmRunVerifier(instance, reqPtr, requestBytes.size)
        } catch (e: Throwable) {
            if (isTrapException(e)) {
                trapped = true
            }
            throw e
        } finally {
            if (!trapped) {
                wasmDealloc(instance, reqPtr, requestBytes.size)
            }
        }
    }

    fun runProver(requestBytes: ByteArray): ByteArray = withInstance { instance ->
        val reqPtr = allocateOrThrow(instance, requestBytes.size)
        var trapped = false
        try {
            wasmWriteBytes(instance, reqPtr, requestBytes.toUint8Array())
            val (rc, output) = runWithMetaOutput(instance) { outMetaPtr ->
                wasmRunProver(instance, reqPtr, requestBytes.size, outMetaPtr)
            }
            if (rc != 0) {
                throw ProofGenerationException("Proof generation failed with error code $rc")
            }
            output ?: throw ProofGenerationException("Proof generation returned null proof buffer")
        } catch (e: Throwable) {
            if (isTrapException(e)) {
                trapped = true
            }
            throw e
        } finally {
            if (!trapped) {
                wasmDealloc(instance, reqPtr, requestBytes.size)
            }
        }
    }

    fun findZkSpec(numAttributes: Int, version: Int): ByteArray? = withInstance { instance ->
        val (rc, output) = runWithMetaOutput(instance) { outMetaPtr ->
            wasmFindZkSpec(instance, numAttributes, version, outMetaPtr)
        }
        if (rc != 0) null else output
    }
}
