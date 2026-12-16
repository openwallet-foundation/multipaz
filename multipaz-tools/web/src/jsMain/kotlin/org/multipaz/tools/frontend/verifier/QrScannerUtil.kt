@file:OptIn(kotlin.js.ExperimentalWasmJsInterop::class)

package org.multipaz.tools.frontend.verifier

import kotlinx.browser.document
import kotlinx.browser.window
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.await
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.io.bytestring.ByteString
import org.khronos.webgl.Uint8ClampedArray
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.DataItem
import org.multipaz.crypto.Crypto
import org.multipaz.mdoc.connectionmethod.MdocConnectionMethod
import org.multipaz.mdoc.connectionmethod.MdocEngagementType
import org.multipaz.mdoc.engagement.DeviceEngagement
import org.multipaz.mdoc.engagement.ReaderEngagement
import org.multipaz.util.fromBase64Url
import org.multipaz.util.fromHex
import org.multipaz.util.toBase64Url
import org.multipaz.util.toHex
import org.w3c.dom.CanvasRenderingContext2D
import org.w3c.dom.HTMLCanvasElement
import org.w3c.dom.Image
import web.file.File
import web.url.URL
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException
import kotlin.js.Promise
import kotlin.math.max
import kotlin.math.roundToInt

@JsModule("jsqr")
@JsNonModule
private external val jsQrModule: dynamic

/**
 * Decodes a QR code from raw RGBA [Uint8ClampedArray] pixel data using `jsqr`.
 */
internal fun decodeQrFromImageData(
    data: Uint8ClampedArray,
    width: Int,
    height: Int,
): String? {
    if (width <= 0 || height <= 0) return null
    val fn = if (jsTypeOf(jsQrModule) == "function") jsQrModule else jsQrModule.default
    val options = js("({ inversionAttempts: 'attemptBoth' })")
    val result = fn(data, width, height, options)
    val raw = result?.data as? String
    return raw?.takeIf { it.isNotBlank() }
}

/**
 * Returns `true` if `navigator.mediaDevices.getUserMedia` is available in this browser context.
 */
fun isWebcamAvailable(): Boolean =
    js("typeof navigator !== 'undefined' && !!navigator.mediaDevices && typeof navigator.mediaDevices.getUserMedia === 'function'")
        .unsafeCast<Boolean>()

internal const val MAX_QR_IMAGE_FILE_BYTES = 10L * 1024L * 1024L // 10 MiB
internal const val MAX_QR_IMAGE_DIMENSION = 8192
internal const val MAX_QR_IMAGE_PIXELS = 25_000_000L
internal const val MAX_QR_INPUT_LENGTH = 64 * 1024

private val ALLOWED_QR_IMAGE_MIME_TYPES = setOf(
    "image/png",
    "image/jpeg",
    "image/jpg",
    "image/webp",
    "image/gif",
    "image/bmp",
)

internal fun validateQrImageFileMetadata(sizeBytes: Long, mimeType: String) {
    require(sizeBytes in 1L..MAX_QR_IMAGE_FILE_BYTES) {
        "QR image file must be non-empty and at most 10 MiB (got $sizeBytes bytes)"
    }
    val normalizedMime = mimeType.trim().lowercase()
    if (normalizedMime.isNotEmpty()) {
        require(normalizedMime in ALLOWED_QR_IMAGE_MIME_TYPES) {
            "Unsupported QR image MIME type '$mimeType'. Supported formats: PNG, JPEG, WebP, GIF, BMP."
        }
    }
}

internal fun validateQrImageDimensions(width: Int, height: Int) {
    require(width > 0 && height > 0) {
        "Invalid QR image dimensions (${width}x$height)"
    }
    val totalPixels = width.toLong() * height.toLong()
    require(
        width <= MAX_QR_IMAGE_DIMENSION &&
            height <= MAX_QR_IMAGE_DIMENSION &&
            totalPixels <= MAX_QR_IMAGE_PIXELS
    ) {
        "QR image dimensions (${width}x$height) exceed safe decoding limits " +
            "(max ${MAX_QR_IMAGE_DIMENSION}px edge, $MAX_QR_IMAGE_PIXELS pixels)"
    }
}

/**
 * Initializes the native browser `BarcodeDetector` configured for `qr_code` if supported,
 * otherwise returns `null` so callers fall back to `jsQR`.
 */
internal suspend fun createNativeQrBarcodeDetectorOrNull(): dynamic {
    val ctor = window.asDynamic().BarcodeDetector ?: return null
    return try {
        val getSupported = ctor.getSupportedFormats
        if (getSupported != null && getSupported != undefined) {
            val formats = ctor.getSupportedFormats().unsafeCast<Promise<Array<String>>>().await()
            if (!formats.contains("qr_code")) {
                return null
            }
        }
        js("new window.BarcodeDetector({ formats: ['qr_code'] })")
    } catch (e: CancellationException) {
        throw e
    } catch (e: Error) {
        throw e
    } catch (_: Throwable) {
        null
    }
}

/**
 * Attempts to detect and decode a QR code from a video or image DOM element using
 * [nativeDetector] when available, falling back to offscreen `<canvas>` extraction + `jsQR`.
 */
internal suspend fun detectQrOnElement(
    source: dynamic,
    sourceWidth: Int,
    sourceHeight: Int,
    canvas: HTMLCanvasElement,
    nativeDetector: dynamic,
    maxCanvasEdge: Int = 720,
    fallbackToJsQrWhenNativeEmpty: Boolean = false,
): String? {
    if (sourceWidth <= 0 || sourceHeight <= 0) return null

    val longestEdge = max(sourceWidth, sourceHeight)
    val scale = if (longestEdge > maxCanvasEdge) maxCanvasEdge.toDouble() / longestEdge.toDouble() else 1.0
    val targetWidth = max(1, (sourceWidth * scale).roundToInt())
    val targetHeight = max(1, (sourceHeight * scale).roundToInt())
    if (source !== canvas || targetWidth != sourceWidth || targetHeight != sourceHeight) {
        if (canvas.width != targetWidth) canvas.width = targetWidth
        if (canvas.height != targetHeight) canvas.height = targetHeight
        val ctx = canvas.getContext("2d") as? CanvasRenderingContext2D ?: return null
        ctx.asDynamic().drawImage(source, 0, 0, targetWidth, targetHeight)
    }

    var nativeSucceeded = false
    if (nativeDetector != null) {
        try {
            val detected = nativeDetector.detect(canvas).unsafeCast<Promise<Array<dynamic>>>().await()
            nativeSucceeded = true
            for (barcode in detected) {
                val raw = barcode?.rawValue as? String
                if (!raw.isNullOrBlank()) {
                    return raw
                }
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Error) {
            throw e
        } catch (_: Throwable) {
            nativeSucceeded = false
        }
    }

    if (nativeSucceeded && !fallbackToJsQrWhenNativeEmpty) {
        return null
    }

    val ctx = canvas.getContext("2d") as? CanvasRenderingContext2D ?: return null
    val imageData = ctx.getImageData(0.0, 0.0, targetWidth.toDouble(), targetHeight.toDouble())
    return decodeQrFromImageData(imageData.data, targetWidth, targetHeight)
}

/**
 * Decodes a QR code from an uploaded image [File] using `BarcodeDetector` and `jsQR`.
 */
suspend fun decodeQrFromImageFile(file: File): String? {
    validateQrImageFileMetadata(
        sizeBytes = file.size.toDouble().toLong(),
        mimeType = file.type,
    )
    val objectUrl = URL.createObjectURL(file)
    try {
        val img = suspendCancellableCoroutine<Image> { cont ->
            val image = Image()
            val dyn = image.asDynamic()
            dyn.onload = { _: dynamic ->
                dyn.onload = null
                dyn.onerror = null
                if (cont.isActive) {
                    cont.resume(image)
                }
            }
            dyn.onerror = { _: dynamic ->
                dyn.onload = null
                dyn.onerror = null
                if (cont.isActive) {
                    cont.resumeWithException(IllegalArgumentException("Could not load selected image file"))
                }
            }
            cont.invokeOnCancellation {
                dyn.onload = null
                dyn.onerror = null
            }
            image.src = objectUrl
        }
        validateQrImageDimensions(img.naturalWidth, img.naturalHeight)
        val canvas = document.createElement("canvas") as HTMLCanvasElement
        val longestEdge = max(img.naturalWidth, img.naturalHeight)
        val scale = if (longestEdge > 1600) 1600.0 / longestEdge.toDouble() else 1.0
        val targetWidth = max(1, (img.naturalWidth * scale).roundToInt())
        val targetHeight = max(1, (img.naturalHeight * scale).roundToInt())
        canvas.width = targetWidth
        canvas.height = targetHeight
        val ctx = canvas.getContext("2d") as? CanvasRenderingContext2D
            ?: throw IllegalStateException("Canvas 2D context unavailable")
        ctx.asDynamic().drawImage(img, 0, 0, targetWidth, targetHeight)

        val detector = createNativeQrBarcodeDetectorOrNull()
        return detectQrOnElement(
            source = canvas,
            sourceWidth = targetWidth,
            sourceHeight = targetHeight,
            canvas = canvas,
            nativeDetector = detector,
            maxCanvasEdge = 1600,
            fallbackToJsQrWhenNativeEmpty = true,
        )
    } finally {
        URL.revokeObjectURL(objectUrl)
    }
}

/**
 * Decoded ISO/IEC 18013-5 Device QR (`mdoc:<base64url(DeviceEngagement)>`) payload and BLE
 * peripheral connection suitability for Web Bluetooth.
 */
data class ParsedDeviceQrEngagement(
    val qrUri: String,
    val encodedDeviceEngagement: ByteString,
    val deviceEngagementHex: String,
    val deviceEngagementItem: DataItem,
    val deviceEngagement: DeviceEngagement,
    val gattPeripheral: MdocConnectionMethod.Ble.GattPeripheral?,
    val unsupportedReason: String?,
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is ParsedDeviceQrEngagement) return false
        return qrUri == other.qrUri &&
            encodedDeviceEngagement == other.encodedDeviceEngagement &&
            gattPeripheral == other.gattPeripheral &&
            unsupportedReason == other.unsupportedReason
    }

    override fun hashCode(): Int {
        var result = qrUri.hashCode()
        result = 31 * result + encodedDeviceEngagement.hashCode()
        result = 31 * result + (gattPeripheral?.hashCode() ?: 0)
        result = 31 * result + (unsupportedReason?.hashCode() ?: 0)
        return result
    }
}

private val WHITESPACE_REGEX = Regex("\\s+")
private val HEX_CLEANUP_REGEX = Regex("[\\s:]")
private val HEX_STRING_REGEX = Regex("^[0-9a-fA-F]+$")

/**
 * Parses an ISO/IEC 18013-5 Device QR URI (`mdoc:<base64url>`) or raw CBOR hex string into a
 * [ParsedDeviceQrEngagement], preserving the exact raw `DeviceEngagement` bytes for
 * `SessionTranscript` derivation and selecting the [MdocConnectionMethod.Ble.GattPeripheral]
 * connection method if present.
 */
fun parseDeviceEngagementQrInput(rawInput: String): ParsedDeviceQrEngagement {
    require(rawInput.length <= MAX_QR_INPUT_LENGTH) {
        "Device QR input exceeds maximum allowed length ($MAX_QR_INPUT_LENGTH characters)."
    }
    val trimmed = rawInput.trim()
    require(trimmed.isNotEmpty()) {
        "Enter an ISO 18013-5 Device QR URI ('mdoc:...') or raw DeviceEngagement CBOR hex."
    }
    val lower = trimmed.lowercase()
    if (lower.startsWith("${DeviceEngagement.QR_URI_PREFIX}//")) {
        throw IllegalArgumentException(
            "This looks like an ISO 18013-7 Annex A URI ('${DeviceEngagement.QR_URI_PREFIX}//...'), " +
                "not an ISO 18013-5 Device QR ('${DeviceEngagement.QR_URI_PREFIX}...')."
        )
    }
    if (lower.startsWith(ReaderEngagement.QR_URI_PREFIX)) {
        throw IllegalArgumentException(
            "This looks like an ISO 18013-5 Reader QR URI ('${ReaderEngagement.QR_URI_PREFIX}...'), " +
                "not a Device QR ('${DeviceEngagement.QR_URI_PREFIX}...')."
        )
    }

    val encodedBytes: ByteArray = if (lower.startsWith(DeviceEngagement.QR_URI_PREFIX)) {
        val payload = trimmed.substring(DeviceEngagement.QR_URI_PREFIX.length).replace(WHITESPACE_REGEX, "")
        require(payload.isNotEmpty()) {
            "Device QR 'mdoc:' URI is missing its base64url DeviceEngagement payload."
        }
        try {
            payload.fromBase64Url()
        } catch (e: Throwable) {
            throw IllegalArgumentException("Invalid base64url payload in Device QR URI: ${e.message ?: e}", e)
        }
    } else {
        val cleanedHex = trimmed.replace(HEX_CLEANUP_REGEX, "")
        if (cleanedHex.isEmpty() || cleanedHex.length % 2 != 0 || !HEX_STRING_REGEX.matches(cleanedHex)) {
            throw IllegalArgumentException(
                "Expected an ISO 18013-5 Device QR URI starting with 'mdoc:' or raw DeviceEngagement CBOR hex."
            )
        }
        try {
            cleanedHex.fromHex()
        } catch (e: Throwable) {
            throw IllegalArgumentException("Invalid hex DeviceEngagement payload: ${e.message ?: e}", e)
        }
    }

    val encodedByteString = ByteString(encodedBytes)
    val deviceEngagementItem = try {
        Cbor.decode(encodedByteString)
    } catch (e: Throwable) {
        throw IllegalArgumentException("Invalid CBOR in DeviceEngagement: ${e.message ?: e}", e)
    }
    val deviceEngagement = try {
        DeviceEngagement.fromDataItem(
            dataItem = deviceEngagementItem,
            engagementType = MdocEngagementType.DEVICE_QR,
        )
    } catch (e: Throwable) {
        throw IllegalArgumentException("Invalid ISO 18013-5 DeviceEngagement CBOR: ${e.message ?: e}", e)
    }

    val gattPeripheral = deviceEngagement.connectionMethods
        .filterIsInstance<MdocConnectionMethod.Ble.GattPeripheral>()
        .firstOrNull { it.uuid != null }

    val unsupportedReasons = mutableListOf<String>()
    if (gattPeripheral == null) {
        val offered = deviceEngagement.connectionMethods.joinToString(", ") { it.toString() }.ifEmpty { "none" }
        unsupportedReasons.add(
            "Web Bluetooth requires wallet BLE peripheral server mode (GattPeripheral) with a service UUID. " +
                "This DeviceEngagement offered: $offered. Enable BLE peripheral server mode in the wallet or " +
                "switch to Proximity BLE (Reader QR)."
        )
    }
    val curve = deviceEngagement.eDeviceKey.curve
    if (!curve.supportsKeyAgreement || curve !in Crypto.supportedCurves) {
        val supportedCurvesText = getSessionEncryptionAlgorithmOptions()
            .filter { it.browserSupported }
            .joinToString(", ") { it.shortLabel }
        unsupportedReasons.add(
            "Wallet DeviceEngagement uses session encryption curve ${curve.jwkName}, which is not " +
                "supported by Web Crypto in this browser (supported: $supportedCurvesText)."
        )
    }
    val unsupportedReason = unsupportedReasons.takeIf { it.isNotEmpty() }?.joinToString(" ")

    return ParsedDeviceQrEngagement(
        qrUri = "${DeviceEngagement.QR_URI_PREFIX}${encodedBytes.toBase64Url()}",
        encodedDeviceEngagement = encodedByteString,
        deviceEngagementHex = encodedBytes.toHex(),
        deviceEngagementItem = deviceEngagementItem,
        deviceEngagement = deviceEngagement,
        gattPeripheral = gattPeripheral,
        unsupportedReason = unsupportedReason,
    )
}
