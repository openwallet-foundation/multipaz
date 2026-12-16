package org.multipaz.compose

import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisallowComposableCalls
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asSkiaBitmap
import androidx.compose.ui.graphics.toComposeImageBitmap
import kotlinx.coroutines.CoroutineScope
import kotlinx.io.bytestring.ByteString
import org.jetbrains.skia.EncodedImageFormat
import org.jetbrains.skia.Image
import org.jetbrains.skia.ImageInfo
import org.multipaz.compose.camera.CameraFrame
import org.multipaz.compose.camera.CameraImage
import org.multipaz.facematch.OverlayFrame
import org.multipaz.util.Logger
import kotlin.coroutines.CoroutineContext
import kotlin.math.PI

private const val TAG = "Util.web"

actual fun getApplicationInfo(appId: String): ApplicationInfo {
    throw NotImplementedError("This information is not available not implemented on Js or WasmJS")
}

actual fun decodeImage(encodedData: ByteString): ImageBitmap {
    return try {
        val image = Image.makeFromEncoded(encodedData.toByteArray())
        try {
            val pixels = image.width.toLong() * image.height.toLong()
            if (image.width <= 0 || image.height <= 0 || pixels > MAX_DECODED_IMAGE_PIXELS) {
                Logger.e(
                    TAG,
                    "Rejected oversized image (${image.width}x${image.height}, " +
                        "${encodedData.size} bytes)"
                )
                return ImageBitmap(1, 1)
            }
            image.toComposeImageBitmap()
        } finally {
            image.close()
        }
    } catch (e: Exception) {
        Logger.e(TAG, "Failed to decode image (${encodedData.size} bytes)", e)
        ImageBitmap(1, 1)
    }
}

actual fun encodeImageToPng(image: ImageBitmap): ByteString {
    val data = Image.makeFromBitmap(image.asSkiaBitmap()).encodeToData(EncodedImageFormat.PNG, 100)
        ?: throw IllegalStateException("Error encoding image to PNG")
    return ByteString(data.bytes)
}


actual fun cropRotateScaleImage(
    frameData: CameraFrame,
    cx: Double, // From top-left of image data, Y increases downwards.
    cy: Double, // From top-left of image data, Y increases downwards.
    angleDegrees: Double,
    outputWidthPx: Int,
    outputHeightPx: Int,
    targetWidthPx: Int
): ImageBitmap {
    TODO("cropRotateScaleImage() not yet implemented")
}

actual fun ImageBitmap.cropRotateScaleImage(
    cx: Double,
    cy: Double,
    angleDegrees: Double,
    outputWidthPx: Int,
    outputHeightPx: Int,
    targetWidthPx: Int
): ImageBitmap {
    TODO("ImageBitmap.cropRotateScaleImage() not yet implemented")
}

@Composable
actual fun rememberUiBoundCoroutineScope(
    getContext: @DisallowComposableCalls () -> CoroutineContext
): CoroutineScope = rememberCoroutineScope(getContext)

actual fun OverlayFrame.toImageBitmap(): ImageBitmap {
    return (platformHandle as? ImageBitmap) ?: ImageBitmap(width, height)
}

@Composable
internal actual fun ScreenBrightnessEffect(brightness: Float?) {
}

@OptIn(androidx.compose.ui.ExperimentalComposeUiApi::class)
internal actual fun fullScreenDialogProperties(): androidx.compose.ui.window.DialogProperties =
    androidx.compose.ui.window.DialogProperties(
        usePlatformDefaultWidth = false,
        usePlatformInsets = false
    )

@Composable
internal actual fun FullScreenDialogEffect() {
}

@Composable
actual fun KeepScreenOnEffect() {
}




