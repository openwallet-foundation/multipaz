package org.multipaz.compose

import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisallowComposableCalls
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.ui.ExperimentalComposeUiApi
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asSkiaBitmap
import androidx.compose.ui.graphics.toComposeImageBitmap
import androidx.compose.ui.window.DialogProperties
import kotlinx.coroutines.CoroutineScope
import kotlinx.io.bytestring.ByteString
import org.jetbrains.skia.Canvas
import org.jetbrains.skia.EncodedImageFormat
import org.jetbrains.skia.Image
import org.jetbrains.skia.Surface
import org.multipaz.compose.camera.CameraFrame
import org.multipaz.facematch.OverlayFrame
import org.multipaz.jpeg2000.decodeJpeg2000ToBufferedImage
import org.multipaz.util.Logger
import kotlin.coroutines.CoroutineContext

private const val TAG = "Util.jvm"

actual fun getApplicationInfo(appId: String): ApplicationInfo {
    throw NotImplementedError("ApplicationInfo is not available on JVM Desktop")
}

actual fun decodeImage(encodedData: ByteString): ImageBitmap {
    try {
        return Image.makeFromEncoded(encodedData.toByteArray()).use { image ->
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
        }
    } catch (_: Exception) {
    }
    try {
        val j2kImage = decodeJpeg2000ToBufferedImage(encodedData)
        if (j2kImage != null) {
            val pixels = j2kImage.width.toLong() * j2kImage.height.toLong()
            if (j2kImage.width <= 0 || j2kImage.height <= 0 || pixels > MAX_DECODED_IMAGE_PIXELS) {
                Logger.e(
                    TAG,
                    "Rejected oversized J2K image (${j2kImage.width}x${j2kImage.height})"
                )
                return ImageBitmap(1, 1)
            }
            return j2kImage.toComposeImageBitmap()
        }
    } catch (e: Exception) {
        Logger.e(TAG, "Failed to decode JPEG 2000 image (${encodedData.size} bytes)", e)
    }
    Logger.e(TAG, "Failed to decode image (${encodedData.size} bytes)")
    return ImageBitmap(1, 1)
}

actual fun encodeImageToPng(image: ImageBitmap): ByteString {
    return Image.makeFromBitmap(image.asSkiaBitmap()).use { skiaImage ->
        val data = skiaImage.encodeToData(EncodedImageFormat.PNG, 100)
            ?: throw IllegalStateException("Error encoding image to PNG")
        data.use { ByteString(it.bytes) }
    }
}

actual fun cropRotateScaleImage(
    frameData: CameraFrame,
    cx: Double,
    cy: Double,
    angleDegrees: Double,
    outputWidthPx: Int,
    outputHeightPx: Int,
    targetWidthPx: Int
): ImageBitmap {
    return frameData.cameraImage.toImageBitmap().cropRotateScaleImage(
        cx = cx,
        cy = cy,
        angleDegrees = angleDegrees,
        outputWidthPx = outputWidthPx,
        outputHeightPx = outputHeightPx,
        targetWidthPx = targetWidthPx
    )
}

actual fun ImageBitmap.cropRotateScaleImage(
    cx: Double,
    cy: Double,
    angleDegrees: Double,
    outputWidthPx: Int,
    outputHeightPx: Int,
    targetWidthPx: Int
): ImageBitmap {
    require(outputWidthPx > 0 && outputHeightPx > 0 && targetWidthPx > 0) {
        "Image crop/scale dimensions must be positive: output=${outputWidthPx}x${outputHeightPx}, targetWidth=$targetWidthPx"
    }
    val scale = targetWidthPx.toFloat() / outputWidthPx.toFloat()
    val finalHeightPx = (outputHeightPx * scale).toInt().coerceAtLeast(1)
    return Surface.makeRasterN32Premul(targetWidthPx, finalHeightPx).use { surface ->
        val canvas: Canvas = surface.canvas
        canvas.translate(targetWidthPx / 2f, finalHeightPx / 2f)
        canvas.scale(scale, scale)
        canvas.rotate(angleDegrees.toFloat())
        canvas.translate(-cx.toFloat(), -cy.toFloat())
        Image.makeFromBitmap(this.asSkiaBitmap()).use { srcImage ->
            canvas.drawImage(srcImage, 0f, 0f)
        }
        surface.makeImageSnapshot().use { snapshot ->
            snapshot.toComposeImageBitmap()
        }
    }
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

@OptIn(ExperimentalComposeUiApi::class)
internal actual fun fullScreenDialogProperties(): DialogProperties =
    DialogProperties(
        usePlatformDefaultWidth = false,
        usePlatformInsets = false
    )

@Composable
internal actual fun FullScreenDialogEffect() {
}

@Composable
actual fun KeepScreenOnEffect() {
}
