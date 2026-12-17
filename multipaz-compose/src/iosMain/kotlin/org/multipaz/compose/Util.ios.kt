package org.multipaz.compose

import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisallowComposableCalls
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asSkiaBitmap
import androidx.compose.ui.graphics.toComposeImageBitmap
import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.cinterop.refTo
import kotlinx.cinterop.useContents
import kotlinx.coroutines.CoroutineScope
import kotlinx.io.bytestring.ByteString
import org.jetbrains.skia.EncodedImageFormat
import org.jetbrains.skia.Image
import org.jetbrains.skia.ImageInfo
import org.multipaz.compose.camera.CameraFrame
import org.multipaz.compose.camera.CameraImage
import org.multipaz.compose.camera.toSkiaImage
import org.multipaz.facematch.OverlayFrame
import org.multipaz.util.Logger
import platform.CoreGraphics.CGBitmapContextCreate
import platform.CoreGraphics.CGBitmapContextCreateImage
import platform.CoreGraphics.CGColorSpaceCreateDeviceRGB
import platform.CoreGraphics.CGContextRotateCTM
import platform.CoreGraphics.CGContextScaleCTM
import platform.CoreGraphics.CGContextTranslateCTM
import platform.CoreGraphics.CGImageAlphaInfo
import platform.CoreGraphics.CGRectMake
import platform.CoreGraphics.CGSizeMake
import platform.UIKit.UIApplication
import platform.UIKit.UIGraphicsImageRenderer
import platform.UIKit.UIGraphicsImageRendererFormat
import platform.UIKit.UIImage
import platform.UIKit.UIScreen
import kotlin.coroutines.CoroutineContext
import kotlin.math.PI

private const val TAG = "Util.ios"

actual fun getApplicationInfo(appId: String): ApplicationInfo {
    throw NotImplementedError("This information is not available not implemented on iOS")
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
    return cropRotateScaleImage(
        originalUIImage = frameData.cameraImage.uiImage,
        isLandscape = frameData.isLandscape,
        cx = cx,
        cy = cy,
        angleDegrees = angleDegrees,
        outputWidthPx = outputWidthPx,
        outputHeightPx = outputHeightPx,
        targetWidthPx = targetWidthPx
    )
}

@OptIn(ExperimentalForeignApi::class)
private fun cropRotateScaleImage(
    originalUIImage: UIImage,
    isLandscape: Boolean,
    cx: Double, // ASSUMED: from top-left of image data, Y increases downwards
    cy: Double, // ASSUMED: from top-left of image data, Y increases downwards
    angleDegrees: Double,
    outputWidthPx: Int,
    outputHeightPx: Int,
    targetWidthPx: Int
): ImageBitmap {
    val originalImageWidth = originalUIImage.size.useContents { width }
    val originalImageHeight = originalUIImage.size.useContents { height }

    // Ensure the output is always square based on targetWidthPx.
    val finalCanvasWidth = targetWidthPx.toDouble()
    val finalCanvasHeight = targetWidthPx.toDouble()
    val scaleFactor = targetWidthPx.toDouble() / outputWidthPx.toDouble()
    val rendererFormat = UIGraphicsImageRendererFormat.defaultFormat().apply {
        opaque = true
        scale = 1.0 // Force 1:1 pixel mapping.
        preferredRange = 2
    }
    val renderer = UIGraphicsImageRenderer(
        size = CGSizeMake(finalCanvasWidth, finalCanvasHeight),
        format = rendererFormat
    )

    val resultUIImage = renderer.imageWithActions { rendererContext ->
        val cgContext = rendererContext?.CGContext

        // Transformations to center (cx,cy) and crop/scale.
        CGContextTranslateCTM(cgContext, finalCanvasWidth / 2.0, finalCanvasHeight / 2.0)
        CGContextScaleCTM(cgContext, scaleFactor, scaleFactor)
        CGContextRotateCTM(cgContext, angleDegrees * PI / 180.0)
        CGContextTranslateCTM(cgContext, -cx, -cy)

        // Draw.
        originalUIImage.drawInRect(
            CGRectMake(0.0, 0.0, originalImageWidth, originalImageHeight)
        )
    }
    return CameraImage(resultUIImage).toImageBitmap()
}

/**
 * Convert [ImageBitmap] to iOS [UIImage].
 *
 * @return the converted [UIImage], or `null` if the underlying `CGImage` could not be created.
 */
@OptIn(ExperimentalForeignApi::class)
fun ImageBitmap.toUIImage(): UIImage? {
    val width = this.width
    val height = this.height
    val buffer = IntArray(width * height)

    this.readPixels(buffer)

    val colorSpace = CGColorSpaceCreateDeviceRGB()
    val context = CGBitmapContextCreate(
        data = buffer.refTo(0),
        width = width.toULong(),
        height = height.toULong(),
        bitsPerComponent = 8u,
        bytesPerRow = (4 * width).toULong(),
        space = colorSpace,
        bitmapInfo = CGImageAlphaInfo.kCGImageAlphaPremultipliedLast.value
    )

    val cgImage = CGBitmapContextCreateImage(context)
    return cgImage?.let { UIImage.imageWithCGImage(it) }
}

actual fun ImageBitmap.cropRotateScaleImage(
    cx: Double,
    cy: Double,
    angleDegrees: Double,
    outputWidthPx: Int,
    outputHeightPx: Int,
    targetWidthPx: Int
): ImageBitmap {
    return cropRotateScaleImage(
        originalUIImage = toUIImage()!!,
        isLandscape = false,
        cx = cx,
        cy = cy,
        angleDegrees = angleDegrees,
        outputWidthPx = outputWidthPx,
        outputHeightPx = outputHeightPx,
        targetWidthPx = targetWidthPx
    )
}

@Composable
actual fun rememberUiBoundCoroutineScope(
    getContext: @DisallowComposableCalls () -> CoroutineContext
): CoroutineScope = rememberCoroutineScope(getContext)

actual fun OverlayFrame.toImageBitmap(): ImageBitmap {
    val uiImage = platformHandle as? UIImage
    if (uiImage != null) {
        val skiaImage = uiImage.toSkiaImage()
        if (skiaImage != null) {
            return skiaImage.toComposeImageBitmap()
        }
    }
    return ImageBitmap(width, height)
}

@Composable
internal actual fun ScreenBrightnessEffect(brightness: Float?) {
    val initialBrightness = remember { UIScreen.mainScreen.brightness }

    LaunchedEffect(brightness) {
        UIScreen.mainScreen.brightness = brightness?.coerceIn(0.0f, 1.0f)?.toDouble() ?: initialBrightness
    }

    DisposableEffect(Unit) {
        onDispose {
            UIScreen.mainScreen.brightness = initialBrightness
        }
    }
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
    DisposableEffect(Unit) {
        val app = UIApplication.sharedApplication
        val wasDisabled = app.idleTimerDisabled
        app.idleTimerDisabled = true
        onDispose {
            app.idleTimerDisabled = wasDisabled
        }
    }
}





