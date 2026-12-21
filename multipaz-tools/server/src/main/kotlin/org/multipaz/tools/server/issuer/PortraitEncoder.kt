package org.multipaz.tools.server.issuer

import kotlinx.coroutines.CancellationException
import kotlinx.io.bytestring.ByteString
import org.multipaz.jpeg2000.decodeJpeg2000ToBufferedImage
import java.awt.Color
import java.awt.RenderingHints
import java.awt.image.BufferedImage
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import javax.imageio.IIOImage
import javax.imageio.ImageIO
import javax.imageio.ImageWriteParam

/**
 * Re-encodes credential portraits into bounded-size JPEGs using binary-search quality selection
 * and iterative downscaling when quality `0.0` alone still exceeds the requested byte cap.
 */
internal object PortraitEncoder {
    const val MIN_MAX_BYTES = 1024
    private const val MAX_DECODE_DIMENSION = 4096
    private const val MAX_DECODE_PIXELS = 16_777_216L
    private const val MIN_SCALED_DIMENSION = 16
    private const val MAX_SCALE_ITERATIONS = 25
    private const val SCALE_FACTOR = 0.8

    /**
     * Ensures [rawBytes] fits within [maxBytes].
     *
     * Returns [rawBytes] and [mediaType] unchanged when already at or below [maxBytes] (so
     * JPEG2000 `.jp2` portraits stay untouched when under the cap). Otherwise decodes with strict
     * dimension/pixel bounds and encodes as JPEG, binary-searching quality `0..100` and scaling
     * dimensions by `0.8×` per iteration until the result fits.
     *
     * @throws IllegalArgumentException if [maxBytes] is out of range, the format cannot be decoded,
     *   dimensions exceed bounds, or the image cannot fit within [maxBytes].
     */
    fun encodeToMaxBytes(rawBytes: ByteString, mediaType: String, maxBytes: Int): ResolvedImage {
        require(maxBytes in MIN_MAX_BYTES..SystemOfRecordStore.MAX_IMAGE_BYTES) {
            "max_bytes must be between $MIN_MAX_BYTES and ${SystemOfRecordStore.MAX_IMAGE_BYTES}"
        }
        if (rawBytes.size <= maxBytes) {
            return ResolvedImage(bytes = rawBytes, mediaType = mediaType)
        }

        val byteArray = rawBytes.toByteArray()
        val detectedMime = SystemOfRecordStore.detectSupportedImageMime(byteArray)
            ?: throw IllegalArgumentException("Unsupported image format for compression")
        val decoded = decodeBounded(rawBytes, byteArray, detectedMime)
        var current = toOpaqueRgb(decoded)

        for (iteration in 0 until MAX_SCALE_ITERATIONS) {
            val minQualityBytes = encodeJpeg(current, 0.0f)
            if (minQualityBytes.size <= maxBytes) {
                val maxQualityBytes = encodeJpeg(current, 1.0f)
                if (maxQualityBytes.size <= maxBytes) {
                    return ResolvedImage(bytes = ByteString(maxQualityBytes), mediaType = "image/jpeg")
                }
                var best = minQualityBytes
                var lo = 1
                var hi = 99
                while (lo <= hi) {
                    val mid = (lo + hi) / 2
                    val attempt = encodeJpeg(current, mid / 100f)
                    if (attempt.size <= maxBytes) {
                        best = attempt
                        lo = mid + 1
                    } else {
                        hi = mid - 1
                    }
                }
                return ResolvedImage(bytes = ByteString(best), mediaType = "image/jpeg")
            }

            if (current.width <= MIN_SCALED_DIMENSION && current.height <= MIN_SCALED_DIMENSION) {
                break
            }
            val nextWidth = (current.width * SCALE_FACTOR).toInt().coerceAtLeast(MIN_SCALED_DIMENSION)
            val nextHeight = (current.height * SCALE_FACTOR).toInt().coerceAtLeast(MIN_SCALED_DIMENSION)
            if (nextWidth == current.width && nextHeight == current.height) {
                break
            }
            current = scaleBilinear(current, nextWidth, nextHeight)
        }

        throw IllegalArgumentException("Unable to compress image to $maxBytes bytes or less")
    }

    private fun decodeBounded(rawBytes: ByteString, byteArray: ByteArray, mime: String): BufferedImage {
        val image = if (SystemOfRecordStore.isJpeg2000Mime(mime)) {
            try {
                decodeJpeg2000ToBufferedImage(rawBytes)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                throw IllegalArgumentException("Failed to decode JPEG2000 image: ${e.message}", e)
            } ?: throw IllegalArgumentException("Failed to decode JPEG2000 image")
        } else {
            val formatName = when (mime.lowercase()) {
                "image/jpeg" -> "JPEG"
                "image/png" -> "PNG"
                "image/webp" -> "WEBP"
                else -> throw IllegalArgumentException("Unsupported image format for compression: $mime")
            }
            val readers = ImageIO.getImageReadersByFormatName(formatName)
            if (!readers.hasNext()) {
                throw IllegalArgumentException(
                    "Image format '$mime' cannot be decoded for compression on this server (expected JPEG, PNG, or JPEG2000)"
                )
            }
            val reader = readers.next()
            try {
                ImageIO.createImageInputStream(ByteArrayInputStream(byteArray))?.use { iis ->
                    reader.setInput(iis, true, true)
                    val w = reader.getWidth(0)
                    val h = reader.getHeight(0)
                    validateDimensions(w, h)
                    reader.read(0)
                } ?: throw IllegalArgumentException("Failed to open image stream")
            } catch (e: IllegalArgumentException) {
                throw e
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                throw IllegalArgumentException("Failed to decode image: ${e.message}", e)
            } finally {
                reader.dispose()
            }
        }
        validateDimensions(image.width, image.height)
        return image
    }

    private fun validateDimensions(width: Int, height: Int) {
        require(
            width in 1..MAX_DECODE_DIMENSION &&
                height in 1..MAX_DECODE_DIMENSION &&
                width.toLong() * height.toLong() <= MAX_DECODE_PIXELS
        ) {
            "Image dimensions (${width}x${height}) exceed maximum allowed bounds"
        }
    }

    private fun toOpaqueRgb(src: BufferedImage): BufferedImage {
        if (src.type == BufferedImage.TYPE_INT_RGB) return src
        val dst = BufferedImage(src.width, src.height, BufferedImage.TYPE_INT_RGB)
        val g = dst.createGraphics()
        try {
            g.drawImage(src, 0, 0, Color.WHITE, null)
        } finally {
            g.dispose()
        }
        return dst
    }

    private fun scaleBilinear(src: BufferedImage, targetWidth: Int, targetHeight: Int): BufferedImage {
        val dst = BufferedImage(targetWidth, targetHeight, BufferedImage.TYPE_INT_RGB)
        val g = dst.createGraphics()
        try {
            g.setRenderingHint(
                RenderingHints.KEY_INTERPOLATION,
                RenderingHints.VALUE_INTERPOLATION_BILINEAR,
            )
            g.color = Color.WHITE
            g.fillRect(0, 0, targetWidth, targetHeight)
            g.drawImage(src, 0, 0, targetWidth, targetHeight, null)
        } finally {
            g.dispose()
        }
        return dst
    }

    private fun encodeJpeg(image: BufferedImage, quality: Float): ByteArray {
        val writers = ImageIO.getImageWritersByFormatName("JPEG")
        check(writers.hasNext()) { "No JPEG ImageWriter available" }
        val writer = writers.next()
        try {
            val param = writer.defaultWriteParam
            if (param.canWriteCompressed()) {
                param.compressionMode = ImageWriteParam.MODE_EXPLICIT
                param.compressionQuality = quality.coerceIn(0.0f, 1.0f)
            }
            val out = ByteArrayOutputStream()
            ImageIO.createImageOutputStream(out).use { ios ->
                writer.output = ios
                writer.write(null, IIOImage(image, null, null), param)
            }
            return out.toByteArray()
        } finally {
            writer.dispose()
        }
    }
}
