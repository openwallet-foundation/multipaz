package org.multipaz.tools.server.issuer.drawing

import kotlinx.coroutines.CancellationException
import kotlinx.io.bytestring.ByteString
import org.multipaz.jpeg2000.decodeJpeg2000ToBufferedImage
import org.multipaz.tools.server.issuer.SystemOfRecordStore
import java.awt.BasicStroke
import java.awt.Color
import java.awt.Font
import java.awt.Graphics2D
import java.awt.LinearGradientPaint
import java.awt.RenderingHints
import java.awt.Shape
import java.awt.geom.AffineTransform
import java.awt.geom.Rectangle2D
import java.awt.geom.RoundRectangle2D
import java.awt.image.BufferedImage
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.util.Base64
import java.util.concurrent.ConcurrentHashMap
import javax.imageio.IIOImage
import javax.imageio.ImageIO
import javax.imageio.ImageWriteParam
import kotlin.math.ceil
import kotlin.math.floor
import kotlin.math.max
import kotlin.math.min

/** Text alignment relative to `x` passed into [CardArtCanvas.drawText]. */
internal enum class TextAlign {
    LEFT,
    CENTER,
    RIGHT,
}

/**
 * Hardened server-side Java2D canvas for rendering personalized credential card artwork.
 *
 * All resource templates and TrueType fonts are cached immutably in memory; each instance renders
 * onto an isolated [BufferedImage] and releases its [Graphics2D] context in [close].
 */
internal class CardArtCanvas private constructor(
    private val bufferedImage: BufferedImage,
) : AutoCloseable {
    private val graphics: Graphics2D = bufferedImage.createGraphics()

    val width: Int get() = bufferedImage.width
    val height: Int get() = bufferedImage.height

    init {
        setHints(graphics)
    }

    /**
     * Draws an image from encoded bytes (JPEG, PNG, or JPEG2000).
     *
     * Returns `false` without throwing when [bytes] is empty, oversized, unsupported (e.g. WebP),
     * corrupt, or exceeds [MAX_DECODED_IMAGE_DIMENSION].
     */
    fun drawImage(
        bytes: ByteArray,
        x: Float,
        y: Float,
        width: Float,
        height: Float,
        fill: Boolean = true,
        cornerRadius: Float = 0f,
        verticalFocus: Float = 0.35f,
        borderArgb: UInt? = null,
        borderWidth: Float = 0f,
        shadowAlpha: Int = 0,
    ): Boolean {
        if (bytes.isEmpty() || bytes.size > SystemOfRecordStore.MAX_IMAGE_BYTES) {
            return false
        }
        val image = decodeImageSafe(bytes) ?: return false
        val clipShape: Shape = if (cornerRadius > 0f) {
            RoundRectangle2D.Float(0f, 0f, width, height, cornerRadius * 2f, cornerRadius * 2f)
        } else {
            Rectangle2D.Float(0f, 0f, width, height)
        }

        if (shadowAlpha > 0) {
            val sg = graphics.create() as Graphics2D
            try {
                setHints(sg)
                val clampedAlpha = shadowAlpha.coerceIn(0, 255)
                sg.translate(x.toDouble() + 2.0, y.toDouble() + 4.0)
                sg.color = Color(0, 0, 0, (clampedAlpha * 0.45).toInt())
                sg.fill(clipShape)
                sg.translate(-1.0, -2.0)
                sg.color = Color(0, 0, 0, clampedAlpha)
                sg.fill(clipShape)
            } finally {
                sg.dispose()
            }
        }

        val scaleX = width / image.width
        val scaleY = height / image.height
        val scale = if (fill) max(scaleX, scaleY) else min(scaleX, scaleY)
        val clampedFocus = verticalFocus.coerceIn(0f, 1f)
        val drawW = scale * image.width
        val drawH = scale * image.height
        val offsetX = 0.5 * (width - drawW)
        val offsetY = (height - drawH) * clampedFocus.toDouble()

        val g = graphics.create() as Graphics2D
        try {
            setHints(g)
            g.translate(x.toDouble(), y.toDouble())
            g.clip = clipShape
            if (!fill) {
                g.color = Color.WHITE
                g.fill(clipShape)
            }
            val imgTx = AffineTransform.getTranslateInstance(offsetX, offsetY)
            imgTx.scale(scale.toDouble(), scale.toDouble())
            g.drawImage(image, imgTx, null)
        } finally {
            g.dispose()
        }

        if (borderArgb != null && borderWidth > 0f) {
            val bg = graphics.create() as Graphics2D
            try {
                setHints(bg)
                bg.translate(x.toDouble(), y.toDouble())
                bg.color = Color(borderArgb.toInt(), true)
                bg.stroke = BasicStroke(borderWidth)
                bg.draw(clipShape)
            } finally {
                bg.dispose()
            }
        }
        return true
    }

    /**
     * Draws a solid (optionally rounded and stroked) rectangle.
     */
    fun drawRect(
        x: Float,
        y: Float,
        width: Float,
        height: Float,
        cornerRadius: Float = 0f,
        fillArgb: UInt,
        strokeArgb: UInt? = null,
        strokeWidth: Float = 0f,
    ) {
        val shape: Shape = if (cornerRadius > 0f) {
            RoundRectangle2D.Float(0f, 0f, width, height, cornerRadius * 2f, cornerRadius * 2f)
        } else {
            Rectangle2D.Float(0f, 0f, width, height)
        }
        val g = graphics.create() as Graphics2D
        try {
            setHints(g)
            g.translate(x.toDouble(), y.toDouble())
            g.color = Color(fillArgb.toInt(), true)
            g.fill(shape)
            if (strokeArgb != null && strokeWidth > 0f) {
                g.color = Color(strokeArgb.toInt(), true)
                g.stroke = BasicStroke(strokeWidth)
                g.draw(shape)
            }
        } finally {
            g.dispose()
        }
    }

    /**
     * Sanitizes and draws single-line text with automatic condensed-font fallback, ellipsis
     * truncation, alignment, and layered raster [Effect]s.
     */
    fun drawText(
        text: String,
        x: Float,
        y: Float,
        fontSize: Float,
        maxWidth: Float = Float.POSITIVE_INFINITY,
        fontNames: List<String> = DEFAULT_REGULAR_FONTS,
        effects: List<Effect>,
        uppercase: Boolean = false,
        align: TextAlign = TextAlign.LEFT,
        bold: Boolean = false,
    ) {
        val sanitized = sanitizeText(text)
        if (sanitized.isEmpty() || effects.isEmpty()) return
        val display = if (uppercase) sanitized.uppercase() else sanitized

        graphics.transform = AffineTransform()
        val fontStyle = if (bold) Font.BOLD else Font.PLAIN
        var (font, bounds) = selectFont(display, fontSize, maxWidth, fontNames, fontStyle)
        var textToDraw = display
        if (bounds.width > maxWidth && maxWidth.isFinite()) {
            val fm = graphics.getFontMetrics(font)
            val ellipsis = "\u2026"
            val available = max(0f, maxWidth - fm.stringWidth(ellipsis))
            val takeLen = findMaxPrefixLength(textToDraw) { len ->
                fm.stringWidth(textToDraw.take(len)) <= available
            }
            textToDraw = textToDraw.take(takeLen) + ellipsis
            bounds = fm.getStringBounds(textToDraw, graphics)
        }
        if (bounds.width <= 0.0 || bounds.height <= 0.0) return

        val alignedX = when (align) {
            TextAlign.LEFT -> x
            TextAlign.CENTER -> x - (bounds.width / 2.0).toFloat()
            TextAlign.RIGHT -> x - bounds.width.toFloat()
        }

        val tx = AffineTransform.getTranslateInstance(alignedX.toDouble(), y.toDouble())
        applyEffects(
            effects = effects,
            shape = bounds,
            baseTransform = tx,
            outlineProvider = { g ->
                font.createGlyphVector(g.fontRenderContext, textToDraw).outline
            },
        ) { g ->
            g.font = font
            g.drawString(textToDraw, 0f, 0f)
        }
    }

    private fun selectFont(
        text: String,
        fontSize: Float,
        maxWidth: Float,
        fontNames: List<String>,
        fontStyle: Int = Font.PLAIN,
    ): Pair<Font, Rectangle2D> {
        val names = fontNames.ifEmpty { DEFAULT_REGULAR_FONTS }
        for (fontName in names) {
            val scaledFont = loadFont(fontName).deriveFont(fontStyle, fontSize)
            val bounds = graphics.getFontMetrics(scaledFont).getStringBounds(text, graphics)
            if (bounds.width <= maxWidth || fontName == names.last()) {
                return scaledFont to bounds
            }
        }
        error("Unreachable")
    }

    private fun applyEffects(
        effects: List<Effect>,
        shape: Shape,
        baseTransform: AffineTransform,
        outlineProvider: ((Graphics2D) -> Shape)? = null,
        drawAction: (Graphics2D) -> Unit,
    ) {
        val transformedBounds = baseTransform.createTransformedShape(shape).bounds
        if (transformedBounds.width <= 0 || transformedBounds.height <= 0) return

        for (effect in effects) {
            if (effect is Fill) {
                val g = graphics.create() as Graphics2D
                try {
                    setHints(g)
                    g.transform = baseTransform
                    g.paint = Color(effect.argb.toInt(), true)
                    drawAction(g)
                } finally {
                    g.dispose()
                }
                continue
            }
            if (effect is LinearGradientFill) {
                val g = graphics.create() as Graphics2D
                try {
                    setHints(g)
                    g.transform = baseTransform
                    val outline = if (effect.strokeWidth > 0f) outlineProvider?.invoke(g) else null
                    val b = outline?.bounds2D ?: shape.bounds2D
                    val x1 = b.minX.toFloat()
                    val x2 = max(x1 + 1f, b.maxX.toFloat())
                    val gradient = LinearGradientPaint(
                        x1,
                        0f,
                        x2,
                        0f,
                        effect.fractions,
                        effect.argbs.map { Color(it.toInt(), true) }.toTypedArray(),
                    )
                    g.paint = gradient
                    if (outline != null) {
                        g.fill(outline)
                        g.stroke = BasicStroke(effect.strokeWidth, BasicStroke.CAP_ROUND, BasicStroke.JOIN_ROUND)
                        g.draw(outline)
                    } else {
                        drawAction(g)
                    }
                } finally {
                    g.dispose()
                }
                continue
            }
            val inset = ceil(effect.inset).toInt() + (if (effect.offsetX == 0f) 0 else 1)
            val eWidth = transformedBounds.width + 2 * inset
            val eHeight = transformedBounds.height + 2 * inset
            if (eWidth <= 0 || eHeight <= 0) continue
            if (eWidth.toLong() * eHeight.toLong() > MAX_EFFECT_BUFFER_PIXELS) continue

            var ex = transformedBounds.x - inset + floor(effect.offsetX).toInt()
            var ey = transformedBounds.y - inset + floor(effect.offsetY).toInt()
            val eTransform = AffineTransform()
            eTransform.translate(
                (effect.offsetX - ex).toDouble(),
                (effect.offsetY - ey).toDouble(),
            )
            var dstX = 0
            var dstY = 0
            var dstW = eWidth
            var dstH = eHeight
            if (ex < 0) {
                dstW += ex
                dstX = -ex
                ex = 0
            }
            if (ey < 0) {
                dstH += ey
                dstY = -ey
                ey = 0
            }
            if (ex + dstW > width) {
                dstW = width - ex
            }
            if (ey + dstH > height) {
                dstH = height - ey
            }
            if (dstW <= 0 || dstH <= 0) continue

            val eImage = BufferedImage(eWidth, eHeight, BufferedImage.TYPE_BYTE_GRAY)
            val eGraphics = eImage.createGraphics()
            try {
                setHints(eGraphics)
                eGraphics.paint = Color.WHITE
                eTransform.concatenate(baseTransform)
                eGraphics.transform = eTransform
                drawAction(eGraphics)
            } finally {
                eGraphics.dispose()
            }
            val src = ByteArray(eWidth * eHeight)
            val dst = IntArray(dstW * dstH)
            eImage.raster.getDataElements(0, 0, eWidth, eHeight, src)
            bufferedImage.raster.getDataElements(ex, ey, dstW, dstH, dst)
            effect.applyAlpha(src, eWidth, eHeight, dst, dstX, dstY, dstW, dstH)
            bufferedImage.raster.setDataElements(ex, ey, dstW, dstH, dst)
        }
    }

    /** Encodes the canvas to JPEG at [quality]. */
    fun toJpeg(quality: Float = 0.85f): ByteArray {
        val rgbImage = BufferedImage(width, height, BufferedImage.TYPE_INT_RGB)
        val g = rgbImage.createGraphics()
        try {
            g.drawImage(bufferedImage, 0, 0, Color.WHITE, null)
        } finally {
            g.dispose()
        }
        val writer = ImageIO.getImageWritersByFormatName("JPEG").next()
        try {
            val param = writer.defaultWriteParam
            if (param.canWriteCompressed()) {
                param.compressionMode = ImageWriteParam.MODE_EXPLICIT
                param.compressionQuality = quality.coerceIn(0.1f, 1.0f)
            }
            val out = ByteArrayOutputStream()
            ImageIO.createImageOutputStream(out).use { ios ->
                writer.output = ios
                writer.write(null, IIOImage(rgbImage, null, null), param)
            }
            return out.toByteArray()
        } finally {
            writer.dispose()
        }
    }

    /** Encodes the canvas to PNG preserving full alpha/sharpness (used for `MpzPass.cardArt`). */
    fun toPng(): ByteArray {
        val out = ByteArrayOutputStream()
        check(ImageIO.write(bufferedImage, "PNG", out)) { "PNG ImageIO writer unavailable" }
        return out.toByteArray()
    }

    /** Encodes the canvas to a `data:image/jpeg;base64,...` URI. */
    fun toDataUrl(quality: Float = 0.85f): String =
        "data:image/jpeg;base64," + Base64.getEncoder().encodeToString(toJpeg(quality))

    override fun close() {
        graphics.dispose()
    }

    companion object {
        const val FONT_REGULAR = "/issuer/fonts/OpenSans-Regular.ttf"
        const val FONT_SEMIBOLD = "/issuer/fonts/OpenSans-SemiBold.ttf"
        const val FONT_SEMICONDENSED = "/issuer/fonts/OpenSans_SemiCondensed-Regular.ttf"
        const val FONT_CONDENSED = "/issuer/fonts/OpenSans_Condensed-Regular.ttf"

        val DEFAULT_REGULAR_FONTS = listOf(FONT_REGULAR, FONT_SEMICONDENSED, FONT_CONDENSED)
        val DEFAULT_SEMIBOLD_FONTS = listOf(FONT_SEMIBOLD, FONT_REGULAR, FONT_SEMICONDENSED, FONT_CONDENSED)

        private const val MAX_TEXT_LENGTH = 120
        private const val MAX_DECODED_IMAGE_DIMENSION = 4096
        private const val MAX_DECODED_IMAGE_PIXELS = 16_777_216L
        private const val MAX_EFFECT_BUFFER_PIXELS = 16_000_000L

        private val imageCache = ConcurrentHashMap<String, BufferedImage>()
        private val fontCache = ConcurrentHashMap<String, Font>()

        /**
         * Opens a fresh ARGB drawing canvas initialized from the bundled template [resourcePath].
         */
        fun fromResource(resourcePath: String): CardArtCanvas {
            val base = imageCache.computeIfAbsent(resourcePath) { path ->
                val bytes = CardArtCanvas::class.java.getResourceAsStream(path)?.use { it.readAllBytes() }
                    ?: error("Missing card art resource: $path")
                val mime = SystemOfRecordStore.detectSupportedImageMime(bytes)
                    ?: error("Unsupported card art resource format: $path")
                readImageBounded(bytes, mime)
                    ?: error("Failed to decode card art resource: $path")
            }
            val copy = BufferedImage(base.width, base.height, BufferedImage.TYPE_INT_ARGB)
            val g = copy.createGraphics()
            try {
                g.drawImage(base, 0, 0, null)
            } finally {
                g.dispose()
            }
            return CardArtCanvas(copy)
        }

        private fun loadFont(resourcePath: String): Font =
            fontCache.computeIfAbsent(resourcePath) { path ->
                val bytes = CardArtCanvas::class.java.getResourceAsStream(path)?.use { it.readAllBytes() }
                    ?: error("Missing font resource: $path")
                Font.createFont(Font.TRUETYPE_FONT, ByteArrayInputStream(bytes))
            }

        private fun decodeImageSafe(bytes: ByteArray): BufferedImage? {
            val mime = SystemOfRecordStore.detectSupportedImageMime(bytes) ?: return null
            val decoded = try {
                if (SystemOfRecordStore.isJpeg2000Mime(mime)) {
                    decodeJpeg2000ToBufferedImage(ByteString(bytes))
                } else {
                    readImageBounded(bytes, mime)
                }
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
                null
            } ?: return null
            if (decoded.width !in 1..MAX_DECODED_IMAGE_DIMENSION ||
                decoded.height !in 1..MAX_DECODED_IMAGE_DIMENSION ||
                decoded.width.toLong() * decoded.height.toLong() > MAX_DECODED_IMAGE_PIXELS
            ) {
                return null
            }
            return decoded
        }

        private fun readImageBounded(bytes: ByteArray, mime: String): BufferedImage? {
            val formatName = when (mime.lowercase()) {
                "image/png" -> "PNG"
                "image/jpeg" -> "JPEG"
                else -> return null
            }
            val readers = ImageIO.getImageReadersByFormatName(formatName)
            if (!readers.hasNext()) return null
            val reader = readers.next()
            try {
                ImageIO.createImageInputStream(ByteArrayInputStream(bytes))?.use { iis ->
                    reader.setInput(iis, true, true)
                    val w = reader.getWidth(0)
                    val h = reader.getHeight(0)
                    if (w !in 1..MAX_DECODED_IMAGE_DIMENSION ||
                        h !in 1..MAX_DECODED_IMAGE_DIMENSION ||
                        w.toLong() * h.toLong() > MAX_DECODED_IMAGE_PIXELS
                    ) {
                        return null
                    }
                    return reader.read(0)
                }
                return null
            } finally {
                reader.dispose()
            }
        }

        internal fun sanitizeText(raw: String): String {
            val sb = StringBuilder(min(raw.length, MAX_TEXT_LENGTH * 2))
            var prevSpace = true
            for (ch in raw) {
                val isControl = ch in '\u0000'..'\u001F' || ch in '\u007F'..'\u009F'
                val isWs = isControl || ch.isWhitespace()
                if (isWs) {
                    if (!prevSpace) {
                        sb.append(' ')
                        prevSpace = true
                    }
                } else {
                    sb.append(ch)
                    prevSpace = false
                }
                if (sb.length >= MAX_TEXT_LENGTH + 1) break
            }
            return sb.toString().trim().take(MAX_TEXT_LENGTH)
        }

        private fun findMaxPrefixLength(text: String, fits: (Int) -> Boolean): Int {
            var lo = 0
            var hi = text.length
            while (lo < hi) {
                val mid = (lo + hi + 1) / 2
                if (fits(mid)) {
                    lo = mid
                } else {
                    hi = mid - 1
                }
            }
            return lo
        }

        private fun setHints(graphics: Graphics2D) {
            graphics.setRenderingHint(
                RenderingHints.KEY_ANTIALIASING,
                RenderingHints.VALUE_ANTIALIAS_ON,
            )
            graphics.setRenderingHint(
                RenderingHints.KEY_TEXT_ANTIALIASING,
                RenderingHints.VALUE_TEXT_ANTIALIAS_ON,
            )
            graphics.setRenderingHint(
                RenderingHints.KEY_INTERPOLATION,
                RenderingHints.VALUE_INTERPOLATION_BICUBIC,
            )
            graphics.setRenderingHint(
                RenderingHints.KEY_RENDERING,
                RenderingHints.VALUE_RENDER_QUALITY,
            )
        }
    }
}
