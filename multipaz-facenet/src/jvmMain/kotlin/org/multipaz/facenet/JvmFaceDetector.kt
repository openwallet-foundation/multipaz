package org.multipaz.facenet

import com.sun.jna.Memory
import com.sun.jna.Pointer
import kotlinx.io.bytestring.ByteString
import kotlinx.io.bytestring.isEmpty
import org.multipaz.facematch.CameraFrame
import org.multipaz.util.Logger
import java.awt.Graphics2D
import java.awt.RenderingHints
import java.awt.geom.AffineTransform
import java.awt.image.BufferedImage
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import javax.imageio.ImageIO

private const val TAG = "JvmFaceDetector"
private const val MAX_FACE_IMAGE_PIXELS: Long = 16_777_216L

/**
 * Cross-platform face detector for JVM based on Google MediaPipe BlazeFace short-range TFLite model.
 *
 * Runs deterministic face detection and 6-landmark extraction via TensorFlowLite C API on JVM,
 * matching iOS and Android detection and alignment.
 */
internal class JvmFaceDetector(
    modelBytes: ByteString? = null,
    antiSpoofModelBytes: ByteString? = null
) : AutoCloseable {

    private val lib = TfLiteCLibrary.instance
    private var modelMemory: Memory? = null
    private var model: Pointer? = null
    private var options: Pointer? = null
    private var interpreter: Pointer? = null
    private var antiSpoofModelMemory: Memory? = null
    private var antiSpoofModel: Pointer? = null
    private var antiSpoofOptions: Pointer? = null
    private var antiSpoofInterpreter: Pointer? = null
    private val regressorsIndex: Int
    private val classificatorsIndex: Int
    private val lock = Any()
    @Volatile
    private var isClosed = false

    init {
        val bytes = when {
            modelBytes != null && !modelBytes.isEmpty() -> modelBytes.toByteArray()
            else -> BlazeFaceModelData.defaultModelBytes.toByteArray()
        }

        val mem = Memory(bytes.size.toLong())
        mem.write(0, bytes, 0, bytes.size)
        modelMemory = mem

        val localModel = lib.TfLiteModelCreate(mem, bytes.size.toLong())
            ?: throw IllegalStateException("Failed to parse BlazeFace model from bytes.")
        model = localModel

        val localOptions = lib.TfLiteInterpreterOptionsCreate()
            ?: throw IllegalStateException("Failed to create TfLiteInterpreterOptions for BlazeFace.")
        options = localOptions
        lib.TfLiteInterpreterOptionsSetNumThreads(localOptions, 4)

        val localInterpreter = lib.TfLiteInterpreterCreate(localModel, localOptions)
            ?: throw IllegalStateException("Failed to create TfLiteInterpreter for BlazeFace.")
        interpreter = localInterpreter

        val allocStatus = lib.TfLiteInterpreterAllocateTensors(localInterpreter)
        if (allocStatus != TfLiteCLibrary.KTFLITE_OK) {
            close()
            throw IllegalStateException("TfLiteInterpreterAllocateTensors failed for BlazeFace with status $allocStatus")
        }

        val fasBytes = when {
            antiSpoofModelBytes != null && !antiSpoofModelBytes.isEmpty() -> antiSpoofModelBytes.toByteArray()
            else -> MiniFasNetModelData.defaultModelBytes.toByteArray()
        }
        val fasMem = Memory(fasBytes.size.toLong())
        fasMem.write(0, fasBytes, 0, fasBytes.size)
        antiSpoofModelMemory = fasMem

        val localFasModel = lib.TfLiteModelCreate(fasMem, fasBytes.size.toLong())
            ?: throw IllegalStateException("Failed to parse MiniFASNetV2 model from bytes.")
        antiSpoofModel = localFasModel

        val localFasOptions = lib.TfLiteInterpreterOptionsCreate()
            ?: throw IllegalStateException("Failed to create TfLiteInterpreterOptions for MiniFASNetV2.")
        antiSpoofOptions = localFasOptions
        lib.TfLiteInterpreterOptionsSetNumThreads(localFasOptions, 4)

        val localFasInterpreter = lib.TfLiteInterpreterCreate(localFasModel, localFasOptions)
            ?: throw IllegalStateException("Failed to create TfLiteInterpreter for MiniFASNetV2.")
        antiSpoofInterpreter = localFasInterpreter

        val fasAllocStatus = lib.TfLiteInterpreterAllocateTensors(localFasInterpreter)
        if (fasAllocStatus != TfLiteCLibrary.KTFLITE_OK) {
            close()
            throw IllegalStateException("TfLiteInterpreterAllocateTensors failed for MiniFASNetV2 with status $fasAllocStatus")
        }

        val out0 = lib.TfLiteInterpreterGetOutputTensor(localInterpreter, 0)
        val out1 = lib.TfLiteInterpreterGetOutputTensor(localInterpreter, 1)
        val dim0 = if (out0 != null) lib.TfLiteTensorDim(out0, 2) else 0
        val dim1 = if (out1 != null) lib.TfLiteTensorDim(out1, 2) else 0

        if (dim0 == BlazeFaceDecoder.NUM_COORDS) {
            regressorsIndex = 0
            classificatorsIndex = 1
        } else if (dim1 == BlazeFaceDecoder.NUM_COORDS) {
            regressorsIndex = 1
            classificatorsIndex = 0
        } else {
            regressorsIndex = 0
            classificatorsIndex = 1
        }

        Logger.d(TAG, "JvmFaceDetector initialized (regressors=$regressorsIndex, classificators=$classificatorsIndex)")
    }

    fun detectFaces(image: BufferedImage): List<BlazeFaceDetection> {
        synchronized(lock) {
            if (isClosed) return emptyList()
            val localInterp = interpreter ?: return emptyList()

            val imgW = image.width.toDouble()
            val imgH = image.height.toDouble()
            if (imgW <= 0.0 || imgH <= 0.0) return emptyList()

            // Letterbox to 128x128 preserving aspect ratio, matching Android and iOS BlazeFace input
            val maxDim = maxOf(imgW, imgH)
            val scale = 128.0 / maxDim
            val dw = (imgW * scale).toInt().coerceAtLeast(1)
            val dh = (imgH * scale).toInt().coerceAtLeast(1)
            val dx = (128 - dw) / 2
            val dy = (128 - dh) / 2

            val scaled = if (dw <= image.width / 2 || dh <= image.height / 2) {
                image.getScaledInstance(dw, dh, java.awt.Image.SCALE_SMOOTH)
            } else {
                image
            }

            val letterboxed = BufferedImage(128, 128, BufferedImage.TYPE_INT_RGB)
            val g = letterboxed.createGraphics()
            g.color = java.awt.Color.BLACK
            g.fillRect(0, 0, 128, 128)
            g.setRenderingHint(RenderingHints.KEY_INTERPOLATION, RenderingHints.VALUE_INTERPOLATION_BILINEAR)
            g.setRenderingHint(RenderingHints.KEY_RENDERING, RenderingHints.VALUE_RENDER_QUALITY)
            g.drawImage(scaled, dx, dy, dw, dh, null)
            g.dispose()

            val inMem = Memory(128 * 128 * 3 * 4)
            var idx = 0
            for (y in 0 until 128) {
                for (x in 0 until 128) {
                    val rgb = letterboxed.getRGB(x, y)
                    val r = (rgb shr 16) and 0xFF
                    val gVal = (rgb shr 8) and 0xFF
                    val b = rgb and 0xFF
                    inMem.setFloat((idx++ * 4).toLong(), (r - 127.5f) / 127.5f)
                    inMem.setFloat((idx++ * 4).toLong(), (gVal - 127.5f) / 127.5f)
                    inMem.setFloat((idx++ * 4).toLong(), (b - 127.5f) / 127.5f)
                }
            }

            val inTensor = lib.TfLiteInterpreterGetInputTensor(localInterp, 0) ?: return emptyList()
            val copyInStatus = lib.TfLiteTensorCopyFromBuffer(inTensor, inMem, inMem.size())
            if (copyInStatus != TfLiteCLibrary.KTFLITE_OK) {
                Logger.e(TAG, "Failed to copy input tensor for BlazeFace")
                return emptyList()
            }

            val invokeStatus = lib.TfLiteInterpreterInvoke(localInterp)
            if (invokeStatus != TfLiteCLibrary.KTFLITE_OK) {
                Logger.e(TAG, "BlazeFace invoke failed with status $invokeStatus")
                return emptyList()
            }

            val regTensor = lib.TfLiteInterpreterGetOutputTensor(localInterp, regressorsIndex) ?: return emptyList()
            val clsTensor = lib.TfLiteInterpreterGetOutputTensor(localInterp, classificatorsIndex) ?: return emptyList()

            val rawBoxesMem = Memory((BlazeFaceDecoder.NUM_ANCHORS * BlazeFaceDecoder.NUM_COORDS * 4).toLong())
            val rawScoresMem = Memory((BlazeFaceDecoder.NUM_ANCHORS * 4).toLong())

            val copyRegStatus = lib.TfLiteTensorCopyToBuffer(regTensor, rawBoxesMem, rawBoxesMem.size())
            val copyClsStatus = lib.TfLiteTensorCopyToBuffer(clsTensor, rawScoresMem, rawScoresMem.size())
            if (copyRegStatus != TfLiteCLibrary.KTFLITE_OK || copyClsStatus != TfLiteCLibrary.KTFLITE_OK) {
                Logger.e(TAG, "Failed to copy output tensors for BlazeFace")
                return emptyList()
            }

            val numBoxesFloats = BlazeFaceDecoder.NUM_ANCHORS * BlazeFaceDecoder.NUM_COORDS
            val rawBoxes = FloatArray(numBoxesFloats)
            for (i in 0 until numBoxesFloats) {
                rawBoxes[i] = rawBoxesMem.getFloat((i * 4).toLong())
            }

            val rawScores = FloatArray(BlazeFaceDecoder.NUM_ANCHORS)
            for (i in 0 until BlazeFaceDecoder.NUM_ANCHORS) {
                rawScores[i] = rawScoresMem.getFloat((i * 4).toLong())
            }

            return BlazeFaceDecoder.decode(
                rawBoxes = rawBoxes,
                rawScores = rawScores,
                imageWidth = imgW,
                imageHeight = imgH
            )
        }
    }

    private fun decodeImageBytesToBufferedImage(imageBytes: ByteArray): BufferedImage? {
        ImageIO.createImageInputStream(ByteArrayInputStream(imageBytes))?.use { iis ->
            val readers = ImageIO.getImageReaders(iis)
            if (readers.hasNext()) {
                val reader = readers.next()
                try {
                    reader.input = iis
                    val width = reader.getWidth(0)
                    val height = reader.getHeight(0)
                    if (width <= 0 || height <= 0 ||
                        width.toLong() * height.toLong() > MAX_FACE_IMAGE_PIXELS
                    ) {
                        Logger.w(TAG, "Rejected oversized image ($width x $height)")
                        return null
                    }
                    val image = reader.read(0)
                    if (image != null) {
                        return image
                    }
                } finally {
                    reader.dispose()
                }
            }
        }
        return try {
            val j2k = decodeJpeg2000ToBufferedImage(imageBytes) ?: return null
            if (j2k.width.toLong() * j2k.height.toLong() > MAX_FACE_IMAGE_PIXELS) {
                Logger.w(TAG, "Rejected oversized J2K image (${j2k.width} x ${j2k.height})")
                null
            } else {
                j2k
            }
        } catch (e: Throwable) {
            Logger.w(TAG, "Failed to decode image as JPEG 2000", e)
            null
        }
    }

    fun detectFaces(imageBytes: ByteArray): List<BlazeFaceDetection> {
        val image = decodeImageBytesToBufferedImage(imageBytes) ?: return emptyList()
        return detectFaces(image)
    }

    fun detectFaces(frame: CameraFrame): List<BlazeFaceDetection> {
        val image = decodeFrameToImage(frame) ?: return emptyList()
        return detectFaces(image)
    }

    fun captureUprightJpeg(frame: CameraFrame): ByteString? {
        val image = decodeFrameToImage(frame) ?: return null
        val baos = ByteArrayOutputStream()
        val success = ImageIO.write(image, "jpeg", baos)
        if (!success) return null
        return ByteString(baos.toByteArray())
    }

    fun extractFaceCropImage(imageBytes: ByteArray, face: BlazeFaceDetection, targetSize: Int): BufferedImage? {
        val sourceImage = decodeImageBytesToBufferedImage(imageBytes) ?: return null
        return extractFaceCropImage(sourceImage, face, targetSize)
    }

    fun extractFaceCropImage(sourceImage: BufferedImage, face: BlazeFaceDetection, targetSize: Int): BufferedImage? {
        val imgW = sourceImage.width.toDouble()
        val imgH = sourceImage.height.toDouble()
        if (imgW <= 0.0 || imgH <= 0.0) return null

        val alignment = computeFaceAlignmentTransform(
            rightEye = face.rightEye,
            leftEye = face.leftEye,
            noseTip = face.noseTip,
            mouthCenter = face.mouthCenter,
            targetSize = targetSize
        )

        val cropImage = BufferedImage(targetSize, targetSize, BufferedImage.TYPE_INT_RGB)
        val g2d = cropImage.createGraphics()
        g2d.setRenderingHint(RenderingHints.KEY_INTERPOLATION, RenderingHints.VALUE_INTERPOLATION_BICUBIC)
        g2d.setRenderingHint(RenderingHints.KEY_RENDERING, RenderingHints.VALUE_RENDER_QUALITY)
        g2d.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON)

        try {
            if (alignment != null) {
                val at = AffineTransform(
                    alignment.a,
                    alignment.b,
                    -alignment.b,
                    alignment.a,
                    alignment.tx,
                    alignment.ty
                )
                g2d.transform(at)
                g2d.drawImage(sourceImage, 0, 0, null)
            } else {
                val bb = face.boundingBox
                val marginX = bb.width * 0.1
                val marginY = bb.height * 0.1
                val left = (bb.left - marginX).coerceAtLeast(0.0)
                val top = (bb.top - marginY).coerceAtLeast(0.0)
                val width = (bb.width + marginX * 2.0).coerceAtMost(imgW - left)
                val height = (bb.height + marginY * 2.0).coerceAtMost(imgH - top)
                val scale = targetSize.toDouble() / maxOf(width, height, 1.0)

                val at = AffineTransform()
                at.scale(scale, scale)
                at.translate(-left, -top)
                g2d.transform(at)
                g2d.drawImage(sourceImage, 0, 0, null)
            }
        } finally {
            g2d.dispose()
        }
        return cropImage
    }

    fun extractFaceCrop(sourceImage: BufferedImage, face: BlazeFaceDetection, targetSize: Int): FloatArray? {
        val cropImage = extractFaceCropImage(sourceImage, face, targetSize) ?: return null

        val numPixels = targetSize * targetSize
        val floatPixels = FloatArray(numPixels * 3)
        var floatIdx = 0
        for (y in 0 until targetSize) {
            for (x in 0 until targetSize) {
                val rgb = cropImage.getRGB(x, y)
                val r = (rgb shr 16) and 0xFF
                val gVal = (rgb shr 8) and 0xFF
                val b = rgb and 0xFF
                floatPixels[floatIdx++] = r.toFloat()
                floatPixels[floatIdx++] = gVal.toFloat()
                floatPixels[floatIdx++] = b.toFloat()
            }
        }
        return floatPixels
    }

    fun extractFaceCrop(imageBytes: ByteArray, face: BlazeFaceDetection, targetSize: Int): FloatArray? {
        val image = decodeImageBytesToBufferedImage(imageBytes) ?: return null
        return extractFaceCrop(image, face, targetSize)
    }

    fun extractFaceCrop(frame: CameraFrame, face: BlazeFaceDetection, targetSize: Int): FloatArray? {
        val image = decodeFrameToImage(frame) ?: return null
        return extractFaceCrop(image, face, targetSize)
    }

    fun computeLivenessScore(frame: CameraFrame, face: BlazeFaceDetection): Float? {
        val image = decodeFrameToImage(frame) ?: return null
        return computeLivenessScore(image, face)
    }

    fun computeLivenessScore(imageBytes: ByteArray, face: BlazeFaceDetection): Float? {
        val image = decodeImageBytesToBufferedImage(imageBytes) ?: return null
        return computeLivenessScore(image, face)
    }

    fun computeLivenessScore(sourceImage: BufferedImage, face: BlazeFaceDetection): Float? {
        synchronized(lock) {
            if (isClosed) return null
            val localFasInterp = antiSpoofInterpreter ?: return null

            val imgW = sourceImage.width
            val imgH = sourceImage.height
            if (imgW <= 1 || imgH <= 1) return null

            val cropBox = computeAntiSpoofCropBox(
                boundingBox = face.boundingBox,
                imageWidth = imgW,
                imageHeight = imgH,
                scale = 2.7
            )
            val left = cropBox.left.toInt().coerceIn(0, imgW - 1)
            val top = cropBox.top.toInt().coerceIn(0, imgH - 1)
            val width = cropBox.width.toInt().coerceIn(1, imgW - left)
            val height = cropBox.height.toInt().coerceIn(1, imgH - top)

            val subImage = sourceImage.getSubimage(left, top, width, height)
            val targetSize = 80
            val cropImage = BufferedImage(targetSize, targetSize, BufferedImage.TYPE_INT_RGB)
            val g2d = cropImage.createGraphics()
            g2d.setRenderingHint(RenderingHints.KEY_INTERPOLATION, RenderingHints.VALUE_INTERPOLATION_BILINEAR)
            g2d.setRenderingHint(RenderingHints.KEY_RENDERING, RenderingHints.VALUE_RENDER_QUALITY)
            g2d.drawImage(subImage, 0, 0, targetSize, targetSize, null)
            g2d.dispose()

            val inMem = Memory((targetSize * targetSize * 3 * 4).toLong())
            var idx = 0
            for (y in 0 until targetSize) {
                for (x in 0 until targetSize) {
                    val rgb = cropImage.getRGB(x, y)
                    val r = (rgb shr 16) and 0xFF
                    val gVal = (rgb shr 8) and 0xFF
                    val b = rgb and 0xFF
                    inMem.setFloat((idx++ * 4).toLong(), r.toFloat())
                    inMem.setFloat((idx++ * 4).toLong(), gVal.toFloat())
                    inMem.setFloat((idx++ * 4).toLong(), b.toFloat())
                }
            }

            val inTensor = lib.TfLiteInterpreterGetInputTensor(localFasInterp, 0) ?: return null
            if (lib.TfLiteTensorCopyFromBuffer(inTensor, inMem, inMem.size()) != TfLiteCLibrary.KTFLITE_OK) {
                return null
            }
            if (lib.TfLiteInterpreterInvoke(localFasInterp) != TfLiteCLibrary.KTFLITE_OK) {
                return null
            }
            val outTensor = lib.TfLiteInterpreterGetOutputTensor(localFasInterp, 0) ?: return null
            val outMem = Memory(3 * 4L)
            if (lib.TfLiteTensorCopyToBuffer(outTensor, outMem, outMem.size()) != TfLiteCLibrary.KTFLITE_OK) {
                return null
            }
            return outMem.getFloat(1 * 4L).coerceIn(0f, 1f)
        }
    }

    private fun decodeFrameToImage(frame: CameraFrame): BufferedImage? {
        val rawImage = (frame.platformHandle as? BufferedImage) ?: return null

        if (frame.rotationDegrees == 0) return rawImage

        val angle = Math.toRadians(frame.rotationDegrees.toDouble())
        val isSideways = frame.rotationDegrees == 90 || frame.rotationDegrees == 270
        val targetW = if (isSideways) rawImage.height else rawImage.width
        val targetH = if (isSideways) rawImage.width else rawImage.height

        val rotated = BufferedImage(targetW, targetH, BufferedImage.TYPE_INT_RGB)
        val g = rotated.createGraphics()
        g.setRenderingHint(RenderingHints.KEY_INTERPOLATION, RenderingHints.VALUE_INTERPOLATION_BILINEAR)
        val at = AffineTransform()
        at.translate(targetW / 2.0, targetH / 2.0)
        at.rotate(angle)
        at.translate(-rawImage.width / 2.0, -rawImage.height / 2.0)
        g.transform(at)
        g.drawImage(rawImage, 0, 0, null)
        g.dispose()
        return rotated
    }

    override fun close() {
        synchronized(lock) {
            if (isClosed) return
            isClosed = true
            antiSpoofInterpreter?.let { lib.TfLiteInterpreterDelete(it) }
            antiSpoofInterpreter = null
            antiSpoofOptions?.let { lib.TfLiteInterpreterOptionsDelete(it) }
            antiSpoofOptions = null
            antiSpoofModel?.let { lib.TfLiteModelDelete(it) }
            antiSpoofModel = null
            antiSpoofModelMemory = null
            interpreter?.let { lib.TfLiteInterpreterDelete(it) }
            interpreter = null
            options?.let { lib.TfLiteInterpreterOptionsDelete(it) }
            options = null
            model?.let { lib.TfLiteModelDelete(it) }
            model = null
            modelMemory = null
        }
    }
}
