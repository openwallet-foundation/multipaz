@file:OptIn(kotlin.js.ExperimentalWasmJsInterop::class)

package org.multipaz.tools.frontend.verifier

import emotion.react.css
import kotlinx.io.bytestring.encodeToByteString
import react.FC
import react.Props
import react.dom.html.ReactHTML.div
import react.dom.html.ReactHTML.img
import web.cssom.AlignItems
import web.cssom.Auto
import web.cssom.Background
import web.cssom.Color
import web.cssom.Display
import web.cssom.JustifyContent
import web.cssom.pct
import web.cssom.px
import org.multipaz.util.toBase64

external interface QrCodeSvgProps : Props {
    var content: String
    var sizePx: Int?
}

/**
 * Pure-Kotlin ISO/IEC 18004 QR code renderer (Byte mode, ECC Level L, Versions 1..25)
 * producing a sharp inline SVG without external JS dependencies.
 */
val QrCodeSvg: FC<QrCodeSvgProps> = FC { props ->
    val size = props.sizePx ?: 240
    val svgMarkup = try {
        val qr = QrMatrix.encodeByteMode(props.content)
        qr.toSvg(sizePx = size)
    } catch (e: Throwable) {
        null
    }

    if (svgMarkup == null) {
        div {
            css {
                width = size.px
                maxWidth = 100.pct
                height = size.px
                display = Display.flex
                alignItems = AlignItems.center
                justifyContent = JustifyContent.center
                background = Color("#0f172a")
                color = Color("#fca5a5")
            }
            +"QR payload too large"
        }
    } else {
        img {
            src = "data:image/svg+xml;base64,${svgMarkup.encodeToByteString().toBase64()}"
            alt = "ISO 18013-7 Annex A QR Code"
            css {
                width = size.px
                maxWidth = 100.pct
                height = Auto.auto
                display = Display.block
                borderRadius = 8.px
            }
        }
    }
}

internal class QrMatrix(val size: Int) {
    private val modules = BooleanArray(size * size)
    private val isFunction = BooleanArray(size * size)

    fun get(x: Int, y: Int): Boolean = modules[y * size + x]

    private fun setFunction(x: Int, y: Int, black: Boolean) {
        if (x in 0 until size && y in 0 until size) {
            modules[y * size + x] = black
            isFunction[y * size + x] = true
        }
    }

    fun toSvg(sizePx: Int): String {
        val quiet = 4
        val total = size + quiet * 2
        val path = StringBuilder(size * size * 10)
        for (y in 0 until size) {
            for (x in 0 until size) {
                if (get(x, y)) {
                    path.append("M").append(x + quiet).append(",").append(y + quiet).append("h1v1h-1z")
                }
            }
        }
        return buildString {
            append("""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 $total $total" """)
            append("""width="$sizePx" height="$sizePx" shape-rendering="crispEdges">""")
            append("""<rect width="$total" height="$total" fill="#ffffff"/>""")
            append("""<path d="$path" fill="#0f172a"/>""")
            append("</svg>")
        }
    }

    companion object {
        // Total data capacity (bytes) and block structure for ISO/IEC 18004 ECC Level L, Versions 1..25
        // Entry: intArrayOf(totalDataCodewords, eccPerBlock, g1Blocks, g1Data, g2Blocks, g2Data)
        private val VERSION_PARAMS_L = arrayOf(
            intArrayOf(0, 0, 0, 0, 0, 0),       // V0 unused
            intArrayOf(19, 7, 1, 19, 0, 0),     // V1
            intArrayOf(34, 10, 1, 34, 0, 0),    // V2
            intArrayOf(55, 15, 1, 55, 0, 0),    // V3
            intArrayOf(80, 20, 1, 80, 0, 0),    // V4
            intArrayOf(108, 26, 1, 108, 0, 0),  // V5
            intArrayOf(136, 18, 2, 68, 0, 0),   // V6
            intArrayOf(156, 20, 2, 78, 0, 0),   // V7
            intArrayOf(194, 24, 2, 97, 0, 0),   // V8
            intArrayOf(232, 30, 2, 116, 0, 0),  // V9
            intArrayOf(274, 18, 2, 68, 2, 69),  // V10
            intArrayOf(324, 20, 4, 81, 0, 0),   // V11
            intArrayOf(370, 24, 2, 92, 2, 93),  // V12
            intArrayOf(428, 26, 4, 107, 0, 0),  // V13
            intArrayOf(461, 30, 3, 115, 1, 116),// V14
            intArrayOf(523, 22, 5, 87, 1, 88),  // V15
            intArrayOf(589, 24, 5, 98, 1, 99),  // V16
            intArrayOf(647, 28, 1, 107, 5, 108),// V17
            intArrayOf(721, 30, 5, 120, 1, 121),// V18
            intArrayOf(795, 28, 3, 113, 4, 114),// V19
            intArrayOf(861, 28, 3, 107, 5, 108),// V20
            intArrayOf(932, 28, 4, 116, 4, 117),// V21
            intArrayOf(1006, 28, 2, 111, 7, 112),// V22
            intArrayOf(1094, 30, 4, 121, 5, 122),// V23
            intArrayOf(1174, 30, 6, 117, 4, 118),// V24
            intArrayOf(1276, 26, 8, 106, 4, 107),// V25
        )

        private val GF_EXP = IntArray(512)
        private val GF_LOG = IntArray(256)

        init {
            var x = 1
            for (i in 0 until 255) {
                GF_EXP[i] = x
                GF_EXP[i + 255] = x
                GF_LOG[x] = i
                x = x shl 1
                if ((x and 0x100) != 0) {
                    x = x xor 0x11D
                }
            }
        }

        private fun gfMul(a: Int, b: Int): Int {
            if (a == 0 || b == 0) return 0
            return GF_EXP[GF_LOG[a] + GF_LOG[b]]
        }

        private fun rsGeneratorPoly(degree: Int): IntArray {
            var poly = intArrayOf(1)
            for (i in 0 until degree) {
                val factor = intArrayOf(1, GF_EXP[i])
                val next = IntArray(poly.size + 1)
                for (j in poly.indices) {
                    for (k in factor.indices) {
                        next[j + k] = next[j + k] xor gfMul(poly[j], factor[k])
                    }
                }
                poly = next
            }
            return poly
        }

        private fun rsComputeRemainder(data: ByteArray, eccCount: Int): ByteArray {
            val gen = rsGeneratorPoly(eccCount)
            val result = IntArray(eccCount)
            for (b in data) {
                val factor = (b.toInt() and 0xFF) xor result[0]
                for (i in 0 until eccCount - 1) {
                    result[i] = result[i + 1]
                }
                result[eccCount - 1] = 0
                if (factor != 0) {
                    for (i in 0 until eccCount) {
                        result[i] = result[i] xor gfMul(gen[i + 1], factor)
                    }
                }
            }
            return ByteArray(eccCount) { result[it].toByte() }
        }

        fun encodeByteMode(text: String): QrMatrix {
            val payload = text.encodeToByteArray()
            var selectedVersion = -1
            for (v in 1..25) {
                val ccBits = if (v <= 9) 8 else 16
                val headerBits = 4 + ccBits
                val totalDataBits = VERSION_PARAMS_L[v][0] * 8
                if (headerBits + payload.size * 8 <= totalDataBits) {
                    selectedVersion = v
                    break
                }
            }
            require(selectedVersion != -1) { "Payload (${payload.size} bytes) exceeds QR version 25 capacity" }

            val params = VERSION_PARAMS_L[selectedVersion]
            val totalDataCodewords = params[0]
            val eccPerBlock = params[1]
            val g1Blocks = params[2]
            val g1Data = params[3]
            val g2Blocks = params[4]
            val g2Data = params[5]

            // Build bitstream
            val bitBuf = BitBuffer()
            bitBuf.appendBits(0b0100, 4) // Byte mode indicator
            val ccBits = if (selectedVersion <= 9) 8 else 16
            bitBuf.appendBits(payload.size, ccBits)
            for (b in payload) {
                bitBuf.appendBits(b.toInt() and 0xFF, 8)
            }

            val dataCapacityBits = totalDataCodewords * 8
            val terminatorBits = minOf(4, dataCapacityBits - bitBuf.bitLength)
            bitBuf.appendBits(0, terminatorBits)
            val padToByte = (8 - (bitBuf.bitLength % 8)) % 8
            bitBuf.appendBits(0, padToByte)

            var padWord = 0xEC
            while (bitBuf.bitLength < dataCapacityBits) {
                bitBuf.appendBits(padWord, 8)
                padWord = if (padWord == 0xEC) 0x11 else 0xEC
            }

            val rawData = bitBuf.toByteArray()
            val numBlocks = g1Blocks + g2Blocks
            val dataBlocks = ArrayList<ByteArray>(numBlocks)
            val eccBlocks = ArrayList<ByteArray>(numBlocks)
            var offset = 0
            for (i in 0 until g1Blocks) {
                val blk = rawData.copyOfRange(offset, offset + g1Data)
                offset += g1Data
                dataBlocks.add(blk)
                eccBlocks.add(rsComputeRemainder(blk, eccPerBlock))
            }
            for (i in 0 until g2Blocks) {
                val blk = rawData.copyOfRange(offset, offset + g2Data)
                offset += g2Data
                dataBlocks.add(blk)
                eccBlocks.add(rsComputeRemainder(blk, eccPerBlock))
            }

            val interleaved = ArrayList<Byte>(totalDataCodewords + numBlocks * eccPerBlock)
            val maxDataLen = maxOf(g1Data, g2Data)
            for (i in 0 until maxDataLen) {
                for (blk in dataBlocks) {
                    if (i < blk.size) interleaved.add(blk[i])
                }
            }
            for (i in 0 until eccPerBlock) {
                for (ecc in eccBlocks) {
                    interleaved.add(ecc[i])
                }
            }

            val finalBits = BitBuffer()
            for (b in interleaved) {
                finalBits.appendBits(b.toInt() and 0xFF, 8)
            }

            val matrixSize = selectedVersion * 4 + 17
            val qr = QrMatrix(matrixSize)
            qr.drawFunctionPatterns(selectedVersion)
            qr.drawCodewords(finalBits)

            var bestMask = 0
            var bestPenalty = Int.MAX_VALUE
            for (mask in 0..7) {
                qr.applyMask(mask)
                qr.drawFormatBits(mask)
                val penalty = qr.computePenalty()
                if (penalty < bestPenalty) {
                    bestPenalty = penalty
                    bestMask = mask
                }
                qr.applyMask(mask) // unapply XOR mask
            }
            qr.applyMask(bestMask)
            qr.drawFormatBits(bestMask)
            return qr
        }

        private fun getAlignmentPatternPositions(version: Int): IntArray {
            if (version == 1) return IntArray(0)
            val numAlign = version / 7 + 2
            val step = if (version == 32) 26 else ((version * 4 + numAlign * 2 + 1) / (numAlign * 2 - 2)) * 2
            val result = IntArray(numAlign)
            result[0] = 6
            var pos = version * 4 + 10
            for (i in numAlign - 1 downTo 1) {
                result[i] = pos
                pos -= step
            }
            return result
        }
    }

    private fun drawFunctionPatterns(version: Int) {
        // Timing patterns
        for (i in 0 until size) {
            setFunction(6, i, i % 2 == 0)
            setFunction(i, 6, i % 2 == 0)
        }

        // Finder patterns + separators
        drawFinderPattern(3, 3)
        drawFinderPattern(size - 4, 3)
        drawFinderPattern(3, size - 4)

        // Alignment patterns
        val alignPos = getAlignmentPatternPositions(version)
        for (i in alignPos.indices) {
            for (j in alignPos.indices) {
                if (!((i == 0 && j == 0) || (i == 0 && j == alignPos.lastIndex) || (i == alignPos.lastIndex && j == 0))) {
                    drawAlignmentPattern(alignPos[i], alignPos[j])
                }
            }
        }

        // Reserve format bits (mask 0 placeholder for now)
        drawFormatBits(0)

        // Draw version information for version >= 7
        if (version >= 7) {
            var rem = version
            for (i in 0 until 12) {
                rem = (rem shl 1) xor ((rem ushr 11) * 0x1F25)
            }
            val bits = (version shl 12) or rem
            for (i in 0 until 18) {
                val bit = ((bits ushr i) and 1) != 0
                val a = size - 11 + i % 3
                val b = i / 3
                setFunction(a, b, bit)
                setFunction(b, a, bit)
            }
        }
    }

    private fun drawFinderPattern(cx: Int, cy: Int) {
        for (dy in -4..4) {
            for (dx in -4..4) {
                val dist = maxOf(kotlin.math.abs(dx), kotlin.math.abs(dy))
                val x = cx + dx
                val y = cy + dy
                if (x in 0 until size && y in 0 until size) {
                    setFunction(x, y, dist != 2 && dist != 4)
                }
            }
        }
    }

    private fun drawAlignmentPattern(cx: Int, cy: Int) {
        for (dy in -2..2) {
            for (dx in -2..2) {
                val dist = maxOf(kotlin.math.abs(dx), kotlin.math.abs(dy))
                setFunction(cx + dx, cy + dy, dist != 1)
            }
        }
    }

    private fun drawFormatBits(mask: Int) {
        // ECC Level L = 0b01
        val data = (1 shl 3) or mask
        var rem = data
        for (i in 0 until 10) {
            rem = (rem shl 1) xor ((rem ushr 9) * 0x537)
        }
        val bits = ((data shl 10) or rem) xor 0x5412

        for (i in 0..5) setFunction(8, i, ((bits ushr i) and 1) != 0)
        setFunction(8, 7, ((bits ushr 6) and 1) != 0)
        setFunction(8, 8, ((bits ushr 7) and 1) != 0)
        setFunction(7, 8, ((bits ushr 8) and 1) != 0)
        for (i in 9..14) setFunction(14 - i, 8, ((bits ushr i) and 1) != 0)

        for (i in 0..7) setFunction(size - 1 - i, 8, ((bits ushr i) and 1) != 0)
        for (i in 8..14) setFunction(8, size - 15 + i, ((bits ushr i) and 1) != 0)
        setFunction(8, size - 8, true) // Dark module
    }

    private fun drawCodewords(data: BitBuffer) {
        var i = 0
        var right = size - 1
        while (right >= 1) {
            if (right == 6) right = 5
            for (vert in 0 until size) {
                for (j in 0..1) {
                    val x = right - j
                    val upward = ((right + 1) and 2) == 0
                    val y = if (upward) size - 1 - vert else vert
                    if (!isFunction[y * size + x] && i < data.bitLength) {
                        modules[y * size + x] = data.getBit(i)
                        i++
                    }
                }
            }
            right -= 2
        }
    }

    private fun applyMask(mask: Int) {
        for (y in 0 until size) {
            for (x in 0 until size) {
                if (isFunction[y * size + x]) continue
                val invert = when (mask) {
                    0 -> (x + y) % 2 == 0
                    1 -> y % 2 == 0
                    2 -> x % 3 == 0
                    3 -> (x + y) % 3 == 0
                    4 -> (x / 3 + y / 2) % 2 == 0
                    5 -> (x * y) % 2 + (x * y) % 3 == 0
                    6 -> ((x * y) % 2 + (x * y) % 3) % 2 == 0
                    7 -> ((x + y) % 2 + (x * y) % 3) % 2 == 0
                    else -> false
                }
                if (invert) {
                    modules[y * size + x] = !modules[y * size + x]
                }
            }
        }
    }

    private fun computePenalty(): Int {
        var score = 0
        // N1: 5+ same color in row or col
        for (y in 0 until size) {
            var runColor = false
            var runLen = 0
            for (x in 0 until size) {
                val c = get(x, y)
                if (c == runColor) {
                    runLen++
                    if (runLen == 5) score += 3 else if (runLen > 5) score += 1
                } else {
                    runColor = c
                    runLen = 1
                }
            }
        }
        for (x in 0 until size) {
            var runColor = false
            var runLen = 0
            for (y in 0 until size) {
                val c = get(x, y)
                if (c == runColor) {
                    runLen++
                    if (runLen == 5) score += 3 else if (runLen > 5) score += 1
                } else {
                    runColor = c
                    runLen = 1
                }
            }
        }
        // N2: 2x2 blocks
        for (y in 0 until size - 1) {
            for (x in 0 until size - 1) {
                val c = get(x, y)
                if (c == get(x + 1, y) && c == get(x, y + 1) && c == get(x + 1, y + 1)) {
                    score += 3
                }
            }
        }
        // N3: finder-like 1:1:3:1:1 patterns
        for (y in 0 until size) {
            for (x in 0..size - 11) {
                if (matchesFinderLikeRow(x, y, true) || matchesFinderLikeRow(x, y, false)) score += 40
            }
        }
        for (x in 0 until size) {
            for (y in 0..size - 11) {
                if (matchesFinderLikeCol(x, y, true) || matchesFinderLikeCol(x, y, false)) score += 40
            }
        }
        // N4: dark ratio balance
        var dark = 0
        for (b in modules) if (b) dark++
        val total = size * size
        val k = kotlin.math.abs(dark * 20 - total * 10) / total
        score += k * 10
        return score
    }

    private fun matchesFinderLikeRow(x: Int, y: Int, whiteFirst: Boolean): Boolean {
        val pattern = if (whiteFirst) intArrayOf(0, 0, 0, 0, 1, 0, 1, 1, 1, 0, 1)
        else intArrayOf(1, 0, 1, 1, 1, 0, 1, 0, 0, 0, 0)
        for (i in pattern.indices) {
            if ((if (get(x + i, y)) 1 else 0) != pattern[i]) return false
        }
        return true
    }

    private fun matchesFinderLikeCol(x: Int, y: Int, whiteFirst: Boolean): Boolean {
        val pattern = if (whiteFirst) intArrayOf(0, 0, 0, 0, 1, 0, 1, 1, 1, 0, 1)
        else intArrayOf(1, 0, 1, 1, 1, 0, 1, 0, 0, 0, 0)
        for (i in pattern.indices) {
            if ((if (get(x, y + i)) 1 else 0) != pattern[i]) return false
        }
        return true
    }
}

private class BitBuffer {
    private val bits = ArrayList<Boolean>()
    val bitLength: Int get() = bits.size

    fun getBit(index: Int): Boolean = bits[index]

    fun appendBits(value: Int, count: Int) {
        for (i in count - 1 downTo 0) {
            bits.add(((value ushr i) and 1) != 0)
        }
    }

    fun toByteArray(): ByteArray {
        val len = (bits.size + 7) / 8
        val out = ByteArray(len)
        for (i in bits.indices) {
            if (bits[i]) {
                out[i ushr 3] = (out[i ushr 3].toInt() or (1 shl (7 - (i and 7)))).toByte()
            }
        }
        return out
    }
}
