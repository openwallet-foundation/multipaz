package org.multipaz.tools.server.issuer.drawing

internal class LinearGradientFill(
    val fractions: FloatArray,
    val argbs: List<UInt>,
    val strokeWidth: Float = 0f,
) : Effect() {
    init {
        require(fractions.size >= 2 && fractions.size == argbs.size) {
            "LinearGradientFill requires at least 2 matching fractions and colors"
        }
        require(strokeWidth >= 0f) {
            "LinearGradientFill strokeWidth must be non-negative"
        }
    }

    override val inset: Float = 0f
    override val offsetX: Float = 0f
    override val offsetY: Float = 0f

    override fun transformAlpha(
        width: Int,
        height: Int,
        shape: ByteArray,
    ): ByteArray = shape

    override fun applyAlpha(
        shape: ByteArray,
        width: Int,
        height: Int,
        target: IntArray,
        targetX: Int,
        targetY: Int,
        targetWidth: Int,
        targetHeight: Int,
    ) {
        throw UnsupportedOperationException("LinearGradientFill is applied directly by CardArtCanvas")
    }
}
