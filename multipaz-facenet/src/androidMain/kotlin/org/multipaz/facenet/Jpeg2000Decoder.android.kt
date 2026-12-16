package org.multipaz.facenet

import android.graphics.Bitmap
import android.graphics.BitmapFactory
import kotlinx.io.bytestring.ByteString

private const val MAX_PORTRAIT_PIXELS: Long = 16_777_216L

internal fun decodePortraitBytesToBitmap(bytes: ByteArray): Bitmap? {
    val boundsOptions = BitmapFactory.Options().apply {
        inJustDecodeBounds = true
    }
    BitmapFactory.decodeByteArray(bytes, 0, bytes.size, boundsOptions)
    if (boundsOptions.outWidth > 0 && boundsOptions.outHeight > 0) {
        val pixels = boundsOptions.outWidth.toLong() * boundsOptions.outHeight.toLong()
        if (pixels > MAX_PORTRAIT_PIXELS) {
            return null
        }
        val bitmap = BitmapFactory.decodeByteArray(bytes, 0, bytes.size) ?: return null
        if (bitmap.width.toLong() * bitmap.height.toLong() > MAX_PORTRAIT_PIXELS) {
            bitmap.recycle()
            return null
        }
        return bitmap
    }
    val j2kBitmap = decodeJpeg2000ToBitmap(bytes) ?: return null
    if (j2kBitmap.width.toLong() * j2kBitmap.height.toLong() > MAX_PORTRAIT_PIXELS) {
        j2kBitmap.recycle()
        return null
    }
    return j2kBitmap
}

internal fun decodeJpeg2000ToBitmap(bytes: ByteArray): Bitmap? =
    org.multipaz.jpeg2000.decodeJpeg2000ToBitmap(ByteString(bytes))
