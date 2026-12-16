package org.multipaz.jpeg2000

import kotlinx.io.bytestring.ByteString

actual fun decodeJpeg2000(encodedData: ByteString): DecodedJpeg2000Image? {
    throw UnsupportedOperationException("JPEG 2000 decoding is not supported on Web targets")
}
