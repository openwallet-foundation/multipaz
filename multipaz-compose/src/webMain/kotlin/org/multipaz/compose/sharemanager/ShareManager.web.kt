package org.multipaz.compose.sharemanager

import kotlinx.io.bytestring.ByteString

actual class ShareManager {
    actual suspend fun shareDocument(content: ByteString, filename: String, mimeType: String, title: String?) {
        throw NotImplementedError()
    }
}
