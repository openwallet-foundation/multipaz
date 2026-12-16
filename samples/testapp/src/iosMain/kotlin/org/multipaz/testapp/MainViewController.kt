package org.multipaz.testapp

import androidx.compose.ui.window.ComposeUIViewController
import kotlinx.coroutines.runBlocking
import kotlinx.io.bytestring.ByteString

private val app = App.getInstance()

fun MainViewController() = ComposeUIViewController {
    app.Content()
}

fun HandleUrl(url: String) = app.handleUrl(url)

fun processMpzPassPayload(encodedMpzPass: ByteString) = app.importMpzPass(encodedMpzPass)
