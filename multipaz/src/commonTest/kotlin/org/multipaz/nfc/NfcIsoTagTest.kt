package org.multipaz.nfc

import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals

class NfcIsoTagTest {

    private class RecordingIsoTag : NfcIsoTag() {
        var closeCount = 0

        override val maxTransceiveLength: Int
            get() = 0xfeff

        override suspend fun transceive(command: CommandApdu): ResponseApdu {
            throw NfcTagLostException("Not used in this test")
        }

        override suspend fun close() {
            closeCount++
        }

        override suspend fun updateDialogMessage(message: String) {}
    }

    @Test
    fun closeWithErrorMessageDefaultsToClose() = runTest {
        val tag = RecordingIsoTag()
        tag.close("Something went wrong")
        assertEquals(1, tag.closeCount)
    }
}
