package org.multipaz.nfc

import kotlinx.io.bytestring.toByteString
import kotlinx.io.bytestring.toNSData
import org.multipaz.util.toKotlinError
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.suspendCancellableCoroutine
import org.multipaz.util.Logger
import platform.CoreNFC.NFCISO7816APDU
import platform.CoreNFC.NFCISO7816TagProtocol
import platform.CoreNFC.NFCErrorDomain
import platform.CoreNFC.NFCReaderTransceiveErrorTagConnectionLost
import platform.CoreNFC.NFCReaderTransceiveErrorTagNotConnected
import platform.CoreNFC.NFCReaderTransceiveErrorTagResponseError
import platform.CoreNFC.NFCTagReaderSession
import kotlin.coroutines.resumeWithException

internal class NfcIsoTagIos(
    val tag: NFCISO7816TagProtocol,
    private val session: NFCTagReaderSession
): NfcIsoTag() {
    companion object {
        private const val TAG = "NfcIsoTagIos"
    }

    // Note: there's currently no API to obtain this value on iOS.
    //
    override val maxTransceiveLength: Int
        get() = 0xfeff

    internal var closeCalled = false
    internal var closeErrorMessage: String? = null
    internal var invalidateSessionOnClose = false

    override suspend fun close() {
        if (closeCalled) {
            return
        }
        closeCalled = true
        if (invalidateSessionOnClose) {
            Logger.i(TAG, "close: Invalidating session")
            session.invalidateSession()
        }
    }

    override suspend fun close(errorMessage: String) {
        if (closeCalled) {
            return
        }
        closeCalled = true
        closeErrorMessage = errorMessage
        if (invalidateSessionOnClose) {
            Logger.i(TAG, "close: Invalidating session with error message")
            session.invalidateSessionWithErrorMessage(errorMessage)
        }
    }

    override suspend fun updateDialogMessage(message: String) {
        session.alertMessage = message
    }

    @OptIn(ExperimentalCoroutinesApi::class)
    override suspend fun transceive(command: CommandApdu): ResponseApdu {
        return suspendCancellableCoroutine<ResponseApdu> { continuation ->
            val encodedCommand = command.encode()
            check(encodedCommand.size <= maxTransceiveLength) {
                "APDU is ${encodedCommand.size} bytes which exceeds maxTransceiveLength of $maxTransceiveLength bytes"
            }
            val apdu = NFCISO7816APDU(encodedCommand.toNSData())
            tag.sendCommandAPDU(apdu, { responseData, sw1, sw2, error ->
                if (error != null) {
                    val kotlinError = if (error.domain == NFCErrorDomain && (
                        error.code == NFCReaderTransceiveErrorTagConnectionLost ||
                        error.code == NFCReaderTransceiveErrorTagResponseError ||
                        error.code == NFCReaderTransceiveErrorTagNotConnected
                    )) {
                        NfcTagLostException("Tag was lost during transceive", error.toKotlinError())
                    } else {
                        error.toKotlinError()
                    }
                    continuation.resumeWithException(kotlinError)
                } else {
                    val status = ((sw1.toInt() and 0xff) shl 8) + (sw2.toInt() and 0xff)
                    val responseApdu = ResponseApdu(status = status, payload = responseData!!.toByteString())
                    continuation.resume(responseApdu, null)
                }
            })
        }
    }
}
