package org.multipaz.nfc

import kotlinx.coroutines.Dispatchers
import org.multipaz.prompt.PromptDismissedException
import org.multipaz.util.SynchronizedLock
import org.multipaz.util.withLock
import kotlin.concurrent.Volatile
import kotlin.coroutines.CoroutineContext

/**
 * An interface for reading NFC tags.
 */
interface NfcTagReader {
    /**
     * Whether the reader is external.
     */
    val external: Boolean

    /**
     * Whether a system dialog is always shown when scanning.
     *
     * This is true for some operating systems such as iOS.
     */
    val dialogAlwaysShown: Boolean

    /**
     * Scans a NFC tag.
     *
     * When a tag is in the field, [tagInteractionFunc] is called and is passed a [NfcIsoTag] which can be
     * used to communicate with the remote tag (using [NfcIsoTag.transceive]) and update the message shown in
     * the dialog (using [NfcIsoTag.updateDialogMessage]). The latter is useful if the transaction is expected
     * to take a long time, for example if reading data from a passport this can be used to convey the progress.
     *
     * If the given [tagInteractionFunc] returns `null` then polling is restarted, the session is kept alive,
     * the dialog stays visible, and the function may be called again if another tag enters the field.
     *
     * Otherwise if [tagInteractionFunc] is done interrogating the tag it must call [NfcIsoTag.close] and
     * return a value. If this happens the session ends, a brief success indication is displayed, the dialog is
     * removed, and the return value of [tagInteractionFunc] is returned.
     *
     * If [tagInteractionFunc] is not done interrogating the tag but wishes to defer processing to later, it may
     * return a value (which must include a reference to the tag) and the return value of [tagInteractionFunc]
     * is returned. When eventually done with the tag, [NfcIsoTag.close] must be called to release resources.
     * Depending on the platform the dialog may be kept visible, for example this is true on iOS where the
     * dialog is drawn by the operating system. If the deferred processing failed, call
     * `NfcIsoTag.close(errorMessage)` instead so the dialog ends with an error indication rather than a
     * success indication.
     *
     * If [tagInteractionFunc] throws an exception which isn't [NfcTagLostException] the message in
     * the [Throwable] is briefly displayed in the dialog with an error indication, and the exception is
     * rethrown. If [NfcTagLostException] is thrown, the behavior is the same as if [tagInteractionFunc]
     * returns `null`, that is, the dialog is kept visible so the user can scan another tag.
     * This behavior is to properly handle emulated tags - such as on Android - which may be showing
     * disambiguation UI if multiple applications have registered for the same AID.
     *
     * If the [message] parameter is `null` no user dialog is shown, or if no [org.multipaz.prompt.PromptModel]
     * or prompt dialog UI is set up, scanning will still work without showing a dialog and will continue
     * until a tag is scanned or programmatically dismissed by canceling the coroutine this is launched from.
     *
     * Make sure to launch this from a coroutine which is properly bound to the UI, see
     * [org.multipaz.context.UiContext] for details, and include [org.multipaz.prompt.PromptModel] in the
     * coroutine context if a prompt dialog should be shown when [message] is non-null.
     *
     * @param message the message to initially show in the dialog or `null` to not show a dialog. Not all
     *   platforms supports not showing a dialog, use [dialogAlwaysShown] to check at runtime
     *   if the platform supports this.
     * @param options a [NfcScanOptions] with options to influence scanning.
     * @param tagInteractionFunc the function which is called when the tag is in the field, see above.
     * @param context the [CoroutineContext] to use for calls to the tag which blocks the calling thread.
     * @return return value of [tagInteractionFunc]
     * @throws PromptDismissedException if the user canceled the dialog
     * @throws IllegalArgumentException if [message] is `null` and [dialogAlwaysShown] is `true`.
     * @throws Throwable exceptions thrown in [tagInteractionFunc] are rethrown.
     */
    suspend fun<T: Any> scan(
        message: String?,
        tagInteractionFunc: suspend (tag: NfcIsoTag) -> T?,
        options: NfcScanOptions = NfcScanOptions(),
        context: CoroutineContext = Dispatchers.Default
    ): T

    /**
     * Suspends until the tag from the most recent [scan] call is no longer in the reader's RF field.
     *
     * Note that this only works after at least one tag has been scanned via [scan]; if no tag has
     * been scanned yet (or if the platform always shows a system dialog that turns off the RF field
     * upon completion, such as iOS), this returns immediately.
     */
    suspend fun waitUntilRemoved() {}

    companion object {
        private val readersLock = SynchronizedLock()

        @Volatile
        private var registeredReaders: List<NfcTagReader> = emptyList()

        /**
         * Registers an additional [NfcTagReader] (for example, an NCI-based NFC reader) so it is
         * returned by [getReaders].
         *
         * @param reader the [NfcTagReader] to register.
         */
        fun registerReader(reader: NfcTagReader) {
            readersLock.withLock {
                val current = registeredReaders
                if (current.none { it === reader }) {
                    registeredReaders = current + reader
                }
            }
        }

        /**
         * Unregisters a previously registered [NfcTagReader].
         *
         * @param reader the [NfcTagReader] to unregister.
         */
        fun unregisterReader(reader: NfcTagReader) {
            readersLock.withLock {
                registeredReaders = registeredReaders.filter { it !== reader }
            }
        }

        /**
         * Gets the default/built-in and registered readers on the platform, if any.
         *
         * @return a list of [NfcTagReader], empty if the platform does not support NFC.
         */
        fun getReaders(): List<NfcTagReader> {
            val extra = readersLock.withLock { registeredReaders }
            return nfcGetPlatformReaders() + extra
        }
    }
}

internal expect fun nfcGetPlatformReaders(): List<NfcTagReader>
