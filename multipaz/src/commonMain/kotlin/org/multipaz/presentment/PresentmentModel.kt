package org.multipaz.presentment

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import org.multipaz.document.Document
import org.multipaz.presentment.PresentmentModel.State.CanceledByUser
import org.multipaz.presentment.PresentmentModel.State.Completed
import org.multipaz.presentment.PresentmentModel.State.Reset

/**
 * A model which can be used to drive UI for presentment.
 *
 * This model is designed to be shared by a _mechanism_ (the code communicating with a credential
 * reader) and the _UI layer_ (which displays UI to the user). Typically, the mechanism will also
 * include a [PromptModel] bound to the UI so things like consent prompts and authentication dialogs
 * are displayed in the UI.
 */
class PresentmentModel {

    private var mutableState = MutableStateFlow<State>(State.Reset)

    /**
     * The current state of the model.
     */
    val state: StateFlow<State> = mutableState.asStateFlow()

    /**
     * Whether the presentment model is currently active.
     *
     * A presentment model is considered active when it's not in [State.Reset], [State.Completed],
     * or [State.CanceledByUser].
     */
    val isActive: Boolean
        get() = when(state.value) {
            is Reset, is Completed, CanceledByUser -> false
            else -> true
        }

    private var mutableSource: PresentmentSource? = null
    private var mutableDocumentsSelected = MutableStateFlow<List<Document>>(emptyList())
    private var mutableNumRequestsServed = MutableStateFlow(0)
    private var mutableIsNfcConnected = MutableStateFlow(true)
    private var mutableIsNfcOnly = MutableStateFlow(false)

    /**
     * The source of truth being used for presentment.
     */
    val source: PresentmentSource
        get() = mutableSource!!

    /**
     * The set of [Document]s currently selected to be returned.
     */
    val documentsSelected: StateFlow<List<Document>>
        get() = mutableDocumentsSelected

    /**
     * The number of requests served from the reader.
     */
    val numRequestsServed: StateFlow<Int>
        get() = mutableNumRequestsServed.asStateFlow()

    /**
     * Whether NFC is currently connected.
     */
    val isNfcConnected: StateFlow<Boolean>
        get() = mutableIsNfcConnected.asStateFlow()

    /**
     * Updates the NFC connection state.
     *
     * @param connected `true` if NFC is currently connected, `false` otherwise.
     */
    fun setNfcConnected(connected: Boolean) {
        mutableIsNfcConnected.value = connected
    }

    /**
     * Whether the active connection is NFC-only.
     */
    val isNfcOnly: StateFlow<Boolean>
        get() = mutableIsNfcOnly.asStateFlow()

    /**
     * Updates whether the active connection is NFC-only.
     *
     * @param isNfcOnly `true` if the active connection is NFC-only, `false` otherwise.
     */
    fun setNfcOnly(isNfcOnly: Boolean) {
        mutableIsNfcOnly.value = isNfcOnly
    }

    private var mutableShowDocumentChooser: DocumentChooserData? = null
    private var pendingErrorDismissal: CompletableDeferred<Unit>? = null

    /**
     * Whether to show a document chooser.
     */
    val showDocumentChooser: DocumentChooserData?
        get() = mutableShowDocumentChooser

    /**
     * Resets the model.
     *
     * Should be called by the mechanism when presentment begins.
     *
     * This moves the model into the [State.Reset] state.
     *
     * @param source the source of truth to use for presentment.
     * @param preselectedDocuments a list of documents that are preselected.
     * @param showDocumentChooser if not `null`, shows a document chooser. This is for applications of [PresentmentModel]
     *   when e.g. launching an activity which the user can bring up from a shortcut or hot-key e.g. double-clicking
     *   the power button.
     */
    fun reset(
        source: PresentmentSource,
        preselectedDocuments: List<Document>,
        showDocumentChooser: DocumentChooserData? = null,
    ) {
        pendingErrorDismissal?.cancel(CancellationException("Presentment model reset"))
        pendingErrorDismissal = null
        mutableState.value = State.Reset
        mutableSource = source
        mutableDocumentsSelected.value = preselectedDocuments
        mutableNumRequestsServed.value = 0
        mutableShowDocumentChooser = showDocumentChooser
        mutableIsNfcOnly.value = false
        mutableIsNfcConnected.value = true
    }

    /**
     * Should be called by the mechanism when connecting to the credential reader, if applicable
     *
     * This moves the model into the [State.Connecting] state.
     */
    fun setConnecting() {
        mutableState.value = State.Connecting
    }

    /**
     * Should be called by the mechanism when waiting for the credential reader to send a request.
     *
     * This moves the model into the [State.WaitingForReader] state.
     */
    fun setWaitingForReader() {
        if (mutableState.value != State.CanceledByUser) {
            mutableState.value = State.WaitingForReader
        }
    }

    /**
     * Should be called by the mechanism when the user selects a particular set of documents.
     *
     * This updates [selectedDocuments].
     *
     * @param selectedDocuments the selected documents.
     */
    fun setDocumentsSelected(selectedDocuments: List<Document>) {
        mutableDocumentsSelected.value = selectedDocuments
    }

    /**
     * Should be called by the mechanism when waiting for the user to provide input (consent prompt or authentication).
     *
     * This moves the model into the [State.WaitingForUserInput] state.
     */
    fun setWaitingForUserInput() {
        if (mutableState.value != State.CanceledByUser) {
            mutableState.value = State.WaitingForUserInput
        }
    }

    /**
     * Should be called by the mechanism when transmitting the response to the credential reader.
     *
     * This moves the model into the [State.Sending] state.
     */
    fun setSending() {
        mutableNumRequestsServed.value += 1
        if (mutableState.value != State.CanceledByUser) {
            mutableState.value = State.Sending
        }
    }

    /**
     * Transitions the model to [State.ShowingError] and suspends until the UI layer invokes
     * [State.ShowingError.onDismiss].
     *
     * If the model is already in [State.CanceledByUser], or if this coroutine is canceled, or if
     * [setCanceledByUser], [setCompleted], or [reset] is called while waiting, this method throws
     * [CancellationException] so callers can abort any follow-up action (such as posting an
     * OpenID4VP error response).
     *
     * @param error the [Throwable] to present to the user.
     * @throws CancellationException if canceled before the user dismisses the error prompt.
     */
    @Throws(CancellationException::class)
    suspend fun showErrorAndWaitForDismissal(error: Throwable) {
        if (mutableState.value == State.CanceledByUser) {
            throw CancellationException("Presentment was canceled by user")
        }
        val dismissed = CompletableDeferred<Unit>()
        pendingErrorDismissal?.cancel(CancellationException("Superseded by newer error prompt"))
        pendingErrorDismissal = dismissed
        val showingState = State.ShowingError(
            error = error,
            onDismiss = { dismissed.complete(Unit) },
        )
        mutableState.value = showingState
        var wasDismissed = false
        try {
            dismissed.await()
            wasDismissed = true
        } finally {
            if (pendingErrorDismissal === dismissed) {
                pendingErrorDismissal = null
            }
            if (mutableState.value === showingState) {
                mutableState.value = if (wasDismissed) {
                    State.WaitingForUserInput
                } else {
                    State.CanceledByUser
                }
            }
        }
    }

    /**
     * Should be called by the mechanism when the transaction is complete.
     *
     * This moves the model into the [State.Completed] state.
     *
     * @param error if the transaction fails, this should be set to a non-`null` value.
     * @param telemetry optional telemetry collected during the presentment session.
     * @param errorAlreadyShown `true` if [error] was already displayed to and dismissed by the user
     *   (for example via [showErrorAndWaitForDismissal]), so the UI should finish without showing
     *   duplicate error UI.
     */
    fun setCompleted(
        error: Throwable?,
        telemetry: PresentmentTelemetry? = null,
        errorAlreadyShown: Boolean = false,
    ) {
        pendingErrorDismissal?.cancel(CancellationException("Presentment completed"))
        pendingErrorDismissal = null
        mutableState.value = State.Completed(error, telemetry, errorAlreadyShown)
    }

    /**
     * Should be called by the UI layer when the user cancels the transaction.
     *
     * This moves the model into the [State.CanceledByUser] state.
     *
     * The mechanism should watch for this, cancel the transaction, and call [setCompleted] passing a
     * [PresentmentCanceledException] error.
     */
    fun setCanceledByUser() {
        mutableState.value = State.CanceledByUser
        pendingErrorDismissal?.cancel(CancellationException("Presentment canceled by user"))
        pendingErrorDismissal = null
    }

    /**
     * State hierarchy.
     */
    sealed class State {
        /** The presentment has just started. */
        data object Reset: State()

        /** Connecting to the credential reader. */
        data object Connecting: State()

        /** Waiting for the credential reader. */
        data object WaitingForReader: State()

        /** Waiting for user input. */
        data object WaitingForUserInput: State()

        /** Waiting to send the response to the credential reader. */
        data object Sending: State()

        /**
         * Showing a pre-completion error prompt to the user and waiting for explicit dismissal
         * before continuing (for example, before posting an OpenID4VP Section 8.5 error response).
         *
         * @param error the [Throwable] being presented to the user.
         * @param onDismiss callback invoked by the UI layer once the user dismisses the error prompt.
         */
        data class ShowingError(
            val error: Throwable,
            val onDismiss: () -> Unit,
        ): State()

        /** The presentment has completed.
         *
         * @param error if `null` the transaction succeeded, otherwise a [Throwable] conveying what went wrong.
         * @param telemetry optional telemetry collected during the presentment session.
         * @param errorAlreadyShown `true` if [error] was already displayed to and dismissed by the user
         *   (for example via [showErrorAndWaitForDismissal]), so the UI should finish without showing
         *   duplicate error UI.
         */
        data class Completed(
            val error: Throwable?,
            val telemetry: PresentmentTelemetry? = null,
            val errorAlreadyShown: Boolean = false,
        ): State()

        /** The user canceled the transaction from the UI. */
        data object CanceledByUser: State()
    }
}