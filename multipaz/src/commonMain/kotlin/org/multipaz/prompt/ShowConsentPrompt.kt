package org.multipaz.prompt

import org.multipaz.consent.ClassifyPurposesFn
import org.multipaz.consent.ClassifyRiskFn
import org.multipaz.consent.ClassifySimpleConsentFn
import org.multipaz.consent.defaultClassifyPurposes
import org.multipaz.consent.defaultClassifyRisk
import org.multipaz.consent.defaultClassifySimpleConsent
import org.multipaz.document.Document
import org.multipaz.presentment.PresentmentData
import org.multipaz.presentment.PresentmentSelection
import org.multipaz.presentment.RequesterHistory
import org.multipaz.request.Requester
import org.multipaz.request.TrustedRequesterIdentity
import kotlin.coroutines.cancellation.CancellationException

/**
 * A function that can be used to obtain consent and selection of credentials by the user.
 *
 * The functions [promptModelRequestConsent] and [promptModelSilentConsent] are expected to
 * cover most needs but this type alias exists so applications can override this with their own
 * implementations.
 *
 * If no consent is given or the user dismissed the dialog, `null` is returned.
 *
 * Note that implementations *MUST* always call [onDocumentsInFocus], even if no user interaction
 * is happening.
 *
 * An implementation that draws its own consent has to refuse transaction data that it cannot show,
 * by throwing [TransactionDataRendererNotAvailableException] before any selection is made.
 * [promptModelRequestConsent] and [promptModelSilentConsent] already do, and
 * [org.multipaz.presentment.SimplePresentmentSource] refuses a request whose types have no renderer
 * in its repository before a custom function is called. An implementation reached another way still
 * has to refuse on its own.
 */
typealias ShowConsentPromptFn = suspend (
    requester: Requester,
    trustedRequesterIdentity: TrustedRequesterIdentity?,
    presentmentData: PresentmentData,
    preselectedDocuments: List<Document>,
    onDocumentsInFocus: (documents: List<Document>) -> Unit
) -> PresentmentSelection?

/**
 * A [ShowConsentPromptFn] which doesn't show any consent prompt
 *
 * Nothing is shown, so transaction data can never be approved here: it is refused.
 *
 * @param requester the relying party which is requesting the data.
 * @param trustedRequesterIdentity conveys the level of trust in the requester, if any.
 * @param presentmentData the combinations of credentials and claims that the user can select.
 * @param preselectedDocuments a list of documents the user may have preselected earlier (for
 *   example an OS-provided credential picker like Android's Credential Manager) or the empty list
 *   if the user didn't preselect.
 * @param onDocumentsInFocus called with the documents currently selected for the user.
 * @return the result of calling [PresentmentData.select] passing [preselectedDocuments].
 * @throws TransactionDataRendererNotAvailableException if [presentmentData] holds transaction data.
 */
@Throws(
    CancellationException::class,
    TransactionDataRendererNotAvailableException::class
)
suspend fun promptModelSilentConsent(
    requester: Requester,
    trustedRequesterIdentity: TrustedRequesterIdentity?,
    presentmentData: PresentmentData,
    preselectedDocuments: List<Document>,
    onDocumentsInFocus: (documents: List<Document>) -> Unit
): PresentmentSelection? {
    // Nothing is shown here, so there is no renderer that could show the data.
    checkMissingTransactionDataRenderer(presentmentData.allTransactionData, repository = null) { false }
        ?.let {
            throw TransactionDataRendererNotAvailableException(
                typeIdentifier = it,
                message = "Transaction type '$it' can only be approved when its data is shown, but " +
                    "promptModelSilentConsent() shows nothing: use a consent prompt with a renderer for it",
            )
        }
    val ret = presentmentData.select(preselectedDocuments)
    onDocumentsInFocus(ret.matches.map { it.credential.document })
    return ret
}

/**
 * A [ShowConsentPromptFn] which calls [PromptModel.requestConsent] on the [PromptModel] in the
 * current coroutine scope.
 *
 * @param requester the relying party which is requesting the data.
 * @param trustedRequesterIdentity conveys the level of trust in the requester, if any.
 * @param presentmentData the combinations of credentials and claims that the user can select.
 * @param preselectedDocuments a list of documents the user may have preselected earlier (for
 *   example an OS-provided credential picker like Android's Credential Manager) or the empty list
 *   if the user didn't preselect.
 * @param onDocumentsInFocus called with the documents currently selected for the user, including when
 *   first shown. If the user selects a different set of documents in the prompt, this will be called again.
 * @param transactionDataRendererRepository the [TransactionDataRendererRepository] the prompt uses to
 *   find renderers for transaction data, or `null`, which refuses transaction data.
 * @param requesterHistory an optional [RequesterHistory] used to query whether the user has shared
 *   credentials with [requester] before.
 * @param classifyPurposesFn a function used to classify the [org.multipaz.consent.PresentmentPurpose]s
 *   for the active selection.
 * @param classifyRiskFn a function used to evaluate the [org.multipaz.consent.ConsentRiskAssessment]
 *   for the active selection.
 * @param classifySimpleConsentFn a function used to evaluate whether the request qualifies for a
 *   combined simple consent and biometric authentication prompt.
 * @param consentOptions optional [ConsentOptions] controlling the behavior and presentation of
 *   the consent prompt.
 * @return `null` if the user dismissed the prompt, otherwise a [PresentmentSelection] object
 *   conveying which credentials the user selected, if multiple options are available.
 * @throws IllegalStateException if [PromptModel] does not have [ConsentPromptDialogModel] registered.
 * @throws PromptModelNotAvailableException if `coroutineContext` does not have [PromptModel].
 * @throws PromptUiNotAvailableException if the UI layer hasn't bound any UI for [PromptModel].
 * @throws TransactionDataRendererNotAvailableException if the transaction data holds a type with no
 *   renderer here, see [transactionDataRendererRepository].
 */
@Throws(
    CancellationException::class,
    IllegalStateException::class,
    PromptModelNotAvailableException::class,
    PromptUiNotAvailableException::class,
    TransactionDataRendererNotAvailableException::class
)
suspend fun promptModelRequestConsent(
    requester: Requester,
    trustedRequesterIdentity: TrustedRequesterIdentity?,
    presentmentData: PresentmentData,
    preselectedDocuments: List<Document>,
    onDocumentsInFocus: (documents: List<Document>) -> Unit,
    transactionDataRendererRepository: TransactionDataRendererRepository? = null,
    requesterHistory: RequesterHistory? = null,
    classifyPurposesFn: ClassifyPurposesFn = ::defaultClassifyPurposes,
    classifyRiskFn: ClassifyRiskFn = ::defaultClassifyRisk,
    classifySimpleConsentFn: ClassifySimpleConsentFn = ::defaultClassifySimpleConsent,
    consentOptions: ConsentOptions = ConsentOptions.Default,
): PresentmentSelection? {
    return try {
        PromptModel.get().requestConsent(
            requester = requester,
            trustedRequesterIdentity = trustedRequesterIdentity,
            presentmentData = presentmentData,
            preselectedDocuments = preselectedDocuments,
            onDocumentsInFocus = onDocumentsInFocus,
            transactionDataRendererRepository = transactionDataRendererRepository,
            requesterHistory = requesterHistory,
            classifyPurposesFn = classifyPurposesFn,
            classifyRiskFn = classifyRiskFn,
            classifySimpleConsentFn = classifySimpleConsentFn,
            consentOptions = consentOptions,
        )
    } catch (_: PromptDismissedException) {
        null
    }
}
