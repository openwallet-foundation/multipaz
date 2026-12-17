package org.multipaz.prompt

import kotlinx.io.bytestring.ByteString
import org.multipaz.consent.ClassifyPurposesFn
import org.multipaz.consent.ClassifyRiskFn
import org.multipaz.consent.ClassifySimpleConsentFn
import org.multipaz.consent.defaultClassifyPurposes
import org.multipaz.consent.defaultClassifyRisk
import org.multipaz.consent.defaultClassifySimpleConsent
import org.multipaz.document.Document
import org.multipaz.facematch.FaceMatcher
import org.multipaz.facematch.FacePose
import org.multipaz.presentment.PresentmentData
import org.multipaz.presentment.PresentmentSelection
import org.multipaz.presentment.RequesterHistory
import org.multipaz.prompt.PassphrasePromptDialogModel.PassphraseRequest
import org.multipaz.request.Requester
import org.multipaz.request.TrustedRequesterIdentity
import org.multipaz.securearea.PassphraseConstraints
import kotlin.coroutines.cancellation.CancellationException

/**
 * Gets the [PassphrasePromptDialogModel] from this [PromptModel].
 *
 * @return the registered [PassphrasePromptDialogModel].
 */
fun PromptModel.getPassphraseDialogModel() = getDialogModel(PassphrasePromptDialogModel.DialogType)

/**
 * Gets the [ConsentPromptDialogModel] from this [PromptModel].
 *
 * @return the registered [ConsentPromptDialogModel].
 */
fun PromptModel.getConsentPromptDialogModel() = getDialogModel(ConsentPromptDialogModel.DialogType)

/**
 * Gets the [FaceMatcherPromptDialogModel] from this [PromptModel].
 *
 * @return the registered [FaceMatcherPromptDialogModel].
 */
fun PromptModel.getFaceMatcherDialogModel() = getDialogModel(FaceMatcherPromptDialogModel.DialogType)

/**
 * Gets the [FaceMatcherLivenessPromptDialogModel] from this [PromptModel].
 *
 * @return the registered [FaceMatcherLivenessPromptDialogModel].
 */
fun PromptModel.getFaceMatcherLivenessDialogModel() = getDialogModel(FaceMatcherLivenessPromptDialogModel.DialogType)

/**
 * Prompts user for authentication through a passphrase.
 *
 * If [passphraseEvaluator] is not `null`, it is called every time the user inputs a passphrase with
 * the user input as a parameter. It should return [PassphraseEvaluation.OK] to
 * indicate the passphrase is correct otherwise [PassphraseEvaluation.TryAgain] with optional number
 * of remaining attempts, or [PassphraseEvaluation.TooManyAttempts].
 *
 * To dismiss the prompt programmatically, cancel the job the coroutine was launched in.
 *
 * @param reason a [Reason] describing why passphrase authentication is needed.
 * @param passphraseConstraints the [PassphraseConstraints] for the passphrase.
 * @param passphraseEvaluator an optional function to evaluate the passphrase and give the user feedback.
 * @return the passphrase entered by the user.
 * @throws IllegalStateException if [PromptModel] does not have [PassphrasePromptDialogModel] registered
 * @throws PromptDismissedException if user dismissed passphrase prompt dialog.
 * @throws PromptModelNotAvailableException if `coroutineContext` does not have [PromptModel].
 * @throws PromptUiNotAvailableException if the UI layer hasn't bound any UI for [PromptModel].
 */
@Throws(
    CancellationException::class,
    IllegalStateException::class,
    PromptDismissedException::class,
    PromptModelNotAvailableException::class,
    PromptUiNotAvailableException::class
)
suspend fun PromptModel.requestPassphrase(
    reason: Reason,
    passphraseConstraints: PassphraseConstraints,
    passphraseEvaluator: (suspend (enteredPassphrase: String) -> PassphraseEvaluation)?
): String {
    return getDialogModel(PassphrasePromptDialogModel.DialogType).displayPrompt(
        PassphraseRequest(
            reason,
            passphraseConstraints,
            passphraseEvaluator
        )
    )
}

/**
 * Shows a consent prompt to the user for presentment of credentials.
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
 * @return a [PresentmentSelection] object conveying which credentials the user selected, if multiple
 *   options are available.
 * @throws IllegalStateException if [PromptModel] does not have [ConsentPromptDialogModel] registered.
 * @throws PromptDismissedException if the user dismissed the prompt.
 * @throws PromptModelNotAvailableException if `coroutineContext` does not have [PromptModel].
 * @throws PromptUiNotAvailableException if the UI layer hasn't bound any UI for [PromptModel].
 * @throws TransactionDataRendererNotAvailableException if [presentmentData] holds transaction data and
 *   [transactionDataRendererRepository] has no renderer for its type, or none was passed. The prompt is not
 *   shown. A renderer made for another UI toolkit than the one bound is refused the same way by that UI.
 */
@Throws(
    CancellationException::class,
    IllegalStateException::class,
    PromptDismissedException::class,
    PromptModelNotAvailableException::class,
    PromptUiNotAvailableException::class,
    TransactionDataRendererNotAvailableException::class
)
suspend fun PromptModel.requestConsent(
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
): PresentmentSelection {
    // Before anything is shown: a type whose data the person must see is never approved blind.
    // Which toolkit a renderer is made for is not known here: the UI layer checks that again.
    checkMissingTransactionDataRenderer(presentmentData.allTransactionData, transactionDataRendererRepository) { true }
        ?.let { throw TransactionDataRendererNotAvailableException(it) }
    return getDialogModel(ConsentPromptDialogModel.DialogType).displayPrompt(
        parameters = ConsentPromptDialogModel.ConsentPromptRequest(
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
    )
}

/**
 * Prompts user to verify their identity by matching their face against a reference portrait using [matcher].
 *
 * @param matcher the [FaceMatcher] to use for face verification.
 * @param referencePortrait the reference portrait image bytes.
 * @param reason the [Reason] describing why face matching is being requested. Defaults to [FaceMatchingReason].
 * @param requireConfirmation set to `true` to require explicit user confirmation after matching succeeds.
 * @return `true` if face match succeeded, `false` if dismissed, failed, or cancelled.
 * @throws IllegalStateException if [PromptModel] does not have [FaceMatcherPromptDialogModel] registered.
 * @throws PromptModelNotAvailableException if `coroutineContext` does not have [PromptModel].
 * @throws PromptUiNotAvailableException if the UI layer hasn't bound any UI for [PromptModel].
 */
@Throws(
    CancellationException::class,
    IllegalStateException::class,
    PromptModelNotAvailableException::class,
    PromptUiNotAvailableException::class
)
suspend fun PromptModel.showFaceMatcherPrompt(
    matcher: FaceMatcher,
    referencePortrait: ByteString,
    reason: Reason = FaceMatchingReason,
    requireConfirmation: Boolean = false
): Boolean {
    val dialogModel = getFaceMatcherDialogModel()
    val faceMatcherSession = matcher.createSession(referencePortrait)
    return try {
        dialogModel.displayPrompt(
            FaceMatcherPromptDialogModel.FaceMatcherRequest(
                faceMatcherSession = faceMatcherSession,
                reason = reason,
                requireConfirmation = requireConfirmation,
                usesCustomUserInterface = matcher.usesCustomUserInterface
            )
        )
    } catch (e: PromptDismissedException) {
        false
    } finally {
        faceMatcherSession.cancel()
    }
}

/**
 * Prompts user to verify liveness and capture portrait photos for the specified [poses] using [matcher].
 *
 * @param matcher the [FaceMatcher] to use for liveness verification and portrait capture.
 * @param poses ordered list of [FacePose]s to capture during the session. Defaults to `[FacePose.FRONT]`.
 * @param reason the [Reason] describing why face liveness verification is being requested. Defaults to [FaceLivenessReason].
 * @param requireConfirmation set to `true` to require explicit user confirmation after liveness verification succeeds.
 * @return a map of captured portrait image bytes keyed by [FacePose] if liveness verification succeeded,
 *   or `null` if dismissed, failed, or cancelled.
 * @throws IllegalArgumentException if [poses] is empty.
 * @throws IllegalStateException if [PromptModel] does not have [FaceMatcherLivenessPromptDialogModel] registered.
 * @throws UnsupportedOperationException if [matcher] does not support liveness detection.
 * @throws PromptModelNotAvailableException if `coroutineContext` does not have [PromptModel].
 * @throws PromptUiNotAvailableException if the UI layer hasn't bound any UI for [PromptModel].
 */
@Throws(
    CancellationException::class,
    IllegalArgumentException::class,
    IllegalStateException::class,
    UnsupportedOperationException::class,
    PromptModelNotAvailableException::class,
    PromptUiNotAvailableException::class
)
suspend fun PromptModel.showFaceMatcherLivenessPrompt(
    matcher: FaceMatcher,
    poses: List<FacePose> = listOf(FacePose.FRONT),
    reason: Reason = FaceLivenessReason,
    requireConfirmation: Boolean = false
): Map<FacePose, ByteString>? {
    val dialogModel = getFaceMatcherLivenessDialogModel()
    val faceMatcherLivenessSession = matcher.createLivenessSession(poses)
    return try {
        dialogModel.displayPrompt(
            FaceMatcherLivenessPromptDialogModel.FaceMatcherLivenessRequest(
                faceMatcherLivenessSession = faceMatcherLivenessSession,
                reason = reason,
                requireConfirmation = requireConfirmation,
                usesCustomUserInterface = matcher.usesCustomUserInterface
            )
        )
    } catch (e: PromptDismissedException) {
        null
    } finally {
        faceMatcherLivenessSession.cancel()
    }
}
