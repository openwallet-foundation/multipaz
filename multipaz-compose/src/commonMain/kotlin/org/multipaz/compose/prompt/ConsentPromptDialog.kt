package org.multipaz.compose.prompt

import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.ui.unit.Dp
import coil3.ImageLoader
import kotlinx.coroutines.launch
import org.multipaz.compose.presentment.ConsentModalBottomSheet
import org.multipaz.compose.presentment.TransactionDataRendererCompose
import org.multipaz.presentment.PresentmentSelection
import org.multipaz.prompt.ConsentPromptDialogModel
import org.multipaz.prompt.PromptDialogModel
import org.multipaz.prompt.PromptDismissedException
import org.multipaz.prompt.TransactionDataRendererNotAvailableException
import org.multipaz.prompt.checkMissingTransactionDataRenderer

/**
 * Composable dialog that prompts the user for consent when presenting credentials.
 *
 * Driven by a [PromptDialogModel], this displays a [ConsentModalBottomSheet] while a consent
 * request is active and refuses requests whose transaction data has no usable
 * [TransactionDataRendererCompose] in the repository.
 *
 * @param model the dialog model managing the consent prompt request state and result channel.
 * @param imageLoader an [ImageLoader] to load images from the network, or `null`.
 * @param maxHeight the maximum height of the bottom sheet, or `null` if not restricted.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ConsentPromptDialog(
    model: PromptDialogModel<ConsentPromptDialogModel.ConsentPromptRequest, PresentmentSelection>,
    imageLoader: ImageLoader?,
    maxHeight: Dp?
) {
    val dialogState = model.dialogState.collectAsState(PromptDialogModel.NoDialogState())
    val coroutineScope = rememberCoroutineScope()
    val sheetState = rememberModalBottomSheetState(
        skipPartiallyExpanded = true,
    )
    val dialogStateValue = dialogState.value
    if (dialogStateValue is PromptDialogModel.DialogShownState) {
        val dialogParameters = dialogStateValue.parameters
        // A renderer made for another toolkit is no renderer here: the request is refused rather
        // than drawn without the data. `requestConsent` has already refused the cases where there
        // is no renderer at all.
        val missingRenderer = checkMissingTransactionDataRenderer(
            transactionData = dialogParameters.presentmentData.allTransactionData,
            repository = dialogParameters.transactionDataRendererRepository,
            isUsable = { it is TransactionDataRendererCompose },
        )
        if (missingRenderer != null) {
            LaunchedEffect(dialogStateValue) {
                dialogStateValue.resultChannel.close(TransactionDataRendererNotAvailableException(missingRenderer))
            }
            return
        }
        ConsentModalBottomSheet(
            sheetState = sheetState,
            requester = dialogParameters.requester,
            trustedRequesterIdentity = dialogParameters.trustedRequesterIdentity,
            presentmentData = dialogParameters.presentmentData,
            preselectedDocuments = dialogParameters.preselectedDocuments,
            imageLoader = imageLoader,
            maxHeight = maxHeight,
            transactionDataRendererRepository = dialogParameters.transactionDataRendererRepository,
            requesterHistory = dialogParameters.requesterHistory,
            classifyPurposesFn = dialogParameters.classifyPurposesFn,
            classifyRiskFn = dialogParameters.classifyRiskFn,
            classifySimpleConsentFn = dialogParameters.classifySimpleConsentFn,
            consentOptions = dialogParameters.consentOptions,
            onDocumentsInFocus = dialogParameters.onDocumentsInFocus,
            onConfirm = { credentialPresentmentSelection ->
                coroutineScope.launch {
                    dialogStateValue.resultChannel.send(credentialPresentmentSelection)
                }
            },
            onCancel = {
                coroutineScope.launch {
                    dialogStateValue.resultChannel.close(PromptDismissedException())
                }
            },
            onError = { e ->
                // `requestConsent` and the sheet above have already refused the types with no
                // renderer at all: this fires only if the repository's answer changed between
                // those checks and the one inside the sheet.
                coroutineScope.launch {
                    dialogStateValue.resultChannel.close(e)
                }
            },
        )
    }
}
