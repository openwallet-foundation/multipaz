package org.multipaz.prompt

import org.multipaz.presentment.PresentmentData
import org.multipaz.presentment.PresentmentSelection
import org.multipaz.request.Requester
import org.multipaz.request.TrustedRequesterIdentity

/**
 * A [ShowConsentPromptFn] for tests that drive a presentment whose request carries transaction
 * data: the test stands in for the person and approves, as a consent prompt that had drawn the
 * data with a renderer would.
 *
 * Unlike [promptModelSilentConsent] this does not refuse transaction data: what the person would
 * have been shown is the test's own business, and the compose test suite
 * (`ConsentRequiresRendererTest`) covers that refusal.
 */
val approvingSilentConsent: ShowConsentPromptFn =
    { _, _, presentmentData, preselectedDocuments, onDocumentsInFocus ->
        val selection: PresentmentSelection = presentmentData.select(preselectedDocuments)
        onDocumentsInFocus(selection.matches.map { it.credential.document })
        selection
    }

/**
 * The transaction types [approvingSilentConsent] stands in for, for `SimplePresentmentSource`'s
 * check: that prompt approves without drawing anything, so it declares every type showable — what
 * the person would have been shown is the test's own business.
 */
val approvingSilentConsentRenderers: TransactionDataRendererRepository =
    object : TransactionDataRendererRepository() {
        override fun getRenderer(identifier: String) = object : TransactionDataRenderer() {}
    }