@file:OptIn(kotlin.time.ExperimentalTime::class)

package org.multipaz.tools.frontend.wallet

import emotion.react.css
import kotlinx.browser.window
import kotlinx.coroutines.CompletableDeferred
import kotlinx.io.bytestring.isEmpty
import org.multipaz.cbor.Bstr
import org.multipaz.claim.Claim
import org.multipaz.claim.JsonClaim
import org.multipaz.claim.MdocClaim
import org.multipaz.credential.Credential
import org.multipaz.document.Document
import org.multipaz.documenttype.DocumentAttributeType
import org.multipaz.documenttype.TransactionUserInput
import org.multipaz.documenttype.knowntypes.PaymentTransaction
import org.multipaz.mdoc.credential.KeyBoundMdocCredential
import org.multipaz.mdoc.credential.MdocCredential
import org.multipaz.presentment.PresentmentCredentialMatch
import org.multipaz.presentment.PresentmentData
import org.multipaz.presentment.PresentmentSelection
import org.multipaz.presentment.PresentmentUseCase
import org.multipaz.presentment.TransactionData
import org.multipaz.request.OpenID4VPRequesterIdentity
import org.multipaz.request.Requester
import org.multipaz.request.TrustedRequesterIdentity
import org.multipaz.sdjwt.credential.KeyBoundSdJwtVcCredential
import org.multipaz.sdjwt.credential.SdJwtVcCredential
import org.multipaz.tools.frontend.COMPACT_PHONE_BREAKPOINT_PX
import org.multipaz.tools.frontend.maxHeightDvh
import org.multipaz.tools.frontend.onMaxWidth
import org.multipaz.tools.frontend.verifier.VerifierColors
import org.multipaz.util.fromBase64Url
import org.multipaz.util.toBase64
import org.multipaz.utopia.knowntypes.PingTransaction
import org.multipaz.utopia.knowntypes.TextAcceptanceTransaction
import kotlinx.serialization.json.JsonPrimitive
import react.FC
import react.Props
import react.dom.html.ReactHTML.button
import react.dom.html.ReactHTML.div
import react.dom.html.ReactHTML.h3
import react.dom.html.ReactHTML.img
import react.dom.html.ReactHTML.input
import react.dom.html.ReactHTML.label
import react.dom.html.ReactHTML.pre
import react.dom.html.ReactHTML.span
import react.useEffect
import react.useEffectWithCleanup
import react.useState
import web.cssom.AlignItems
import web.cssom.Auto
import web.cssom.Border
import web.cssom.Color
import web.cssom.Cursor
import web.cssom.Display
import web.cssom.FlexDirection
import web.cssom.FlexWrap
import web.cssom.FontFamily
import web.cssom.FontWeight
import web.cssom.JustifyContent
import web.cssom.LineStyle
import web.cssom.Overflow
import web.cssom.Padding
import web.cssom.Position
import web.cssom.WhiteSpace
import web.cssom.WordBreak
import web.cssom.integer
import web.cssom.number
import web.cssom.pct
import web.cssom.px
import web.cssom.vh
import web.html.InputType

/**
 * Active consent prompt awaiting user approval or cancellation inside [WalletConsentModal].
 */
data class PendingWalletConsentRequest(
    val requester: Requester,
    val trustedRequesterIdentity: TrustedRequesterIdentity?,
    val presentmentData: PresentmentData,
    val preselectedDocuments: List<Document>,
    val onDocumentsInFocus: (documents: List<Document>) -> Unit,
    val isPlaintextRelayedDirectPost: Boolean = false,
    val deferred: CompletableDeferred<PresentmentSelection?>,
)

external interface WalletConsentModalProps : Props {
    var pendingRequest: PendingWalletConsentRequest?
    var onCloseComplete: () -> Unit
}

/**
 * Native React consent dialog for reviewing requester identity, disclosed claims,
 * and interactive transaction data before releasing a credential response.
 */
val WalletConsentModal = FC<WalletConsentModalProps> { props ->
    val pending = props.pendingRequest
    var selections by useState<List<List<Int>>>(emptyList())
    var txInputs by useState<Map<PresentmentCredentialMatch, Map<String, TransactionUserInput>>>(emptyMap())
    var showCertPem by useState(false)
    var submitting by useState(false)

    useEffect(pending) {
        if (pending != null) {
            selections = pending.presentmentData.defaultSelections(pending.preselectedDocuments)
            txInputs = emptyMap()
            showCertPem = false
            submitting = false
        } else {
            selections = emptyList()
            txInputs = emptyMap()
        }
    }

    useEffect(pending, selections) {
        if (pending != null && selections.size == pending.presentmentData.useCases.size) {
            val focusedDocs = collectSelectedMatches(pending.presentmentData, selections)
                .map { it.credential.document }
                .distinct()
            pending.onDocumentsInFocus(focusedDocs)
        }
    }

    useEffectWithCleanup(pending) {
        if (pending == null) {
            return@useEffectWithCleanup
        }
        val onKeyDown: (org.w3c.dom.events.Event) -> Unit = { event ->
            val key = event.asDynamic().key as? String
            if (key == "Escape") {
                pending.deferred.complete(null)
                props.onCloseComplete()
            }
        }
        window.addEventListener("keydown", onKeyDown)
        onCleanup {
            window.removeEventListener("keydown", onKeyDown)
        }
    }

    if (pending == null) {
        return@FC
    }

    fun cancelPrompt() {
        pending.deferred.complete(null)
        props.onCloseComplete()
    }

    val selectedMatches = if (selections.size == pending.presentmentData.useCases.size) {
        collectSelectedMatches(pending.presentmentData, selections)
    } else {
        emptyList()
    }

    val useCasesSatisfied = selections.size == pending.presentmentData.useCases.size &&
        pending.presentmentData.useCases.indices.all { idx ->
            selections[idx].isNotEmpty() || pending.presentmentData.useCases[idx].optional
        } &&
        (pending.presentmentData.useCases.isEmpty() || selections.any { it.isNotEmpty() })

    val allTransactionsAccepted = selectedMatches.all { match ->
        match.transactionData.all { txData ->
            !txData.type.requiresUserAcceptance ||
                txData.type.isUserInputAccepted(txInputs[match]?.get(txData.type.identifier))
        }
    }

    val canApprove = !submitting && useCasesSatisfied && allTransactionsAccepted

    div {
        css {
            position = Position.fixed
            top = 0.px
            left = 0.px
            right = 0.px
            bottom = 0.px
            backgroundColor = Color("rgba(2, 6, 23, 0.82)")
            zIndex = integer(2100)
            display = Display.flex
            alignItems = AlignItems.center
            justifyContent = JustifyContent.center
            padding = 16.px
            onMaxWidth(COMPACT_PHONE_BREAKPOINT_PX) {
                padding = 8.px
            }
        }
        onClick = { cancelPrompt() }

        div {
            css {
                width = 100.pct
                maxWidth = 720.px
                maxHeightDvh(92)
                overflowY = Auto.auto
                background = Color(VerifierColors.SLATE_900)
                border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                borderRadius = 14.px
                padding = 20.px
                display = Display.flex
                flexDirection = FlexDirection.column
                gap = 16.px
                color = Color(VerifierColors.SLATE_100)
                onMaxWidth(COMPACT_PHONE_BREAKPOINT_PX) {
                    padding = 14.px
                }
            }
            onClick = { event -> event.stopPropagation() }

            // Header
            div {
                css {
                    display = Display.flex
                    justifyContent = JustifyContent.spaceBetween
                    alignItems = AlignItems.center
                    gap = 12.px
                }
                h3 {
                    css { margin = 0.px; fontSize = 18.px; color = Color("#ffffff") }
                    +"Approve Credential Share?"
                }
                button {
                    css {
                        padding = Padding(6.px, 10.px)
                        borderRadius = 6.px
                        border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                        background = Color(VerifierColors.SLATE_800)
                        color = Color(VerifierColors.SLATE_300)
                        fontSize = 12.px
                        cursor = Cursor.pointer
                    }
                    onClick = { cancelPrompt() }
                    +"✕ Cancel"
                }
            }

            // Requester identity card
            renderRequesterIdentitySection(
                requester = pending.requester,
                trustedRequesterIdentity = pending.trustedRequesterIdentity,
                showCertPem = showCertPem,
                onToggleCertPem = { showCertPem = !showCertPem },
            )

            // Plaintext direct_post relay notice
            if (pending.isPlaintextRelayedDirectPost) {
                div {
                    css {
                        background = Color("#451a03")
                        border = Border(1.px, LineStyle.solid, Color(VerifierColors.AMBER_500))
                        borderRadius = 8.px
                        padding = 10.px
                        fontSize = 12.px
                        color = Color("#fde68a")
                    }
                    +(
                        "Plaintext direct_post notice: this verifier uses response_mode=direct_post " +
                            "without response encryption (.jwt). When contacting a cross-origin verifier via " +
                            "the HTTP relay, the server can observe the relayed vp_token response."
                        )
                }
            }

            // Use-cases & solution picker + disclosed claims + transaction data
            pending.presentmentData.useCases.forEachIndexed { useCaseIdx, useCase ->
                val selectedIndices = selections.getOrElse(useCaseIdx) { emptyList() }
                div {
                    key = "usecase-$useCaseIdx"
                    css {
                        background = Color(VerifierColors.SLATE_950)
                        border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_800))
                        borderRadius = 10.px
                        padding = 14.px
                        display = Display.flex
                        flexDirection = FlexDirection.column
                        gap = 12.px
                    }

                    div {
                        css {
                            display = Display.flex
                            justifyContent = JustifyContent.spaceBetween
                            alignItems = AlignItems.center
                            flexWrap = FlexWrap.wrap
                            gap = 8.px
                        }
                        span {
                            css { fontSize = 13.px; fontWeight = FontWeight.bold; color = Color(VerifierColors.SLATE_100) }
                            val label = if (pending.presentmentData.useCases.size == 1) {
                                "Requested Credentials"
                            } else {
                                "Request Group #${useCaseIdx + 1}"
                            }
                            +label
                        }
                        if (useCase.optional) {
                            button {
                                css {
                                    padding = Padding(4.px, 10.px)
                                    borderRadius = 6.px
                                    border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                                    background = Color(
                                        if (selectedIndices.isEmpty()) VerifierColors.BLUE_600 else VerifierColors.SLATE_800
                                    )
                                    color = Color("#ffffff")
                                    fontSize = 11.px
                                    cursor = Cursor.pointer
                                }
                                onClick = {
                                    val next = selections.toMutableList()
                                    next[useCaseIdx] = if (selectedIndices.isEmpty()) listOf(0) else emptyList()
                                    selections = next
                                }
                                +if (selectedIndices.isEmpty()) "Skipped (Optional)" else "Skip Optional Group"
                            }
                        }
                    }

                    if (useCase.solutions.size > 1) {
                        div {
                            css { display = Display.flex; flexDirection = FlexDirection.column; gap = 6.px }
                            span {
                                css { fontSize = 12.px; color = Color(VerifierColors.SLATE_400) }
                                +if (useCase.allowMultiple) {
                                    "Select one or more matching credential sets:"
                                } else {
                                    "Select which matching credential set to present:"
                                }
                            }
                            useCase.solutions.forEachIndexed { solIdx, solution ->
                                val checked = solIdx in selectedIndices
                                val summary = solution.matches.joinToString(" + ") { m ->
                                    "${docDisplayName(m.credential.document)} (${credentialFormatBadge(m.credential)})"
                                }
                                label {
                                    key = "sol-$useCaseIdx-$solIdx"
                                    css {
                                        display = Display.flex
                                        alignItems = AlignItems.center
                                        gap = 8.px
                                        padding = Padding(6.px, 10.px)
                                        borderRadius = 6.px
                                        border = Border(
                                            1.px,
                                            LineStyle.solid,
                                            Color(if (checked) VerifierColors.BLUE_500 else VerifierColors.SLATE_700),
                                        )
                                        background = Color(
                                            if (checked) "#172554" else VerifierColors.SLATE_900
                                        )
                                        fontSize = 12.px
                                        cursor = Cursor.pointer
                                    }
                                    input {
                                        type = (if (useCase.allowMultiple) "checkbox" else "radio").unsafeCast<InputType>()
                                        name = "wallet-solution-$useCaseIdx"
                                        this.checked = checked
                                        onChange = {
                                            val next = selections.toMutableList()
                                            next[useCaseIdx] = if (useCase.allowMultiple) {
                                                toggleMultiSelection(useCase, selectedIndices, solIdx)
                                            } else {
                                                listOf(solIdx)
                                            }
                                            selections = next
                                        }
                                    }
                                    +summary
                                }
                            }
                        }
                    }

                    // Render matches for currently selected solutions in this use-case
                    selectedIndices.forEach { solIdx ->
                        val solution = useCase.solutions.getOrNull(solIdx) ?: return@forEach
                        solution.matches.forEachIndexed { matchIdx, match ->
                            val doc = match.credential.document
                            div {
                                key = "match-$useCaseIdx-$solIdx-$matchIdx"
                                css {
                                    background = Color(VerifierColors.SLATE_900)
                                    border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                                    borderRadius = 8.px
                                    padding = 12.px
                                    display = Display.flex
                                    flexDirection = FlexDirection.column
                                    gap = 10.px
                                }

                                div {
                                    css {
                                        display = Display.flex
                                        justifyContent = JustifyContent.spaceBetween
                                        alignItems = AlignItems.center
                                        flexWrap = FlexWrap.wrap
                                        gap = 8.px
                                    }
                                    div {
                                        css { display = Display.flex; flexDirection = FlexDirection.column; gap = 2.px }
                                        span {
                                            css { fontSize = 14.px; fontWeight = FontWeight.bold; color = Color("#ffffff") }
                                            +docDisplayName(doc)
                                        }
                                        val typeLabel = doc.typeDisplayName
                                        if (!typeLabel.isNullOrBlank()) {
                                            span {
                                                css { fontSize = 11.px; color = Color(VerifierColors.SLATE_400) }
                                                +typeLabel
                                            }
                                        }
                                    }
                                    div {
                                        css { display = Display.flex; gap = 6.px; flexWrap = FlexWrap.wrap }
                                        consentBadge(
                                            text = credentialFormatBadge(match.credential),
                                            bg = "#1e293b",
                                            fg = VerifierColors.SKY_400,
                                        )
                                        consentBadge(
                                            text = if (isCredentialKeyBound(match.credential)) "Key-Bound" else "Keyless",
                                            bg = "#064e3b",
                                            fg = VerifierColors.EMERALD_400,
                                        )
                                    }
                                }

                                val retainedClaims = match.retainedDisclosedClaims
                                val nonRetainedClaims = match.nonRetainedDisclosedClaims
                                div {
                                    css { display = Display.flex; flexDirection = FlexDirection.column; gap = 6.px }
                                    span {
                                        css { fontSize = 11.px; fontWeight = FontWeight.bold; color = Color(VerifierColors.SLATE_400) }
                                        +"Claims Released on the Wire (${match.disclosedClaims.size})"
                                    }
                                    if (retainedClaims.isNotEmpty()) {
                                        renderDisclosedClaimList(
                                            label = "Shared & May Be Retained by Verifier",
                                            claims = retainedClaims,
                                            isRetained = true,
                                        )
                                    }
                                    if (nonRetainedClaims.isNotEmpty()) {
                                        renderDisclosedClaimList(
                                            label = "Shared for Verification Only (Not Retained)",
                                            claims = nonRetainedClaims,
                                            isRetained = false,
                                        )
                                    }
                                    if (match.additionalDisclosedClaims.isNotEmpty()) {
                                        span {
                                            css { fontSize = 11.px; color = Color(VerifierColors.AMBER_400) }
                                            +(
                                                "Note: includes ${match.additionalDisclosedClaims.size} additional " +
                                                    "sibling/plaintext claim(s) disclosed due to credential granularity."
                                                )
                                        }
                                    }
                                }

                                // Transaction Data items for this match
                                match.transactionData.forEachIndexed { txIdx, txData ->
                                    renderTransactionDataCard(
                                        txIdx = txIdx,
                                        txData = txData,
                                        currentInput = txInputs[match]?.get(txData.type.identifier),
                                        onUpdateInput = { newInput ->
                                            val updatedForMatch = txInputs[match].orEmpty().toMutableMap()
                                            if (newInput != null) {
                                                updatedForMatch[txData.type.identifier] = newInput
                                            } else {
                                                updatedForMatch.remove(txData.type.identifier)
                                            }
                                            txInputs = txInputs.toMutableMap().apply {
                                                put(match, updatedForMatch)
                                            }
                                        },
                                    )
                                }
                            }
                        }
                    }
                }
            }

            // Action footer
            div {
                css {
                    display = Display.flex
                    justifyContent = JustifyContent.spaceBetween
                    alignItems = AlignItems.center
                    flexWrap = FlexWrap.wrap
                    gap = 10.px
                    paddingTop = 4.px
                }
                span {
                    css { fontSize = 12.px; color = Color(VerifierColors.SLATE_400) }
                    +when {
                        !useCasesSatisfied -> "Select a matching credential set to continue."
                        !allTransactionsAccepted -> "Review and accept all required transaction statements to enable Approve."
                        else -> "Signed locally in your browser via SoftwareSecureArea."
                    }
                }
                div {
                    css { display = Display.flex; gap = 10.px }
                    button {
                        css {
                            padding = Padding(9.px, 16.px)
                            borderRadius = 8.px
                            border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                            background = Color(VerifierColors.SLATE_800)
                            color = Color(VerifierColors.SLATE_100)
                            fontSize = 13.px
                            fontWeight = FontWeight.bold
                            cursor = Cursor.pointer
                        }
                        onClick = { cancelPrompt() }
                        +"Deny / Cancel"
                    }
                    button {
                        disabled = !canApprove
                        css {
                            padding = Padding(9.px, 18.px)
                            borderRadius = 8.px
                            border = Border(
                                1.px,
                                LineStyle.solid,
                                Color(if (canApprove) VerifierColors.EMERALD_600 else VerifierColors.SLATE_700),
                            )
                            background = Color(
                                if (canApprove) VerifierColors.EMERALD_600 else VerifierColors.SLATE_800
                            )
                            color = Color(if (canApprove) "#ffffff" else VerifierColors.SLATE_400)
                            fontSize = 13.px
                            fontWeight = FontWeight.bold
                            cursor = if (canApprove) Cursor.pointer else Cursor.notAllowed
                        }
                        onClick = {
                            if (canApprove) {
                                submitting = true
                                val selection = pending.presentmentData.toPresentmentSelection(
                                    selections = selections,
                                    transactionUserInput = txInputs,
                                )
                                pending.deferred.complete(selection)
                                props.onCloseComplete()
                            }
                        }
                        +"Approve & Share"
                    }
                }
            }
        }
    }
}

private fun react.ChildrenBuilder.renderRequesterIdentitySection(
    requester: Requester,
    trustedRequesterIdentity: TrustedRequesterIdentity?,
    showCertPem: Boolean,
    onToggleCertPem: () -> Unit,
) {
    val displayedIdentity = trustedRequesterIdentity?.identity ?: requester.requesterIdentities.firstOrNull()
    val leafCert = displayedIdentity?.certChain?.certificates?.firstOrNull()

    div {
        css {
            background = Color(VerifierColors.SLATE_950)
            border = Border(
                1.px,
                LineStyle.solid,
                Color(if (trustedRequesterIdentity != null) VerifierColors.EMERALD_600 else VerifierColors.AMBER_500),
            )
            borderRadius = 10.px
            padding = 12.px
            display = Display.flex
            flexDirection = FlexDirection.column
            gap = 6.px
        }
        div {
            css { display = Display.flex; alignItems = AlignItems.center; flexWrap = FlexWrap.wrap; gap = 8.px }
            if (trustedRequesterIdentity != null) {
                val trustedName = trustedRequesterIdentity.trustMetadata.displayName
                    ?: leafCert?.subject?.name
                    ?: "Trusted Verifier"
                consentBadge(text = "Trusted Verifier: $trustedName", bg = "#064e3b", fg = VerifierColors.EMERALD_400)
                if (trustedRequesterIdentity.trustMetadata.testOnly) {
                    consentBadge(text = "TEST ONLY ROOT", bg = "#451a03", fg = VerifierColors.AMBER_400)
                }
            } else if (leafCert != null) {
                consentBadge(text = "Unverified Signed Verifier", bg = "#451a03", fg = VerifierColors.AMBER_400)
            } else {
                consentBadge(text = "Unsigned / Anonymous Verifier", bg = "#450a0a", fg = VerifierColors.RED_400)
            }
            requester.origin?.takeIf { it.isNotBlank() }?.let { origin ->
                consentBadge(text = "Origin: $origin", bg = "#1e293b", fg = VerifierColors.SKY_400)
            }
            requester.appId?.takeIf { it.isNotBlank() }?.let { appId ->
                consentBadge(text = "App ID: $appId", bg = "#1e293b", fg = VerifierColors.SKY_400)
            }
            if (displayedIdentity is OpenID4VPRequesterIdentity) {
                consentBadge(text = "client_id: ${displayedIdentity.clientId}", bg = "#1e293b", fg = VerifierColors.SLATE_300)
            }
        }

        if (leafCert != null) {
            span {
                css { fontSize = 12.px; color = Color(VerifierColors.SLATE_300); wordBreak = WordBreak.breakAll }
                +"Reader Certificate Subject: ${leafCert.subject.name}"
            }
            span {
                css { fontSize = 11.px; color = Color(VerifierColors.SLATE_400); wordBreak = WordBreak.breakAll }
                +"Issuer CA: ${leafCert.issuer.name}"
            }
            div {
                css { display = Display.flex; gap = 10.px; flexWrap = FlexWrap.wrap; marginTop = 2.px }
                button {
                    css {
                        padding = Padding(4.px, 8.px)
                        borderRadius = 6.px
                        border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                        background = Color(VerifierColors.SLATE_800)
                        color = Color(VerifierColors.SLATE_300)
                        fontSize = 11.px
                        cursor = Cursor.pointer
                    }
                    onClick = { onToggleCertPem() }
                    +if (showCertPem) "Hide Reader Cert PEM" else "Inspect Reader Cert PEM"
                }
            }
            if (showCertPem) {
                pre {
                    css {
                        margin = 0.px
                        padding = 8.px
                        borderRadius = 6.px
                        background = Color(VerifierColors.SLATE_900)
                        border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                        fontSize = 10.px
                        fontFamily = FontFamily.monospace
                        color = Color(VerifierColors.SLATE_300)
                        maxHeight = 140.px
                        overflowY = Auto.auto
                        whiteSpace = WhiteSpace.preWrap
                    }
                    +displayedIdentity.certChain.certificates.joinToString("\n") { it.toPem().trimEnd() }
                }
            }
        } else {
            span {
                css { fontSize = 12.px; color = Color(VerifierColors.SLATE_400) }
                +"No verifier certificate chain was attached to this request."
            }
        }
    }
}

private fun react.ChildrenBuilder.renderDisclosedClaimList(
    label: String,
    claims: List<Claim>,
    isRetained: Boolean,
) {
    div {
        css {
            background = Color(VerifierColors.SLATE_950)
            border = Border(
                1.px,
                LineStyle.solid,
                Color(if (isRetained) "#b45309" else VerifierColors.SLATE_800),
            )
            borderRadius = 8.px
            padding = 8.px
            display = Display.flex
            flexDirection = FlexDirection.column
            gap = 6.px
        }
        span {
            css {
                fontSize = 11.px
                fontWeight = FontWeight.bold
                color = Color(if (isRetained) VerifierColors.AMBER_400 else VerifierColors.EMERALD_400)
            }
            +label
        }
        claims.forEachIndexed { idx, claim ->
            val portraitUri = extractPortraitDataUri(claim)
            div {
                key = "claim-$isRetained-$idx"
                css {
                    display = Display.flex
                    justifyContent = JustifyContent.spaceBetween
                    alignItems = AlignItems.center
                    gap = 8.px
                    fontSize = 12.px
                    borderTop = if (idx == 0) null else Border(1.px, LineStyle.solid, Color("#1e293b"))
                    paddingTop = if (idx == 0) 0.px else 4.px
                }
                div {
                    css { display = Display.flex; flexDirection = FlexDirection.column; gap = 1.px }
                    span {
                        css { color = Color(VerifierColors.SLATE_300); fontWeight = FontWeight.bold }
                        +claim.displayName
                    }
                    span {
                        css { color = Color(VerifierColors.SLATE_400); fontSize = 10.px; fontFamily = FontFamily.monospace }
                        +claimTechnicalIdentifier(claim)
                    }
                }
                if (portraitUri != null) {
                    img {
                        src = portraitUri
                        alt = claim.displayName
                        css {
                            width = 40.px
                            height = 48.px
                            objectFit = "cover".unsafeCast<web.cssom.ObjectFit>()
                            borderRadius = 4.px
                            border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                        }
                    }
                } else {
                    span {
                        css {
                            color = Color("#ffffff")
                            fontFamily = FontFamily.monospace
                            fontSize = 12.px
                            wordBreak = WordBreak.breakAll
                        }
                        +safeRenderClaim(claim)
                    }
                }
            }
        }
    }
}

private fun react.ChildrenBuilder.renderTransactionDataCard(
    txIdx: Int,
    txData: TransactionData<*>,
    currentInput: TransactionUserInput?,
    onUpdateInput: (TransactionUserInput?) -> Unit,
) {
    div {
        key = "tx-$txIdx"
        css {
            background = Color("#1e1b4b")
            border = Border(1.px, LineStyle.solid, Color(VerifierColors.VIOLET_400))
            borderRadius = 8.px
            padding = 10.px
            display = Display.flex
            flexDirection = FlexDirection.column
            gap = 6.px
        }
        span {
            css { fontSize = 12.px; fontWeight = FontWeight.bold; color = Color("#ddd6fe") }
            +"Transaction Request: ${txData.type.displayName} (${txData.type.identifier})"
        }
        when (val payload = txData.payload) {
            is PaymentTransaction.Payload -> {
                div {
                    css { fontSize = 12.px; color = Color(VerifierColors.SLATE_100); display = Display.flex; flexDirection = FlexDirection.column; gap = 3.px }
                    span { +"Payee: ${payload.payee.name} (ID: ${payload.payee.id})" }
                    span { +"Amount: ${payload.amount} ${payload.currency}" }
                    span { +"Transaction ID: ${payload.transactionId}" }
                    payload.pisp?.let { pisp -> span { +"PISP: ${pisp.brandName} (${pisp.domainName})" } }
                    payload.executionDate?.let { d -> span { +"Execution Date: $d" } }
                }
            }
            is TextAcceptanceTransaction.Payload -> {
                val accepted = TextAcceptanceTransaction.isUserInputAccepted(currentInput)
                span {
                    css { fontSize = 12.px; fontWeight = FontWeight.bold; color = Color("#ffffff") }
                    +payload.summary
                }
                pre {
                    css {
                        margin = 0.px
                        padding = 8.px
                        borderRadius = 6.px
                        background = Color(VerifierColors.SLATE_950)
                        border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                        fontSize = 12.px
                        color = Color(VerifierColors.SLATE_100)
                        maxHeight = 160.px
                        overflowY = Auto.auto
                        whiteSpace = WhiteSpace.preWrap
                        wordBreak = WordBreak.breakWord
                    }
                    +payload.text
                }
                label {
                    css {
                        display = Display.flex
                        alignItems = AlignItems.center
                        gap = 8.px
                        fontSize = 12.px
                        fontWeight = FontWeight.bold
                        color = Color(if (accepted) VerifierColors.EMERALD_400 else VerifierColors.AMBER_400)
                        cursor = Cursor.pointer
                    }
                    input {
                        type = "checkbox".unsafeCast<InputType>()
                        checked = accepted
                        onChange = { event ->
                            val isChecked = event.target.checked
                            onUpdateInput(TextAcceptanceTransaction.UserInput(accepted = isChecked))
                        }
                    }
                    +"I have read and accept the exact text statement above (required)"
                }
            }
            is PingTransaction.Payload -> {
                div {
                    css { fontSize = 12.px; color = Color(VerifierColors.SLATE_100); display = Display.flex; flexDirection = FlexDirection.column; gap = 3.px }
                    payload.string?.let { s -> span { +"Ping text: $s" } }
                    payload.blob?.let { b -> span { +"Ping blob: ${b.size} bytes" } }
                }
            }
            else -> {
                span {
                    css { fontSize = 12.px; color = Color(VerifierColors.SLATE_300) }
                    +payload.toString()
                }
            }
        }
    }
}

private fun react.ChildrenBuilder.consentBadge(text: String, bg: String, fg: String) {
    span {
        css {
            background = Color(bg)
            color = Color(fg)
            border = Border(1.px, LineStyle.solid, Color(fg))
            borderRadius = 999.px
            padding = Padding(2.px, 8.px)
            fontSize = 10.px
            fontWeight = FontWeight.bold
        }
        +text
    }
}

private fun toggleMultiSelection(
    useCase: PresentmentUseCase,
    selectedIndices: List<Int>,
    solIdx: Int,
): List<Int> {
    if (solIdx in selectedIndices) {
        return selectedIndices - solIdx
    }
    val clicked = useCase.solutions.getOrNull(solIdx) ?: return selectedIndices
    val sameOptionExisting = selectedIndices.filter { prevIdx ->
        useCase.solutions.getOrNull(prevIdx)?.optionIndex == clicked.optionIndex
    }
    val candidate = (sameOptionExisting + solIdx).distinct()
    return try {
        PresentmentData(listOf(useCase.copy(optional = false))).toPresentmentSelection(listOf(candidate))
        candidate
    } catch (_: IllegalArgumentException) {
        listOf(solIdx)
    }
}

private fun collectSelectedMatches(
    presentmentData: PresentmentData,
    selections: List<List<Int>>,
): List<PresentmentCredentialMatch> = buildList {
    presentmentData.useCases.forEachIndexed { idx, useCase ->
        selections.getOrElse(idx) { emptyList() }.forEach { solIdx ->
            useCase.solutions.getOrNull(solIdx)?.matches?.let { addAll(it) }
        }
    }
}

internal fun docDisplayName(doc: Document): String =
    doc.displayName?.takeIf { it.isNotBlank() }
        ?: doc.typeDisplayName?.takeIf { it.isNotBlank() }
        ?: doc.identifier

internal fun credentialFormatBadge(credential: Credential): String = when (credential) {
    is MdocCredential -> "ISO mdoc (${credential.docType})"
    is SdJwtVcCredential -> "SD-JWT VC (${credential.vct})"
    else -> credential::class.simpleName ?: "Credential"
}

internal fun isCredentialKeyBound(credential: Credential): Boolean = when (credential) {
    is KeyBoundMdocCredential -> true
    is KeyBoundSdJwtVcCredential -> true
    else -> false
}

internal fun claimTechnicalIdentifier(claim: Claim): String = when (claim) {
    is MdocClaim -> "${claim.namespaceName} : ${claim.dataElementName}"
    is JsonClaim -> claim.claimPath.joinToString(".") { el ->
        (el as? JsonPrimitive)?.content ?: el.toString()
    }
}

internal fun safeRenderClaim(claim: Claim): String = try {
    claim.render()
} catch (_: Exception) {
    claim.displayName
}

internal fun extractPortraitDataUri(claim: Claim): String? {
    if (claim.attribute?.type != DocumentAttributeType.Picture) return null
    val bytes = try {
        when (claim) {
            is MdocClaim -> (claim.value as? Bstr)?.value
            is JsonClaim -> {
                val b64 = (claim.value as? JsonPrimitive)?.takeIf { it.isString }?.content
                b64?.takeIf { it.isNotEmpty() }?.fromBase64Url()
            }
        }
    } catch (_: Exception) {
        null
    } ?: return null
    if (bytes.isEmpty()) return null
    val isPng = bytes.size >= 4 &&
        bytes[0] == 0x89.toByte() &&
        bytes[1] == 0x50.toByte() &&
        bytes[2] == 0x4E.toByte() &&
        bytes[3] == 0x47.toByte()
    val mime = if (isPng) "image/png" else "image/jpeg"
    return "data:$mime;base64,${bytes.toBase64()}"
}
