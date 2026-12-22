@file:OptIn(kotlin.time.ExperimentalTime::class, kotlin.js.ExperimentalWasmJsInterop::class)

package org.multipaz.tools.frontend.issuer

import emotion.react.css
import kotlinx.browser.window
import kotlinx.coroutines.launch
import kotlinx.datetime.LocalDate
import kotlinx.datetime.TimeZone
import kotlinx.datetime.toLocalDateTime
import kotlinx.datetime.yearsUntil
import org.multipaz.tools.frontend.mainScope
import react.FC
import react.Props
import react.dom.html.ReactHTML.button
import react.dom.html.ReactHTML.div
import react.dom.html.ReactHTML.h1
import react.dom.html.ReactHTML.img
import react.dom.html.ReactHTML.label
import react.dom.html.ReactHTML.option
import react.dom.html.ReactHTML.p
import react.dom.html.ReactHTML.select
import react.dom.html.ReactHTML.span
import react.useEffect
import react.useRef
import react.useState
import web.cssom.AlignItems
import web.cssom.Border
import web.cssom.BoxShadow
import web.cssom.Color
import web.cssom.Cursor
import web.cssom.Display
import web.cssom.FlexDirection
import web.cssom.FlexWrap
import web.cssom.FontWeight
import web.cssom.JustifyContent
import web.cssom.LineStyle
import web.cssom.None
import web.cssom.ObjectFit
import web.cssom.Padding
import web.cssom.Position
import web.cssom.number
import web.cssom.pct
import web.cssom.px
import web.cssom.vh
import web.html.HTMLSelectElement
import web.url.URL
import kotlin.time.Clock

private fun computeAuthorizeAgeLabel(birthDateIso: String): String? = try {
    val dob = LocalDate.parse(birthDateIso)
    val today = Clock.System.now().toLocalDateTime(TimeZone.UTC).date
    "Age ${dob.yearsUntil(today)}"
} catch (_: IllegalArgumentException) {
    null
}

private fun fallbackLogoForConfig(configId: String): String = when (configId) {
    "mDL" -> "card-mdl.jpg"
    "photo_id" -> "card-photoid.jpg"
    "pid_mdoc" -> "card-pid.jpg"
    "pid_sd_jwt" -> "card-pid-sd-jwt.jpg"
    "mDoc-AgeVerification" -> "card-age-verification.jpg"
    "utopia_movie_ticket_mdoc" -> "card-movie-mdoc.jpg"
    "utopia_movie_ticket_sd_jwt" -> "card-movie-sd-jwt.jpg"
    "loyalty" -> "card-loyalty.jpg"
    "payment_sca_mdoc" -> "card-payment-mdoc.jpg"
    "payment_sca_sd_jwt" -> "card-payment-sd-jwt.jpg"
    else -> "card-mdl.jpg"
}

/**
 * Standalone mobile-first authorization sheet for `/issuer/authorize` (Authorization Code Flow).
 *
 * Rendered without the main `tools.multipaz.org` header, navigation dropdowns, or footer so it
 * feels native inside `ASWebAuthenticationSession` and Chrome Custom Tabs.
 */
val IssuerAuthorizeComponent: FC<Props> = FC {
    val requestUri = URL(window.location.href).searchParams.get("request_uri").orEmpty()

    var session by useState<AuthorizeSessionInfoDto?>(null)
    var issuerInfo by useState<IssuerInfoDto?>(null)
    var identities by useState<List<IdentitySummaryDto>>(emptyList())
    var selectedIdentityId by useState<String?>(null)
    var initialDraft by useState<CredentialClaimsDraft?>(null)
    var currentDraft by useState<CredentialClaimsDraft?>(null)
    var loading by useState(true)
    var draftLoading by useState(false)
    var submitting by useState(false)
    var errorMsg by useState<String?>(null)
    val draftRequestSeqRef = useRef(0)

    useEffect(Unit) {
        mainScope.launch {
            try {
                issuerInfo = IssuerApiClient.getIssuerInfo()
            } catch (_: Throwable) {
                // Fallback crypto catalog in CryptoOptionsComponent remains usable.
            }
        }
    }

    useEffect(requestUri) {
        if (requestUri.isBlank()) {
            errorMsg = "Missing request_uri parameter."
            loading = false
            return@useEffect
        }
        mainScope.launch {
            try {
                loading = true
                errorMsg = null
                val s = IssuerApiClient.getAuthorizeSession(requestUri)
                session = s
                if (s.requiresIdentity) {
                    val ids = IssuerApiClient.getIdentities()
                    identities = ids
                    selectedIdentityId = ids.firstOrNull()?.id
                }
            } catch (e: Throwable) {
                errorMsg = e.message ?: "Authorization session not found or expired."
            } finally {
                loading = false
            }
        }
    }

    val activeSession = session
    val needsIdentity = activeSession?.requiresIdentity ?: true
    val activeIdentity = if (needsIdentity) {
        identities.firstOrNull { it.id == selectedIdentityId } ?: identities.firstOrNull()
    } else {
        null
    }
    val matchedDraft = if (activeSession != null && (!needsIdentity || activeIdentity != null)) {
        currentDraft?.takeIf {
            it.configurationId == activeSession.configurationId && (!needsIdentity || it.identityId == activeIdentity?.id)
        }
    } else {
        null
    }

    useEffect(activeSession?.configurationId, activeIdentity?.id, needsIdentity) {
        val s = activeSession
        val id = activeIdentity
        val seq = (draftRequestSeqRef.current ?: 0) + 1
        draftRequestSeqRef.current = seq
        if (s == null || (needsIdentity && id == null)) {
            draftLoading = false
            return@useEffect
        }
        initialDraft = null
        currentDraft = null
        draftLoading = true
        mainScope.launch {
            try {
                val d = IssuerApiClient.getDraft(
                    configurationId = s.configurationId,
                    identityId = if (needsIdentity) id?.id else null,
                    proofProfileSlug = s.proofProfileSlug,
                )
                if (draftRequestSeqRef.current == seq) {
                    initialDraft = d
                    currentDraft = d
                }
            } catch (e: Throwable) {
                if (draftRequestSeqRef.current == seq) {
                    errorMsg = e.message ?: "Failed to load credential data elements."
                }
            } finally {
                if (draftRequestSeqRef.current == seq) {
                    draftLoading = false
                }
            }
        }
    }

    fun submitDecision(approved: Boolean) {
        val s = activeSession ?: return
        if (approved && ((needsIdentity && activeIdentity == null) || draftLoading)) return
        submitting = true
        errorMsg = null
        mainScope.launch {
            try {
                val resp = IssuerApiClient.submitAuthorizeDecision(
                    AuthorizeDecisionRequestDto(
                        requestUri = s.requestUri,
                        approved = approved,
                        identityId = if (approved && needsIdentity) activeIdentity?.id else null,
                        draft = if (approved) matchedDraft else null,
                    )
                )
                window.location.assign(resp.redirectUrl)
            } catch (e: Throwable) {
                errorMsg = e.message ?: "Failed to complete authorization."
                submitting = false
            }
        }
    }

    div {
        css {
            minHeight = 100.vh
            background = Color("#0f172a")
            color = Color("#f1f5f9")
            display = Display.flex
            flexDirection = FlexDirection.column
            alignItems = AlignItems.center
            padding = Padding(20.px, 14.px, 120.px, 14.px)
        }

        div {
            css {
                width = 100.pct
                maxWidth = 540.px
                display = Display.flex
                flexDirection = FlexDirection.column
                gap = 14.px
            }

            div {
                h1 {
                    css { margin = 0.px; fontSize = 22.px; fontWeight = FontWeight.bold; color = Color("#f1f5f9") }
                    +"Multipaz Tools Issuer"
                }
                p {
                    css { margin = web.cssom.Margin(2.px, 0.px, 0.px, 0.px); fontSize = 13.px; color = Color("#94a3b8") }
                    +"Authorize Credential Issuance"
                }
            }

            if (loading) {
                div {
                    css { color = Color("#94a3b8"); padding = 20.px }
                    +"Loading authorization request…"
                }
            } else if (errorMsg != null && activeSession == null) {
                div {
                    css {
                        background = Color("rgba(220, 38, 38, 0.15)")
                        border = Border(1.px, LineStyle.solid, Color("#dc2626"))
                        borderRadius = 12.px
                        padding = 16.px
                        color = Color("#fca5a5")
                        fontSize = 14.px
                    }
                    +errorMsg!!
                }
            } else if (activeSession != null) {
                // Request summary card
                div {
                    css {
                        background = Color("#1e293b")
                        border = Border(1.px, LineStyle.solid, Color("#334155"))
                        borderRadius = 12.px
                        padding = 14.px
                        display = Display.flex
                        justifyContent = JustifyContent.spaceBetween
                        alignItems = AlignItems.center
                        flexWrap = FlexWrap.wrap
                        gap = 8.px
                    }
                    div {
                        css { display = Display.flex; flexDirection = FlexDirection.column; gap = 2.px }
                        span {
                            css { fontSize = 15.px; fontWeight = FontWeight.bold; color = Color("#f1f5f9") }
                            +"${activeSession.credentialName} (${activeSession.configurationId})"
                        }
                        span {
                            css { fontSize = 12.px; color = Color("#94a3b8") }
                            +"Redirecting to: ${activeSession.redirectHost}"
                        }
                        span {
                            css { fontSize = 11.px; color = Color("#93c5fd") }
                            +formatProofPolicySummary(activeSession.proofPolicy)
                            if (!activeSession.proofProfileSlug.isNullOrBlank()) {
                                +" · /p/${activeSession.proofProfileSlug}"
                            }
                        }
                    }
                    if (activeSession.walletName.isNotBlank()) {
                        span {
                            css {
                                fontSize = 11.px
                                fontWeight = FontWeight.bold
                                padding = Padding(3.px, 9.px)
                                borderRadius = 999.px
                                background = Color("#064e3b")
                                color = Color("#34d399")
                                border = Border(1.px, LineStyle.solid, Color("#059669"))
                            }
                            +"Wallet: ${activeSession.walletName}"
                        }
                    }
                }

                // Live personalized card art preview
                CardArtPreviewComponent {
                    configurationId = activeSession.configurationId
                    identityId = if (needsIdentity) activeIdentity?.id else null
                    requiresIdentity = needsIdentity
                    draft = matchedDraft
                    isDraftLoading = draftLoading
                    fallbackImageUrl = "/issuer/assets/${fallbackLogoForConfig(activeSession.configurationId)}"
                    fallbackTitle = activeSession.credentialName
                    compact = true
                }

                // Identity picker (hidden for identity-less credential types)
                if (needsIdentity) {
                    div {
                        css { display = Display.flex; flexDirection = FlexDirection.column; gap = 6.px }
                        label {
                            css { fontSize = 13.px; fontWeight = FontWeight.bold; color = Color("#cbd5e1") }
                            +"Select Identity"
                        }
                        div {
                            css { display = Display.flex; alignItems = AlignItems.center; gap = 10.px }
                            if (activeIdentity?.portraitUrl != null) {
                                img {
                                    src = activeIdentity.portraitUrl
                                    alt = activeIdentity.displayName
                                    css {
                                        width = 40.px
                                        height = 40.px
                                        borderRadius = 999.px
                                        objectFit = ObjectFit.cover
                                        border = Border(1.px, LineStyle.solid, Color("#475569"))
                                    }
                                }
                            }
                            select {
                                value = activeIdentity?.id.orEmpty()
                                css {
                                    flexGrow = number(1.0)
                                    background = Color("#1e293b")
                                    color = Color("#f1f5f9")
                                    border = Border(1.px, LineStyle.solid, Color("#475569"))
                                    borderRadius = 10.px
                                    padding = Padding(10.px, 12.px)
                                    fontSize = 14.px
                                }
                                onChange = { e ->
                                    selectedIdentityId = e.target.unsafeCast<HTMLSelectElement>().value
                                }
                                identities.forEach { person ->
                                    val age = computeAuthorizeAgeLabel(person.birthDate)
                                    val jp2 = if (person.portraitMediaType.contains("jp2")) " · JP2" else ""
                                    option {
                                        key = person.id
                                        value = person.id
                                        +"${person.displayName} (${age ?: person.birthDate}$jp2)"
                                    }
                                }
                            }
                        }
                    }
                }

                // Shared Data Element Customizer
                DataElementCustomizerComponent {
                    draft = matchedDraft
                    baselineDraft = initialDraft?.takeIf {
                        it.configurationId == activeSession.configurationId && (!needsIdentity || it.identityId == activeIdentity?.id)
                    }
                    onDraftChanged = { currentDraft = it }
                    compact = true
                }

                // MSO Key Authorizations section
                KeyAuthorizationsComponent {
                    draft = matchedDraft
                    baselineDraft = initialDraft?.takeIf {
                        it.configurationId == activeSession.configurationId && (!needsIdentity || it.identityId == activeIdentity?.id)
                    }
                    knownTransactions = issuerInfo?.knownMdocTransactions
                    onDraftChanged = { currentDraft = it }
                    compact = true
                }

                // Separate Cryptographic Options section
                CryptoOptionsComponent {
                    draft = matchedDraft
                    iacaRoots = issuerInfo?.iacaRoots
                    signingAlgorithms = issuerInfo?.supportedIssuerSigningAlgorithms
                    digestAlgorithms = issuerInfo?.supportedDigestAlgorithms
                    onDraftChanged = { currentDraft = it }
                    compact = true
                }

                // Separate Revocation Options section
                RevocationOptionsComponent {
                    draft = matchedDraft
                    onDraftChanged = { currentDraft = it }
                    compact = true
                }

                if (errorMsg != null) {
                    div {
                        css {
                            background = Color("rgba(220, 38, 38, 0.15)")
                            border = Border(1.px, LineStyle.solid, Color("#dc2626"))
                            borderRadius = 8.px
                            padding = Padding(10.px, 12.px)
                            fontSize = 13.px
                            color = Color("#fca5a5")
                        }
                        +errorMsg!!
                    }
                }
            }
        }

        // Sticky bottom action bar
        if (activeSession != null) {
            div {
                css {
                    position = Position.fixed
                    bottom = 0.px
                    left = 0.px
                    right = 0.px
                    background = Color("#0f172a")
                    borderTop = Border(1.px, LineStyle.solid, Color("#334155"))
                    padding = Padding(12.px, 14.px)
                    display = Display.flex
                    justifyContent = JustifyContent.center
                    boxShadow = BoxShadow(0.px, (-6).px, 20.px, Color("rgba(0, 0, 0, 0.45)"))
                }
                div {
                    css {
                        width = 100.pct
                        maxWidth = 540.px
                        display = Display.flex
                        flexDirection = FlexDirection.column
                        gap = 8.px
                    }
                    button {
                        disabled = submitting || draftLoading || (needsIdentity && activeIdentity == null)
                        css {
                            width = 100.pct
                            padding = Padding(12.px, 16.px)
                            borderRadius = 10.px
                            border = None.none
                            background = Color(if (submitting || draftLoading) "#334155" else "#2563eb")
                            color = Color("#ffffff")
                            fontSize = 15.px
                            fontWeight = FontWeight.bold
                            cursor = if (submitting || draftLoading) Cursor.notAllowed else Cursor.pointer
                        }
                        onClick = { submitDecision(approved = true) }
                        +(if (submitting) "Authorizing…" else "Authorize & Continue")
                    }
                    button {
                        disabled = submitting
                        css {
                            width = 100.pct
                            padding = Padding(10.px, 16.px)
                            borderRadius = 10.px
                            border = Border(1.px, LineStyle.solid, Color("#475569"))
                            background = Color("transparent")
                            color = Color("#e2e8f0")
                            fontSize = 14.px
                            fontWeight = FontWeight.bold
                            cursor = if (submitting) Cursor.notAllowed else Cursor.pointer
                        }
                        onClick = { submitDecision(approved = false) }
                        +"Deny / Cancel"
                    }
                }
            }
        }
    }
}
