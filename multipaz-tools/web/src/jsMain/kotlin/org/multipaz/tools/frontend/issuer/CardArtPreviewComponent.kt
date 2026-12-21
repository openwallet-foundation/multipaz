@file:OptIn(kotlin.time.ExperimentalTime::class, kotlin.js.ExperimentalWasmJsInterop::class)

package org.multipaz.tools.frontend.issuer

import emotion.react.css
import kotlinx.browser.window
import kotlinx.coroutines.launch
import org.multipaz.tools.frontend.mainScope
import react.FC
import react.Props
import react.dom.html.ReactHTML.div
import react.dom.html.ReactHTML.img
import react.dom.html.ReactHTML.span
import react.useEffectWithCleanup
import react.useRef
import react.useState
import web.cssom.AlignItems
import web.cssom.Border
import web.cssom.BoxShadow
import web.cssom.BoxSizing
import web.cssom.Color
import web.cssom.Display
import web.cssom.FlexDirection
import web.cssom.FontWeight
import web.cssom.JustifyContent
import web.cssom.LineStyle
import web.cssom.ObjectFit
import web.cssom.Overflow
import web.cssom.Padding
import web.cssom.Position
import web.cssom.TextAlign
import web.cssom.number
import web.cssom.pct
import web.cssom.px

external interface CardArtPreviewProps : Props {
    var configurationId: String
    var identityId: String?
    var requiresIdentity: Boolean?
    var draft: CredentialClaimsDraft?
    var isDraftLoading: Boolean?
    var fallbackImageUrl: String
    var fallbackTitle: String
    var compact: Boolean?
}

/**
 * Displays a live server-rendered preview of the personalized credential card artwork and title
 * as the user switches identities or edits fields in [DataElementCustomizerComponent].
 */
val CardArtPreviewComponent: FC<CardArtPreviewProps> = FC { props ->
    val configId = props.configurationId
    val currentIdentityId = props.identityId
    val needsIdentity = props.requiresIdentity != false
    val currentDraft = props.draft
    val isDraftLoading = props.isDraftLoading == true
    val fallbackUrl = props.fallbackImageUrl
    val fallbackLabel = props.fallbackTitle
    val isCompact = props.compact == true

    val effectiveDraft = currentDraft?.takeIf {
        it.configurationId == configId && (!needsIdentity || it.identityId == currentIdentityId)
    }

    var renderedDataUrl by useState<String?>(null)
    var renderedTitle by useState<String?>(null)
    var previewLoading by useState(false)
    var previewError by useState<String?>(null)

    val requestSeqRef = useRef(0)
    val lastKeyRef = useRef<String>(null)

    useEffectWithCleanup(configId, currentIdentityId, needsIdentity, effectiveDraft, isDraftLoading) {
        if (needsIdentity && currentIdentityId.isNullOrBlank()) {
            requestSeqRef.current = (requestSeqRef.current ?: 0) + 1
            renderedDataUrl = null
            renderedTitle = null
            previewError = null
            previewLoading = false
            onCleanup {}
            return@useEffectWithCleanup
        }
        if (isDraftLoading) {
            requestSeqRef.current = (requestSeqRef.current ?: 0) + 1
            previewLoading = true
            previewError = null
            onCleanup {}
            return@useEffectWithCleanup
        }
        val key = "$configId|${if (needsIdentity) currentIdentityId.orEmpty() else ""}|${effectiveDraft != null}"
        val delayMs = if (lastKeyRef.current != key) 0 else 250
        lastKeyRef.current = key

        val seq = (requestSeqRef.current ?: 0) + 1
        requestSeqRef.current = seq

        val timerId = window.setTimeout({
            previewLoading = true
            previewError = null
            mainScope.launch {
                try {
                    val resp = IssuerApiClient.previewCardArt(
                        CardArtPreviewRequestDto(
                            configurationId = configId,
                            identityId = if (needsIdentity) currentIdentityId else null,
                            draft = effectiveDraft,
                        )
                    )
                    if (requestSeqRef.current == seq) {
                        renderedDataUrl = resp.dataUrl
                        renderedTitle = resp.title
                    }
                } catch (e: Throwable) {
                    if (requestSeqRef.current == seq) {
                        previewError = e.message ?: "Card art preview unavailable"
                    }
                } finally {
                    if (requestSeqRef.current == seq) {
                        previewLoading = false
                    }
                }
            }
        }, delayMs)

        onCleanup {
            window.clearTimeout(timerId)
        }
    }

    val displaySrc = renderedDataUrl ?: fallbackUrl
    val displayTitle = renderedTitle ?: fallbackLabel

    div {
        css {
            width = 100.pct
            display = Display.flex
            flexDirection = FlexDirection.column
            alignItems = AlignItems.center
            gap = 8.px
            boxSizing = BoxSizing.borderBox
        }
        div {
            css {
                width = 100.pct
                maxWidth = if (isCompact) 340.px else 360.px
                position = Position.relative
                borderRadius = 14.px
                overflow = Overflow.hidden
                border = Border(1.px, LineStyle.solid, Color("#475569"))
                boxShadow = "0 12px 28px rgba(0, 0, 0, 0.45)".unsafeCast<BoxShadow>()
                background = Color("#0f172a")
                asDynamic().aspectRatio = "810 / 510"
            }
            img {
                src = displaySrc
                alt = displayTitle
                css {
                    width = 100.pct
                    height = 100.pct
                    display = Display.block
                    objectFit = ObjectFit.cover
                    opacity = number(if (previewLoading && renderedDataUrl != null) 0.72 else 1.0)
                }
            }
            if (previewLoading) {
                div {
                    css {
                        position = Position.absolute
                        top = 8.px
                        right = 8.px
                        background = Color("rgba(15, 23, 42, 0.85)")
                        color = Color("#cbd5e1")
                        border = Border(1.px, LineStyle.solid, Color("#475569"))
                        borderRadius = 999.px
                        padding = Padding(2.px, 8.px)
                        fontSize = 10.px
                        fontWeight = FontWeight.bold
                    }
                    +"Updating…"
                }
            }
        }
        div {
            css {
                width = 100.pct
                maxWidth = if (isCompact) 340.px else 360.px
                display = Display.flex
                flexDirection = FlexDirection.column
                alignItems = AlignItems.center
                justifyContent = JustifyContent.center
                gap = 2.px
            }
            span {
                css {
                    fontSize = 13.px
                    fontWeight = FontWeight.bold
                    color = Color("#f1f5f9")
                    textAlign = TextAlign.center
                }
                +displayTitle
            }
            span {
                css {
                    fontSize = 11.px
                    color = if (previewError != null) Color("#fcd34d") else Color("#94a3b8")
                    textAlign = TextAlign.center
                }
                +(previewError ?: "Live card art preview")
            }
        }
    }
}
