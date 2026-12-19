@file:OptIn(kotlin.time.ExperimentalTime::class, kotlin.js.ExperimentalWasmJsInterop::class)

package org.multipaz.tools.frontend.issuer

import csstype.PropertiesBuilder
import emotion.react.css
import react.FC
import react.Props
import react.dom.html.ReactHTML.button
import react.dom.html.ReactHTML.code
import react.dom.html.ReactHTML.div
import react.dom.html.ReactHTML.input
import react.dom.html.ReactHTML.label
import react.dom.html.ReactHTML.option
import react.dom.html.ReactHTML.p
import react.dom.html.ReactHTML.select
import react.dom.html.ReactHTML.span
import react.useState
import web.cssom.AlignItems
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
import web.cssom.Padding
import web.cssom.px
import web.html.ButtonType
import web.html.HTMLInputElement
import web.html.HTMLSelectElement
import web.html.InputType

internal val MPZPASS_DEVICE_KEY_ALGORITHMS: List<Pair<String, String>> = listOf(
    "P256" to "EC P-256 (ES256)",
    "P384" to "EC P-384 (ES384)",
    "P521" to "EC P-521 (ES512)",
    "Ed25519" to "Ed25519 (EdDSA)",
    "ML-DSA-44" to "ML-DSA-44 (PQ)",
    "ML-DSA-65" to "ML-DSA-65 (PQ)",
    "ML-DSA-87" to "ML-DSA-87 (PQ)",
)

/**
 * Editable UI state for generating a `.mpzpass` bundle on `/issuer`.
 */
data class MpzPassOptionsState(
    val keyless: Boolean,
    val deviceKeyAlgorithm: String = "P256",
    val credentialCount: Int = 1,
    val userAuthenticationRequired: Boolean = false,
    val shareable: Boolean = false,
    val signPassEnvelope: Boolean = true,
    val includeClaimGroupsMetadata: Boolean = true,
    val includeIsoMdocClaimsMetadata: Boolean = true,
    val includeSdJwtVcClaimsMetadata: Boolean = true,
) {
    companion object {
        fun defaultFor(configurationId: String, defaultKeyless: Boolean): MpzPassOptionsState =
            MpzPassOptionsState(
                keyless = defaultKeyless,
                shareable = defaultKeyless || configurationId == "loyalty",
            )
    }
}

external interface MpzPassOptionsProps : Props {
    var options: MpzPassOptionsState
    var defaultOptions: MpzPassOptionsState
    var format: String
    var supportsKeyless: Boolean
    var onOptionsChanged: (MpzPassOptionsState) -> Unit
}

/**
 * Collapsible configuration card for `.mpzpass` generation options on `/issuer`.
 */
val MpzPassOptionsComponent: FC<MpzPassOptionsProps> = FC { props ->
    var expanded by useState(true)

    val opts = props.options
    val defaults = props.defaultOptions
    val isModified = opts != defaults
    val isMdoc = props.format == "mso_mdoc"

    div {
        css {
            background = Color("#1e293b")
            border = Border(1.px, LineStyle.solid, Color("#334155"))
            borderRadius = 12.px
            padding = 16.px
            display = Display.flex
            flexDirection = FlexDirection.column
            gap = 12.px
        }

        // Header
        div {
            css {
                display = Display.flex
                justifyContent = JustifyContent.spaceBetween
                alignItems = AlignItems.center
                flexWrap = FlexWrap.wrap
                gap = 8.px
                cursor = Cursor.pointer
            }
            onClick = { expanded = !expanded }
            div {
                css { display = Display.flex; alignItems = AlignItems.center; gap = 8.px; flexWrap = FlexWrap.wrap }
                span {
                    css { fontSize = 14.px; fontWeight = FontWeight.bold; color = Color("#f1f5f9") }
                    +(if (expanded) "▾ " else "▸ ")
                    +"MpzPass Options"
                }
                span {
                    css {
                        fontSize = 10.px
                        fontWeight = FontWeight.bold
                        padding = Padding(2.px, 7.px)
                        borderRadius = 999.px
                        background = Color(if (opts.keyless) "#334155" else if (isModified) "#78350f" else "#064e3b")
                        color = Color(if (opts.keyless) "#cbd5e1" else if (isModified) "#fcd34d" else "#6ee7b7")
                    }
                    +(when {
                        opts.keyless -> "Keyless"
                        isModified -> "Custom"
                        else -> "Default"
                    })
                }
            }
            if (isModified) {
                button {
                    type = "button".unsafeCast<ButtonType>()
                    css {
                        background = Color("transparent")
                        color = Color("#93c5fd")
                        border = Border(1.px, LineStyle.solid, Color("#3b82f6"))
                        borderRadius = 6.px
                        padding = Padding(3.px, 9.px)
                        fontSize = 11.px
                        fontWeight = FontWeight.bold
                        cursor = Cursor.pointer
                    }
                    onClick = { e ->
                        e.stopPropagation()
                        props.onOptionsChanged(defaults)
                    }
                    +"Reset defaults"
                }
            }
        }

        if (expanded) {
            // Binding mode
            div {
                css { display = Display.flex; flexDirection = FlexDirection.column; gap = 6.px }
                span {
                    css { fontSize = 11.px; fontWeight = FontWeight.bold; color = Color("#94a3b8") }
                    +"Binding Mode"
                }
                if (props.supportsKeyless) {
                    div {
                        css { display = Display.flex; flexWrap = FlexWrap.wrap; gap = 14.px }
                        label {
                            css { mpzCheckboxLabelStyle() }
                            input {
                                type = "radio".unsafeCast<InputType>()
                                name = "mpzpass-binding-mode"
                                checked = !opts.keyless
                                onChange = {
                                    if (opts.keyless) props.onOptionsChanged(opts.copy(keyless = false))
                                }
                            }
                            +"Key-bound (embedded device key)"
                        }
                        label {
                            css { mpzCheckboxLabelStyle() }
                            input {
                                type = "radio".unsafeCast<InputType>()
                                name = "mpzpass-binding-mode"
                                checked = opts.keyless
                                onChange = {
                                    if (!opts.keyless) props.onOptionsChanged(opts.copy(keyless = true))
                                }
                            }
                            +"Keyless (no device key)"
                        }
                    }
                } else {
                    p {
                        css { margin = 0.px; fontSize = 12.px; color = Color("#94a3b8") }
                        +"Key-bound required — ISO mDL does not allow keyless issuance."
                    }
                }
            }

            // Device key algorithm + batch count
            div {
                css { display = Display.flex; flexWrap = FlexWrap.wrap; gap = 14.px; alignItems = AlignItems.flexEnd }
                if (!opts.keyless) {
                    div {
                        css { display = Display.flex; flexDirection = FlexDirection.column; gap = 4.px }
                        label {
                            css { fontSize = 11.px; fontWeight = FontWeight.bold; color = Color("#94a3b8") }
                            +"Device Key Algorithm"
                        }
                        select {
                            value = opts.deviceKeyAlgorithm
                            css {
                                background = Color("#0f172a")
                                color = Color("#f1f5f9")
                                border = Border(1.px, LineStyle.solid, Color("#475569"))
                                borderRadius = 6.px
                                padding = Padding(6.px, 10.px)
                                fontSize = 12.px
                            }
                            onChange = { e ->
                                props.onOptionsChanged(
                                    opts.copy(deviceKeyAlgorithm = e.target.unsafeCast<HTMLSelectElement>().value)
                                )
                            }
                            MPZPASS_DEVICE_KEY_ALGORITHMS.forEach { (id, label) ->
                                option { key = id; value = id; +label }
                            }
                        }
                    }
                }
                div {
                    css { display = Display.flex; flexDirection = FlexDirection.column; gap = 4.px }
                    label {
                        css { fontSize = 11.px; fontWeight = FontWeight.bold; color = Color("#94a3b8") }
                        +"Credential Count (round-robin profiles)"
                    }
                    select {
                        value = opts.credentialCount.toString()
                        css {
                            background = Color("#0f172a")
                            color = Color("#f1f5f9")
                            border = Border(1.px, LineStyle.solid, Color("#475569"))
                            borderRadius = 6.px
                            padding = Padding(6.px, 10.px)
                            fontSize = 12.px
                        }
                        onChange = { e ->
                            val count = e.target.unsafeCast<HTMLSelectElement>().value.toIntOrNull()?.coerceIn(1, 12) ?: 1
                            props.onOptionsChanged(opts.copy(credentialCount = count))
                        }
                        (1..12).forEach { n ->
                            option { key = n.toString(); value = n.toString(); +"$n" }
                        }
                    }
                }
            }

            // Pass envelope & presentation flags
            div {
                css {
                    background = Color("#0f172a")
                    border = Border(1.px, LineStyle.solid, Color("#334155"))
                    borderRadius = 8.px
                    padding = Padding(10.px, 12.px)
                    display = Display.flex
                    flexDirection = FlexDirection.column
                    gap = 6.px
                }
                span {
                    css { fontSize = 11.px; fontWeight = FontWeight.bold; color = Color("#93c5fd") }
                    +"Pass Flags"
                }
                label {
                    css { mpzCheckboxLabelStyle() }
                    input {
                        type = "checkbox".unsafeCast<InputType>()
                        checked = opts.userAuthenticationRequired
                        onChange = { e ->
                            props.onOptionsChanged(
                                opts.copy(userAuthenticationRequired = e.target.unsafeCast<HTMLInputElement>().checked)
                            )
                        }
                    }
                    +"Require user authentication ("
                    code { css { mpzInlineCodeStyle() }; +"userAuthenticationRequired" }
                    +")"
                }
                label {
                    css { mpzCheckboxLabelStyle() }
                    input {
                        type = "checkbox".unsafeCast<InputType>()
                        checked = opts.shareable
                        onChange = { e ->
                            props.onOptionsChanged(
                                opts.copy(shareable = e.target.unsafeCast<HTMLInputElement>().checked)
                            )
                        }
                    }
                    +"Allow pass sharing ("
                    code { css { mpzInlineCodeStyle() }; +"shareable" }
                    +")"
                }
                label {
                    css { mpzCheckboxLabelStyle() }
                    input {
                        type = "checkbox".unsafeCast<InputType>()
                        checked = opts.signPassEnvelope
                        onChange = { e ->
                            props.onOptionsChanged(
                                opts.copy(signPassEnvelope = e.target.unsafeCast<HTMLInputElement>().checked)
                            )
                        }
                    }
                    +"Sign pass envelope with issuer DS certificate (COSE_Sign1)"
                }
            }

            // MpzPassMetadata toggles
            div {
                css {
                    background = Color("#0f172a")
                    border = Border(1.px, LineStyle.solid, Color("#334155"))
                    borderRadius = 8.px
                    padding = Padding(10.px, 12.px)
                    display = Display.flex
                    flexDirection = FlexDirection.column
                    gap = 6.px
                }
                span {
                    css { fontSize = 11.px; fontWeight = FontWeight.bold; color = Color("#6ee7b7") }
                    +"Embedded Metadata (MpzPassMetadata)"
                }
                label {
                    css { mpzCheckboxLabelStyle() }
                    input {
                        type = "checkbox".unsafeCast<InputType>()
                        checked = opts.includeClaimGroupsMetadata
                        onChange = { e ->
                            props.onOptionsChanged(
                                opts.copy(includeClaimGroupsMetadata = e.target.unsafeCast<HTMLInputElement>().checked)
                            )
                        }
                    }
                    +"Populate "
                    code { css { mpzInlineCodeStyle() }; +"claimGroupsMetadata" }
                }
                label {
                    css { mpzCheckboxLabelStyle() }
                    input {
                        type = "checkbox".unsafeCast<InputType>()
                        checked = opts.includeIsoMdocClaimsMetadata
                        onChange = { e ->
                            props.onOptionsChanged(
                                opts.copy(includeIsoMdocClaimsMetadata = e.target.unsafeCast<HTMLInputElement>().checked)
                            )
                        }
                    }
                    +"Populate "
                    code { css { mpzInlineCodeStyle() }; +"isoMdocClaimsMetadata" }
                    if (!isMdoc) {
                        span { css { fontSize = 11.px; color = Color("#64748b") }; +"(ISO mdoc only)" }
                    }
                }
                label {
                    css { mpzCheckboxLabelStyle() }
                    input {
                        type = "checkbox".unsafeCast<InputType>()
                        checked = opts.includeSdJwtVcClaimsMetadata
                        onChange = { e ->
                            props.onOptionsChanged(
                                opts.copy(includeSdJwtVcClaimsMetadata = e.target.unsafeCast<HTMLInputElement>().checked)
                            )
                        }
                    }
                    +"Populate "
                    code { css { mpzInlineCodeStyle() }; +"sdJwtVcClaimsMetadata" }
                    if (isMdoc) {
                        span { css { fontSize = 11.px; color = Color("#64748b") }; +"(SD-JWT VC only)" }
                    }
                }
            }
        }
    }
}

private fun PropertiesBuilder.mpzCheckboxLabelStyle() {
    display = Display.inlineFlex
    alignItems = AlignItems.center
    gap = 6.px
    fontSize = 12.px
    color = Color("#e2e8f0")
    cursor = Cursor.pointer
}

private fun PropertiesBuilder.mpzInlineCodeStyle() {
    fontFamily = FontFamily.monospace
    fontSize = 11.px
    color = Color("#93c5fd")
}
