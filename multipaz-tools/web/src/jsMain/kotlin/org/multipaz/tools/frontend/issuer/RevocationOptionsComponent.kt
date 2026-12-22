package org.multipaz.tools.frontend.issuer

import emotion.react.css
import react.FC
import react.Props
import react.dom.html.ReactHTML.code
import react.dom.html.ReactHTML.div
import react.dom.html.ReactHTML.input
import react.dom.html.ReactHTML.label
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
import web.html.HTMLInputElement
import web.html.InputType

external interface RevocationOptionsProps : Props {
    var draft: CredentialClaimsDraft?
    var onDraftChanged: (CredentialClaimsDraft) -> Unit
    var compact: Boolean?
}

internal fun effectiveRevocationOptions(draft: CredentialClaimsDraft): CredentialRevocationOptionsDto {
    val defaultOpts = CredentialRevocationOptionsDto.defaultForFormat(draft.format)
    val raw = draft.revocationOptions ?: defaultOpts
    return if (draft.format == "mso_mdoc") raw else raw.copy(useIdentifierList = false)
}

internal fun formatRevocationModeBadge(opts: CredentialRevocationOptionsDto): String = when {
    opts.useStatusList && opts.useIdentifierList -> "Status + Identifier List"
    opts.useStatusList -> "Token Status List"
    opts.useIdentifierList -> "Identifier List"
    else -> "None (Unrevocable)"
}

internal fun isDefaultRevocationOptions(draft: CredentialClaimsDraft): Boolean =
    effectiveRevocationOptions(draft) == CredentialRevocationOptionsDto.defaultForFormat(draft.format)

/**
 * Collapsible card controlling which revocation mechanisms are embedded in minted credentials:
 * IETF Token Status List (`status_list`), ISO/IEC 18013-5 Identifier List (`identifier_list`,
 * ISO mdoc only), both, or none.
 */
val RevocationOptionsComponent: FC<RevocationOptionsProps> = FC { props ->
    var expanded by useState(true)

    val draft = props.draft ?: return@FC
    val compact = props.compact == true
    val isMdoc = draft.format == "mso_mdoc"
    val opts = effectiveRevocationOptions(draft)
    val modified = !isDefaultRevocationOptions(draft)
    val badgeLabel = formatRevocationModeBadge(opts)

    fun updateOptions(next: CredentialRevocationOptionsDto) {
        val normalized = if (isMdoc) next else next.copy(useIdentifierList = false)
        props.onDraftChanged(draft.copy(revocationOptions = normalized))
    }

    div {
        css {
            background = Color("#1e293b")
            border = Border(
                1.px,
                LineStyle.solid,
                Color(if (modified) "#d97706" else if (expanded) "#3b82f6" else "#334155"),
            )
            borderRadius = 12.px
            padding = if (compact) 12.px else 16.px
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
                cursor = Cursor.pointer
            }
            onClick = { expanded = !expanded }

            div {
                css { display = Display.flex; alignItems = AlignItems.center; gap = 8.px; flexWrap = FlexWrap.wrap }
                span {
                    css { fontSize = 14.px; fontWeight = FontWeight.bold; color = Color("#f1f5f9") }
                    +(if (expanded) "\u25be Revocation options" else "\u25b8 Revocation options")
                }
                span {
                    css {
                        fontSize = 11.px
                        fontWeight = FontWeight.bold
                        padding = Padding(2.px, 8.px)
                        borderRadius = 999.px
                        background = Color(if (!opts.useStatusList && !opts.useIdentifierList) "#451a03" else "#1e3a8a")
                        color = Color(if (!opts.useStatusList && !opts.useIdentifierList) "#fcd34d" else "#93c5fd")
                    }
                    +badgeLabel
                }
                if (modified) {
                    span {
                        css {
                            fontSize = 11.px
                            fontWeight = FontWeight.bold
                            padding = Padding(2.px, 8.px)
                            borderRadius = 999.px
                            background = Color("#78350f")
                            color = Color("#fde68a")
                        }
                        +"Modified"
                    }
                }
            }
        }

        if (expanded) {
            div {
                css { display = Display.flex; flexDirection = FlexDirection.column; gap = 10.px }

                label {
                    css {
                        display = Display.flex
                        alignItems = AlignItems.center
                        gap = 8.px
                        fontSize = 13.px
                        color = Color("#e2e8f0")
                        cursor = Cursor.pointer
                    }
                    input {
                        type = "checkbox".unsafeCast<InputType>()
                        checked = opts.useStatusList
                        onChange = { e ->
                            val isChecked = e.target.unsafeCast<HTMLInputElement>().checked
                            updateOptions(opts.copy(useStatusList = isChecked))
                        }
                    }
                    span {
                        +"Token Status List ("
                        code { css { fontFamily = FontFamily.monospace }; +"status_list" }
                        +")"
                    }
                }

                label {
                    css {
                        display = Display.flex
                        alignItems = AlignItems.center
                        gap = 8.px
                        fontSize = 13.px
                        color = Color(if (isMdoc) "#e2e8f0" else "#64748b")
                        cursor = if (isMdoc) Cursor.pointer else Cursor.notAllowed
                    }
                    input {
                        type = "checkbox".unsafeCast<InputType>()
                        checked = isMdoc && opts.useIdentifierList
                        disabled = !isMdoc
                        onChange = { e ->
                            val isChecked = e.target.unsafeCast<HTMLInputElement>().checked
                            updateOptions(opts.copy(useIdentifierList = isChecked))
                        }
                    }
                    span {
                        +"ISO Identifier List ("
                        code { css { fontFamily = FontFamily.monospace }; +"identifier_list" }
                        +")"
                        if (!isMdoc) {
                            +" \u2014 ISO mdoc only"
                        }
                    }
                }

                if (!opts.useStatusList && !opts.useIdentifierList) {
                    div {
                        css {
                            background = Color("rgba(217, 119, 6, 0.14)")
                            border = Border(1.px, LineStyle.solid, Color("#d97706"))
                            borderRadius = 8.px
                            padding = Padding(8.px, 12.px)
                            fontSize = 12.px
                            color = Color("#fde68a")
                        }
                        +"Credentials issued without revocation lists cannot be revoked individually after issuance."
                    }
                }
            }
        }
    }
}
