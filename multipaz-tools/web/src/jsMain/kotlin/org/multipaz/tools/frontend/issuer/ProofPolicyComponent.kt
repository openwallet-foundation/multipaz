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
import web.cssom.WordBreak
import web.cssom.px
import web.html.ButtonType
import web.html.HTMLInputElement
import web.html.HTMLSelectElement
import web.html.InputType

internal val ALLOWED_PROOF_SIGNING_ALGORITHMS: List<String> = ProofPolicyDto.DEFAULT_PROOF_SIGNING_ALGORITHMS

internal val ALLOWED_ATTACK_POTENTIAL_LEVELS: List<String> = listOf(
    "iso_18045_high",
    "iso_18045_moderate",
    "iso_18045_enhanced-basic",
    "iso_18045_basic",
)

private val levelToToken = mapOf(
    "iso_18045_high" to "high",
    "iso_18045_moderate" to "mod",
    "iso_18045_enhanced-basic" to "eb",
    "iso_18045_basic" to "basic",
)

private val attackPotentialLabels = mapOf(
    "iso_18045_high" to "High (iso_18045_high)",
    "iso_18045_moderate" to "Moderate (iso_18045_moderate)",
    "iso_18045_enhanced-basic" to "Enhanced Basic (iso_18045_enhanced-basic)",
    "iso_18045_basic" to "Basic (iso_18045_basic)",
)

/**
 * Encodes [policy] into the exact canonical slug format used by server-side `ProofPolicyCodec`.
 */
internal fun encodeProofProfileSlug(policy: ProofPolicyDto): String {
    if (policy.keyless) return "keyless"
    val segments = mutableListOf<String>()
    val types = buildList {
        if (policy.acceptJwt) add("jwt")
        if (policy.acceptAttestation) add("att")
        if (policy.acceptAndroidKeystoreAttestation) add("and")
    }
    if (types.isEmpty()) return "invalid"
    segments.add("t-${types.joinToString("_")}")
    if (policy.acceptAndroidKeystoreAttestation) {
        val levelTok = when (policy.androidKeyMintSecurityLevel) {
            "Software" -> "sw"
            "StrongBox" -> "sb"
            else -> "tee"
        }
        segments.add("l-$levelTok")
        if (!policy.androidRequireGmsAttestation) {
            segments.add("nogms")
        }
        if (!policy.androidRequireVerifiedBootGreen) {
            segments.add("novb")
        }
    }
    if (policy.acceptAttestation) {
        val ks = ALLOWED_ATTACK_POTENTIAL_LEVELS
            .filter { it in policy.keyAttestationKeyStorage }
            .mapNotNull { levelToToken[it] }
        if (ks.isNotEmpty()) {
            segments.add("ks-${ks.joinToString("_")}")
        }
        val ua = ALLOWED_ATTACK_POTENTIAL_LEVELS
            .filter { it in policy.keyAttestationUserAuthentication }
            .mapNotNull { levelToToken[it] }
        if (ua.isNotEmpty()) {
            segments.add("ua-${ua.joinToString("_")}")
        }
    }
    val orderedAlgs = ALLOWED_PROOF_SIGNING_ALGORITHMS.filter { it in policy.proofSigningAlgorithms }
    if (orderedAlgs.isNotEmpty() && orderedAlgs != ALLOWED_PROOF_SIGNING_ALGORITHMS) {
        segments.add("a-${orderedAlgs.joinToString("_")}")
    }
    return segments.joinToString(".")
}

/**
 * Returns `null` when [policy] matches the default policy for [defaultKeyless], or its canonical
 * `/issuer/p/{slug}` identifier otherwise.
 */
internal fun computeProofProfileSlug(policy: ProofPolicyDto, defaultKeyless: Boolean): String? {
    val defaultSlug = encodeProofProfileSlug(ProofPolicyDto.defaultFor(defaultKeyless))
    val currentSlug = encodeProofProfileSlug(policy)
    return if (currentSlug == defaultSlug) null else currentSlug
}

/**
 * Formats a concise human-readable summary of [policy] for headers and `/issuer/authorize`.
 */
internal fun formatProofPolicySummary(policy: ProofPolicyDto): String {
    if (policy.keyless) return "Keyless (no proof-of-possession or key binding)"
    val types = buildList {
        if (policy.acceptJwt) add("JWT")
        if (policy.acceptAttestation) add("Key Attestation")
        if (policy.acceptAndroidKeystoreAttestation) {
            val level = policy.androidKeyMintSecurityLevel
            val flags = buildList {
                if (!policy.androidRequireGmsAttestation) add("no GMS")
                if (!policy.androidRequireVerifiedBootGreen) add("any VB")
            }
            val suffix = if (flags.isEmpty()) level else "$level, ${flags.joinToString(", ")}"
            add("Android Keystore ($suffix)")
        }
    }
    val parts = mutableListOf<String>()
    parts.add("Proofs: ${types.joinToString(", ").ifEmpty { "None" }}")
    if (policy.acceptAttestation) {
        if (policy.keyAttestationKeyStorage.isNotEmpty()) {
            parts.add("key_storage: ${policy.keyAttestationKeyStorage.joinToString("/")}")
        }
        if (policy.keyAttestationUserAuthentication.isNotEmpty()) {
            parts.add("user_auth: ${policy.keyAttestationUserAuthentication.joinToString("/")}")
        }
    }
    val algs = ALLOWED_PROOF_SIGNING_ALGORITHMS.filter { it in policy.proofSigningAlgorithms }
    parts.add(
        if (algs == ALLOWED_PROOF_SIGNING_ALGORITHMS) "Algs: all (${algs.size})"
        else "Algs: ${algs.joinToString(", ")}"
    )
    return parts.joinToString(" · ")
}

external interface ProofPolicyProps : Props {
    var policy: ProofPolicyDto
    var supportsKeyless: Boolean
    var defaultKeyless: Boolean
    var issuerUrl: String
    var onPolicyChanged: (ProofPolicyDto) -> Unit
    var compact: Boolean?
}

/**
 * Interactive editor for per-issuance OpenID4VCI proof and key-attestation policy.
 *
 * When customized away from the credential's default, the issuer automatically serves a scoped
 * sub-path issuer URL (`/issuer/p/{slug}`) so wallets bypass metadata cache and enforce the
 * exact configured policy end-to-end.
 */
val ProofPolicyComponent: FC<ProofPolicyProps> = FC { props ->
    // Declare all hooks unconditionally before any conditional rendering.
    var expanded by useState(true)
    var constraintNotice by useState<String?>(null)

    val policy = props.policy
    val compact = props.compact == true
    val slug = computeProofProfileSlug(policy, props.defaultKeyless)
    val effectiveIssuerUrl = if (slug == null) {
        props.issuerUrl.trimEnd('/')
    } else {
        "${props.issuerUrl.trimEnd('/')}/p/$slug"
    }
    val enabledTypeCount = listOf(
        policy.acceptJwt,
        policy.acceptAttestation,
        policy.acceptAndroidKeystoreAttestation,
    ).count { it }
    val selectedAlgs = ALLOWED_PROOF_SIGNING_ALGORITHMS.filter { it in policy.proofSigningAlgorithms }

    fun emit(next: ProofPolicyDto) {
        constraintNotice = null
        props.onPolicyChanged(next)
    }

    fun toggleProofType(current: Boolean, apply: (Boolean) -> ProofPolicyDto) {
        if (current && enabledTypeCount <= 1) {
            constraintNotice = "At least one proof type must remain enabled for key-bound credentials."
            return
        }
        emit(apply(!current))
    }

    fun toggleAttackLevel(list: List<String>, level: String, apply: (List<String>) -> ProofPolicyDto) {
        val next = if (level in list) list.filterNot { it == level } else ALLOWED_ATTACK_POTENTIAL_LEVELS.filter { it in list || it == level }
        emit(apply(next))
    }

    fun toggleAlg(alg: String) {
        val isOn = alg in selectedAlgs
        if (isOn && selectedAlgs.size <= 1) {
            constraintNotice = "At least one proof signing algorithm must remain enabled."
            return
        }
        val next = if (isOn) {
            selectedAlgs.filterNot { it == alg }
        } else {
            ALLOWED_PROOF_SIGNING_ALGORITHMS.filter { it in selectedAlgs || it == alg }
        }
        emit(policy.copy(proofSigningAlgorithms = next))
    }

    div {
        css {
            background = Color("#1e293b")
            border = Border(1.px, LineStyle.solid, Color("#334155"))
            borderRadius = 12.px
            padding = if (compact) 12.px else 16.px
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
                    css { fontSize = if (compact) 13.px else 14.px; fontWeight = FontWeight.bold; color = Color("#f1f5f9") }
                    +(if (expanded) "▾ " else "▸ ")
                    +"Proof & Key Attestation Policy"
                }
                val (badgeLabel, badgeBg, badgeFg) = when {
                    policy.keyless -> Triple("Keyless", "#334155", "#cbd5e1")
                    slug == null -> Triple("Default", "#064e3b", "#6ee7b7")
                    else -> Triple("Custom Profile", "#78350f", "#fcd34d")
                }
                span {
                    css {
                        fontSize = 10.px
                        fontWeight = FontWeight.bold
                        padding = Padding(2.px, 7.px)
                        borderRadius = 999.px
                        background = Color(badgeBg)
                        color = Color(badgeFg)
                    }
                    +badgeLabel
                }
            }
            if (slug != null) {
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
                        emit(ProofPolicyDto.defaultFor(props.defaultKeyless))
                    }
                    +"Reset defaults"
                }
            }
        }

        if (expanded) {
            // Binding Mode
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
                            css { checkboxLabelStyle() }
                            input {
                                type = "radio".unsafeCast<InputType>()
                                name = "proof-binding-mode-${if (compact) "c" else "m"}"
                                checked = !policy.keyless
                                onChange = {
                                    if (policy.keyless) emit(ProofPolicyDto.defaultFor(keyless = false))
                                }
                            }
                            +"Key-bound (proof of possession)"
                        }
                        label {
                            css { checkboxLabelStyle() }
                            input {
                                type = "radio".unsafeCast<InputType>()
                                name = "proof-binding-mode-${if (compact) "c" else "m"}"
                                checked = policy.keyless
                                onChange = {
                                    if (!policy.keyless) emit(ProofPolicyDto.defaultFor(keyless = true))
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

            if (!policy.keyless) {
                // Proof Types
                div {
                    css { display = Display.flex; flexDirection = FlexDirection.column; gap = 6.px }
                    span {
                        css { fontSize = 11.px; fontWeight = FontWeight.bold; color = Color("#94a3b8") }
                        +"Accepted Proof Types"
                    }
                    label {
                        css { checkboxLabelStyle() }
                        input {
                            type = "checkbox".unsafeCast<InputType>()
                            checked = policy.acceptJwt
                            disabled = policy.acceptJwt && enabledTypeCount <= 1
                            onChange = { toggleProofType(policy.acceptJwt) { v -> policy.copy(acceptJwt = v) } }
                        }
                        +"JWT Proof ("
                        code { css { inlineCodeStyle() }; +"jwt" }
                        +" / "
                        code { css { inlineCodeStyle() }; +"openid4vci-proof+jwt" }
                        +")"
                    }
                    label {
                        css { checkboxLabelStyle() }
                        input {
                            type = "checkbox".unsafeCast<InputType>()
                            checked = policy.acceptAttestation
                            disabled = policy.acceptAttestation && enabledTypeCount <= 1
                            onChange = { toggleProofType(policy.acceptAttestation) { v -> policy.copy(acceptAttestation = v) } }
                        }
                        +"Key Attestation ("
                        code { css { inlineCodeStyle() }; +"attestation" }
                        +" / "
                        code { css { inlineCodeStyle() }; +"key-attestation+jwt" }
                        +")"
                    }
                    label {
                        css { checkboxLabelStyle() }
                        input {
                            type = "checkbox".unsafeCast<InputType>()
                            checked = policy.acceptAndroidKeystoreAttestation
                            disabled = policy.acceptAndroidKeystoreAttestation && enabledTypeCount <= 1
                            onChange = {
                                toggleProofType(policy.acceptAndroidKeystoreAttestation) { v ->
                                    policy.copy(acceptAndroidKeystoreAttestation = v)
                                }
                            }
                        }
                        +"Android Keystore Attestation ("
                        code { css { inlineCodeStyle() }; +"android_keystore_attestation" }
                        +")"
                    }
                }

                // Android Keystore options
                if (policy.acceptAndroidKeystoreAttestation) {
                    div {
                        css {
                            background = Color("#0f172a")
                            border = Border(1.px, LineStyle.solid, Color("#334155"))
                            borderRadius = 8.px
                            padding = Padding(10.px, 12.px)
                            display = Display.flex
                            flexDirection = FlexDirection.column
                            gap = 8.px
                        }
                        span {
                            css { fontSize = 11.px; fontWeight = FontWeight.bold; color = Color("#93c5fd") }
                            +"Android Keystore Options"
                        }
                        div {
                            css { display = Display.flex; alignItems = AlignItems.center; gap = 8.px; flexWrap = FlexWrap.wrap }
                            label {
                                css { fontSize = 12.px; color = Color("#cbd5e1") }
                                +"KeyMint security level:"
                            }
                            select {
                                value = policy.androidKeyMintSecurityLevel
                                css {
                                    background = Color("#1e293b")
                                    color = Color("#f1f5f9")
                                    border = Border(1.px, LineStyle.solid, Color("#475569"))
                                    borderRadius = 6.px
                                    padding = Padding(4.px, 8.px)
                                    fontSize = 12.px
                                }
                                onChange = { e ->
                                    val level = e.target.unsafeCast<HTMLSelectElement>().value
                                    emit(policy.copy(androidKeyMintSecurityLevel = level))
                                }
                                option { value = "Software"; +"Software" }
                                option { value = "TrustedEnvironment"; +"TrustedEnvironment" }
                                option { value = "StrongBox"; +"StrongBox" }
                            }
                        }
                        label {
                            css { checkboxLabelStyle() }
                            input {
                                type = "checkbox".unsafeCast<InputType>()
                                checked = policy.androidRequireGmsAttestation
                                onChange = { e ->
                                    val checked = e.target.unsafeCast<HTMLInputElement>().checked
                                    emit(policy.copy(androidRequireGmsAttestation = checked))
                                }
                            }
                            +"Require Google/GMS root attestation"
                        }
                        label {
                            css { checkboxLabelStyle() }
                            input {
                                type = "checkbox".unsafeCast<InputType>()
                                checked = policy.androidRequireVerifiedBootGreen
                                onChange = { e ->
                                    val checked = e.target.unsafeCast<HTMLInputElement>().checked
                                    emit(policy.copy(androidRequireVerifiedBootGreen = checked))
                                }
                            }
                            +"Require Verified Boot = Green"
                        }
                    }
                }

                // Key Attestation Resistance (Appendix D.2)
                if (policy.acceptAttestation) {
                    div {
                        css {
                            background = Color("#0f172a")
                            border = Border(1.px, LineStyle.solid, Color("#334155"))
                            borderRadius = 8.px
                            padding = Padding(10.px, 12.px)
                            display = Display.flex
                            flexDirection = FlexDirection.column
                            gap = 8.px
                        }
                        span {
                            css { fontSize = 11.px; fontWeight = FontWeight.bold; color = Color("#fcd34d") }
                            +"Key Attestation Resistance Requirements (OpenID4VCI Appendix D.2)"
                        }
                        span {
                            css { fontSize = 11.px; color = Color("#64748b") }
                            +"Leave all unchecked to accept any resistance level."
                        }
                        div {
                            css { display = Display.flex; flexDirection = FlexDirection.column; gap = 4.px }
                            span { css { fontSize = 11.px; fontWeight = FontWeight.bold; color = Color("#cbd5e1") }; +"key_storage" }
                            div {
                                css { display = Display.flex; flexWrap = FlexWrap.wrap; gap = 10.px }
                                ALLOWED_ATTACK_POTENTIAL_LEVELS.forEach { level ->
                                    label {
                                        key = "ks-$level"
                                        css { checkboxLabelStyle() }
                                        input {
                                            type = "checkbox".unsafeCast<InputType>()
                                            checked = level in policy.keyAttestationKeyStorage
                                            onChange = {
                                                toggleAttackLevel(policy.keyAttestationKeyStorage, level) { next ->
                                                    policy.copy(keyAttestationKeyStorage = next)
                                                }
                                            }
                                        }
                                        +(attackPotentialLabels[level] ?: level)
                                    }
                                }
                            }
                        }
                        div {
                            css { display = Display.flex; flexDirection = FlexDirection.column; gap = 4.px }
                            span { css { fontSize = 11.px; fontWeight = FontWeight.bold; color = Color("#cbd5e1") }; +"user_authentication" }
                            div {
                                css { display = Display.flex; flexWrap = FlexWrap.wrap; gap = 10.px }
                                ALLOWED_ATTACK_POTENTIAL_LEVELS.forEach { level ->
                                    label {
                                        key = "ua-$level"
                                        css { checkboxLabelStyle() }
                                        input {
                                            type = "checkbox".unsafeCast<InputType>()
                                            checked = level in policy.keyAttestationUserAuthentication
                                            onChange = {
                                                toggleAttackLevel(policy.keyAttestationUserAuthentication, level) { next ->
                                                    policy.copy(keyAttestationUserAuthentication = next)
                                                }
                                            }
                                        }
                                        +(attackPotentialLabels[level] ?: level)
                                    }
                                }
                            }
                        }
                    }
                }

                // Proof Signing Algorithms
                div {
                    css { display = Display.flex; flexDirection = FlexDirection.column; gap = 6.px }
                    span {
                        css { fontSize = 11.px; fontWeight = FontWeight.bold; color = Color("#94a3b8") }
                        +"Proof Signing Algorithms (proof_signing_alg_values_supported)"
                    }
                    div {
                        css { display = Display.flex; flexWrap = FlexWrap.wrap; gap = 10.px }
                        ALLOWED_PROOF_SIGNING_ALGORITHMS.forEach { alg ->
                            val isOn = alg in selectedAlgs
                            label {
                                key = "alg-$alg"
                                css { checkboxLabelStyle() }
                                input {
                                    type = "checkbox".unsafeCast<InputType>()
                                    checked = isOn
                                    disabled = isOn && selectedAlgs.size <= 1
                                    onChange = { toggleAlg(alg) }
                                }
                                code { css { inlineCodeStyle() }; +alg }
                            }
                        }
                    }
                }
            }

            if (constraintNotice != null) {
                p {
                    css { margin = 0.px; fontSize = 11.px; color = Color("#fcd34d") }
                    +constraintNotice!!
                }
            }

            // Wire summary footer
            div {
                css {
                    background = Color("#0f172a")
                    border = Border(1.px, LineStyle.solid, Color("#334155"))
                    borderRadius = 8.px
                    padding = Padding(8.px, 10.px)
                    display = Display.flex
                    flexDirection = FlexDirection.column
                    gap = 4.px
                }
                span {
                    css { fontSize = 11.px; color = Color("#94a3b8") }
                    +"Effective credential_issuer URL:"
                }
                code {
                    css {
                        fontFamily = FontFamily.monospace
                        fontSize = 11.px
                        color = Color(if (slug == null) "#6ee7b7" else "#fcd34d")
                        wordBreak = WordBreak.breakAll
                    }
                    +effectiveIssuerUrl
                }
                if (slug != null) {
                    span {
                        css { fontSize = 10.px; color = Color("#64748b") }
                        +"Custom policy uses a scoped sub-path issuer URL so wallets bypass cached metadata and enforce this exact profile."
                    }
                }
            }
        }
    }
}

private fun PropertiesBuilder.checkboxLabelStyle() {
    display = Display.inlineFlex
    alignItems = AlignItems.center
    gap = 6.px
    fontSize = 12.px
    color = Color("#e2e8f0")
    cursor = Cursor.pointer
}

private fun PropertiesBuilder.inlineCodeStyle() {
    fontFamily = FontFamily.monospace
    fontSize = 11.px
    color = Color("#93c5fd")
}
