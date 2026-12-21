@file:OptIn(kotlin.time.ExperimentalTime::class, kotlin.js.ExperimentalWasmJsInterop::class)

package org.multipaz.tools.frontend.issuer

import csstype.PropertiesBuilder
import emotion.react.css
import org.multipaz.tools.frontend.COMPACT_PHONE_BREAKPOINT_PX
import org.multipaz.tools.frontend.onMaxWidth
import react.FC
import react.Props
import react.dom.html.ReactHTML.button
import react.dom.html.ReactHTML.code
import react.dom.html.ReactHTML.div
import react.dom.html.ReactHTML.label
import react.dom.html.ReactHTML.optgroup
import react.dom.html.ReactHTML.option
import react.dom.html.ReactHTML.p
import react.dom.html.ReactHTML.select
import react.dom.html.ReactHTML.span
import react.useState
import web.cssom.AlignItems
import web.cssom.AlignSelf
import web.cssom.Border
import web.cssom.BoxSizing
import web.cssom.Color
import web.cssom.Cursor
import web.cssom.Display
import web.cssom.FlexDirection
import web.cssom.FlexWrap
import web.cssom.FontFamily
import web.cssom.FontWeight
import web.cssom.GridTemplateColumns
import web.cssom.JustifyContent
import web.cssom.LineStyle
import web.cssom.Padding
import web.cssom.number
import web.cssom.pct
import web.cssom.px
import web.html.ButtonType
import web.html.HTMLSelectElement

private const val MAX_SIGNING_PROFILES = 6

internal val FALLBACK_IACA_ROOTS: List<IacaRootSummaryDto> = listOf(
    IacaRootSummaryDto(
        id = "p384",
        displayName = "Classical EC (P-384)",
        algorithm = "ESP384",
        defaultDsAlgorithm = "ESP256",
        subject = "",
        issuer = "",
        notBeforeEpochSeconds = 0L,
        notAfterEpochSeconds = 0L,
        sha256Fingerprint = "",
        pemUrl = "/issuer/iaca/p384.pem",
        derUrl = "/issuer/iaca/p384.der",
        certPem = "",
    ),
    IacaRootSummaryDto(
        id = "mldsa65",
        displayName = "Post-Quantum (ML-DSA-65)",
        algorithm = "ML_DSA_65",
        defaultDsAlgorithm = "ML_DSA_65",
        subject = "",
        issuer = "",
        notBeforeEpochSeconds = 0L,
        notAfterEpochSeconds = 0L,
        sha256Fingerprint = "",
        pemUrl = "/issuer/iaca/mldsa65.pem",
        derUrl = "/issuer/iaca/mldsa65.der",
        certPem = "",
    ),
    IacaRootSummaryDto(
        id = "pqt",
        displayName = "Hybrid PQ/T (ML-DSA-65 + ES384)",
        algorithm = "ML_DSA_65_ES384",
        defaultDsAlgorithm = "ML_DSA_65_ES384",
        subject = "",
        issuer = "",
        notBeforeEpochSeconds = 0L,
        notAfterEpochSeconds = 0L,
        sha256Fingerprint = "",
        pemUrl = "/issuer/iaca/pqt.pem",
        derUrl = "/issuer/iaca/pqt.der",
        certPem = "",
    ),
)

internal val FALLBACK_SIGNING_ALGORITHMS: List<SigningAlgorithmOptionDto> = listOf(
    SigningAlgorithmOptionDto("ESP256", "ESP256 (P-256)", "ECDSA (NIST)", true, true, -9, -7, "ES256", "ES256"),
    SigningAlgorithmOptionDto("ESP384", "ESP384 (P-384)", "ECDSA (NIST)", true, true, -51, -35, "ES384", "ES384"),
    SigningAlgorithmOptionDto("ESP512", "ESP512 (P-521)", "ECDSA (NIST)", true, true, -52, -36, "ES512", "ES512"),
    SigningAlgorithmOptionDto("ESB256", "ESB256 (BrainpoolP256r1)", "ECDSA (Brainpool)", true, true, -261, -7, "ES256", "ESB256"),
    SigningAlgorithmOptionDto("ESB320", "ESB320 (BrainpoolP320r1)", "ECDSA (Brainpool)", true, true, -262, -35, "ES384", "ESB320"),
    SigningAlgorithmOptionDto("ESB384", "ESB384 (BrainpoolP384r1)", "ECDSA (Brainpool)", true, true, -263, -35, "ES384", "ESB384"),
    SigningAlgorithmOptionDto("ESB512", "ESB512 (BrainpoolP512r1)", "ECDSA (Brainpool)", true, true, -264, -36, "ES512", "ESB512"),
    SigningAlgorithmOptionDto("ED25519", "Ed25519", "EdDSA", true, true, -19, -8, "EdDSA", "Ed25519"),
    SigningAlgorithmOptionDto("ED448", "Ed448", "EdDSA", true, true, -53, -8, "EdDSA", "Ed448"),
    SigningAlgorithmOptionDto("RS256_2048", "RS256 (RSA-2048 PKCS#1)", "RSA (SD-JWT VC only)", false, true, null, null, null, "RS256"),
    SigningAlgorithmOptionDto("RS256_3072", "RS256 (RSA-3072 PKCS#1)", "RSA (SD-JWT VC only)", false, true, null, null, null, "RS256"),
    SigningAlgorithmOptionDto("RS256_4096", "RS256 (RSA-4096 PKCS#1)", "RSA (SD-JWT VC only)", false, true, null, null, null, "RS256"),
    SigningAlgorithmOptionDto("RS384_3072", "RS384 (RSA-3072 PKCS#1)", "RSA (SD-JWT VC only)", false, true, null, null, null, "RS384"),
    SigningAlgorithmOptionDto("RS384_4096", "RS384 (RSA-4096 PKCS#1)", "RSA (SD-JWT VC only)", false, true, null, null, null, "RS384"),
    SigningAlgorithmOptionDto("RS512_4096", "RS512 (RSA-4096 PKCS#1)", "RSA (SD-JWT VC only)", false, true, null, null, null, "RS512"),
    SigningAlgorithmOptionDto("PS256_2048", "PS256 (RSA-2048 PSS)", "RSA (SD-JWT VC only)", false, true, null, null, null, "PS256"),
    SigningAlgorithmOptionDto("PS256_3072", "PS256 (RSA-3072 PSS)", "RSA (SD-JWT VC only)", false, true, null, null, null, "PS256"),
    SigningAlgorithmOptionDto("PS256_4096", "PS256 (RSA-4096 PSS)", "RSA (SD-JWT VC only)", false, true, null, null, null, "PS256"),
    SigningAlgorithmOptionDto("PS384_3072", "PS384 (RSA-3072 PSS)", "RSA (SD-JWT VC only)", false, true, null, null, null, "PS384"),
    SigningAlgorithmOptionDto("PS384_4096", "PS384 (RSA-4096 PSS)", "RSA (SD-JWT VC only)", false, true, null, null, null, "PS384"),
    SigningAlgorithmOptionDto("PS512_4096", "PS512 (RSA-4096 PSS)", "RSA (SD-JWT VC only)", false, true, null, null, null, "PS512"),
    SigningAlgorithmOptionDto("ML_DSA_44", "ML-DSA-44", "Post-Quantum (ML-DSA)", true, true, -48, null, null, "ML-DSA-44"),
    SigningAlgorithmOptionDto("ML_DSA_65", "ML-DSA-65", "Post-Quantum (ML-DSA)", true, true, -49, null, null, "ML-DSA-65"),
    SigningAlgorithmOptionDto("ML_DSA_87", "ML-DSA-87", "Post-Quantum (ML-DSA)", true, true, -50, null, null, "ML-DSA-87"),
    SigningAlgorithmOptionDto("ML_DSA_44_ES256", "ML-DSA-44 + ES256", "Hybrid PQ/Traditional", true, true, -54, null, null, "ML-DSA-44-ES256"),
    SigningAlgorithmOptionDto("ML_DSA_65_ES256", "ML-DSA-65 + ES256", "Hybrid PQ/Traditional", true, true, -55, null, null, "ML-DSA-65-ES256"),
    SigningAlgorithmOptionDto("ML_DSA_65_ES384", "ML-DSA-65 + ES384", "Hybrid PQ/Traditional", true, true, -56, null, null, "ML-DSA-65-ES384"),
    SigningAlgorithmOptionDto("ML_DSA_87_ES384", "ML-DSA-87 + ES384", "Hybrid PQ/Traditional", true, true, -57, null, null, "ML-DSA-87-ES384"),
    SigningAlgorithmOptionDto("ML_DSA_44_ED25519", "ML-DSA-44 + Ed25519", "Hybrid PQ/Traditional", true, true, -58, null, null, "ML-DSA-44-Ed25519"),
)

internal val FALLBACK_DIGEST_ALGORITHMS: List<DigestAlgorithmOptionDto> = listOf(
    DigestAlgorithmOptionDto("SHA256", "SHA-256"),
    DigestAlgorithmOptionDto("SHA384", "SHA-384"),
    DigestAlgorithmOptionDto("SHA512", "SHA-512"),
)

private fun isDefaultCryptoOptions(opts: CredentialCryptoOptionsDto, isMdoc: Boolean): Boolean {
    if (opts.profiles.size != 1) return false
    val p = opts.profiles.first()
    return p.iacaRoot == "p384" &&
        p.issuerSigningAlgorithm == "ESP256" &&
        p.digestAlgorithm == "SHA256" &&
        (!isMdoc || p.coseAlgStyle == "legacy")
}

private fun nextPresetProfile(
    existing: List<CredentialSigningProfileDto>,
    isMdoc: Boolean,
): CredentialSigningProfileDto {
    val usedRoots = existing.map { it.iacaRoot }.toSet()
    return when {
        "mldsa65" !in usedRoots -> CredentialSigningProfileDto(
            iacaRoot = "mldsa65",
            issuerSigningAlgorithm = "ML_DSA_65",
            digestAlgorithm = "SHA256",
            coseAlgStyle = "fully_specified",
        )
        "pqt" !in usedRoots -> CredentialSigningProfileDto(
            iacaRoot = "pqt",
            issuerSigningAlgorithm = "ML_DSA_65_ES384",
            digestAlgorithm = "SHA384",
            coseAlgStyle = "fully_specified",
        )
        else -> CredentialSigningProfileDto(
            iacaRoot = "p384",
            issuerSigningAlgorithm = "ESP256",
            digestAlgorithm = "SHA256",
            coseAlgStyle = if (isMdoc) "legacy" else "fully_specified",
        )
    }
}

external interface CryptoOptionsProps : Props {
    var draft: CredentialClaimsDraft?
    var iacaRoots: List<IacaRootSummaryDto>?
    var signingAlgorithms: List<SigningAlgorithmOptionDto>?
    var digestAlgorithms: List<DigestAlgorithmOptionDto>?
    var onDraftChanged: (CredentialClaimsDraft) -> Unit
    var compact: Boolean?
}

/**
 * Separate collapsible card controlling one or more per-issuance signing profiles (IACA root CA,
 * Document Signer signing algorithm, digest algorithm, and for ISO mdoc non-fully-specified
 * ISO 18013-5 vs. fully-specified RFC 9864 COSE `alg` header identifier).
 *
 * When multiple profiles are configured, credentials in a batch (and across subsequent MSO
 * refreshes) are distributed round-robin across the rows.
 */
val CryptoOptionsComponent: FC<CryptoOptionsProps> = FC { props ->
    // Declare all hooks unconditionally before returning early when props.draft is null.
    var expanded by useState(true)

    val draft = props.draft ?: return@FC
    val compact = props.compact == true
    val isMdoc = draft.format == "mso_mdoc"
    val defaultProfile = CredentialSigningProfileDto(
        coseAlgStyle = if (isMdoc) "legacy" else "fully_specified",
    )
    val opts = draft.cryptoOptions
    val profiles = opts.profiles.ifEmpty { listOf(defaultProfile) }
    val modified = !isDefaultCryptoOptions(opts, isMdoc)

    val roots = props.iacaRoots?.takeIf { it.isNotEmpty() } ?: FALLBACK_IACA_ROOTS
    val allAlgs = props.signingAlgorithms?.takeIf { it.isNotEmpty() } ?: FALLBACK_SIGNING_ALGORITHMS
    val availableAlgs = allAlgs.filter { if (isMdoc) it.allowedForMdoc else it.allowedForSdJwt }
    val digests = props.digestAlgorithms?.takeIf { it.isNotEmpty() } ?: FALLBACK_DIGEST_ALGORITHMS

    val groupedAlgs = linkedMapOf<String, MutableList<SigningAlgorithmOptionDto>>()
    for (alg in availableAlgs) {
        groupedAlgs.getOrPut(alg.group) { mutableListOf() }.add(alg)
    }

    fun updateProfiles(nextProfiles: List<CredentialSigningProfileDto>) {
        props.onDraftChanged(draft.copy(cryptoOptions = CredentialCryptoOptionsDto(profiles = nextProfiles)))
    }

    fun updateProfileAt(index: Int, next: CredentialSigningProfileDto) {
        updateProfiles(profiles.mapIndexed { idx, cur -> if (idx == index) next else cur })
    }

    fun formatWireSummary(profile: CredentialSigningProfileDto): String {
        val r = roots.firstOrNull { it.id == profile.iacaRoot } ?: roots.first()
        val a = availableAlgs.firstOrNull { it.id == profile.issuerSigningAlgorithm } ?: availableAlgs.first()
        val d = digests.firstOrNull { it.id == profile.digestAlgorithm } ?: digests.first()
        return if (isMdoc) {
            val useLegacy = a.legacyCoseAlgId != null && profile.coseAlgStyle == "legacy"
            val headerAlgText = if (useLegacy) {
                "${a.legacyCoseAlgId} (${a.legacyCoseAlgName})"
            } else {
                "${a.coseAlgId} (${a.id})"
            }
            "IACA: ${r.id} \u2192 DS: ${a.id} \u2192 COSE alg: $headerAlgText \u00b7 MSO digest: ${d.label}"
        } else {
            "IACA: ${r.id} \u2192 DS: ${a.id} \u2192 JWS alg: ${a.joseAlg} \u00b7 _sd_alg: ${d.label.lowercase()}"
        }
    }

    div {
        css {
            background = Color("#1e293b")
            border = Border(1.px, LineStyle.solid, Color(if (modified) "#d97706" else if (expanded) "#3b82f6" else "#334155"))
            borderRadius = 12.px
            padding = if (compact) 12.px else 16.px
            display = Display.flex
            flexDirection = FlexDirection.column
            gap = 12.px
        }

        // Accordion header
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
                    +(if (expanded) "\u25be Cryptographic options" else "\u25b8 Cryptographic options")
                }
                if (profiles.size > 1) {
                    span {
                        css {
                            fontSize = 11.px
                            fontWeight = FontWeight.bold
                            padding = Padding(2.px, 8.px)
                            borderRadius = 999.px
                            background = Color("#1e3a8a")
                            color = Color("#93c5fd")
                        }
                        +"${profiles.size} profiles"
                    }
                }
                if (modified) {
                    span {
                        css {
                            fontSize = 11.px
                            fontWeight = FontWeight.bold
                            padding = Padding(2.px, 8.px)
                            borderRadius = 999.px
                            background = Color("#78350f")
                            color = Color("#fcd34d")
                        }
                        +"Modified"
                    }
                }
            }
            if (modified) {
                button {
                    type = "button".unsafeCast<ButtonType>()
                    css { cryptoResetButtonStyle() }
                    onClick = { e ->
                        e.stopPropagation()
                        updateProfiles(listOf(defaultProfile))
                    }
                    +"Reset"
                }
            }
        }

        if (expanded) {
            p {
                css { margin = 0.px; fontSize = 12.px; color = Color("#94a3b8") }
                +"Choose the IACA root certificate, Document Signer (DS) signing algorithm, digest algorithm, and header style for this issuance."
            }

            div {
                css {
                    display = Display.flex
                    flexDirection = FlexDirection.column
                    gap = 10.px
                }

                profiles.forEachIndexed { idx, profile ->
                    val selectedRoot = roots.firstOrNull { it.id == profile.iacaRoot } ?: roots.first()
                    val selectedAlg = availableAlgs.firstOrNull { it.id == profile.issuerSigningAlgorithm } ?: availableAlgs.first()
                    val selectedDigest = digests.firstOrNull { it.id == profile.digestAlgorithm } ?: digests.first()
                    val supportsLegacyCose = isMdoc && selectedAlg.legacyCoseAlgId != null
                    val effectiveCoseStyle = if (supportsLegacyCose && profile.coseAlgStyle == "legacy") "legacy" else "fully_specified"
                    val isRowModified = profile.iacaRoot != defaultProfile.iacaRoot ||
                        profile.issuerSigningAlgorithm != defaultProfile.issuerSigningAlgorithm ||
                        profile.digestAlgorithm != defaultProfile.digestAlgorithm ||
                        (isMdoc && effectiveCoseStyle != defaultProfile.coseAlgStyle)

                    div {
                        key = "crypto-profile-$idx"
                        css {
                            background = Color("#0f172a")
                            border = Border(1.px, LineStyle.solid, Color(if (isRowModified) "#d97706" else "#334155"))
                            borderRadius = 10.px
                            padding = 12.px
                            display = Display.flex
                            flexDirection = FlexDirection.column
                            gap = 10.px
                        }

                        if (profiles.size > 1) {
                            div {
                                css {
                                    display = Display.flex
                                    justifyContent = JustifyContent.spaceBetween
                                    alignItems = AlignItems.center
                                    gap = 8.px
                                }
                                span {
                                    css { fontSize = 12.px; fontWeight = FontWeight.bold; color = Color("#93c5fd") }
                                    +"Signing Profile #${idx + 1}"
                                }
                                button {
                                    type = "button".unsafeCast<ButtonType>()
                                    asDynamic()["aria-label"] = "Remove signing profile ${idx + 1}"
                                    css {
                                        cryptoResetButtonStyle()
                                        color = Color("#fca5a5")
                                        padding = Padding(3.px, 8.px)
                                        fontSize = 11.px
                                    }
                                    onClick = {
                                        updateProfiles(profiles.filterIndexed { i, _ -> i != idx })
                                    }
                                    +"Remove"
                                }
                            }
                        }

                        div {
                            css {
                                display = Display.grid
                                gridTemplateColumns = if (compact) "1fr".unsafeCast<GridTemplateColumns>()
                                else "repeat(2, minmax(0, 1fr))".unsafeCast<GridTemplateColumns>()
                                gap = 12.px
                                onMaxWidth(COMPACT_PHONE_BREAKPOINT_PX) {
                                    gridTemplateColumns = "1fr".unsafeCast<GridTemplateColumns>()
                                }
                            }

                            // 1. IACA Root Certificate
                            div {
                                css { display = Display.flex; flexDirection = FlexDirection.column; gap = 4.px; minWidth = 0.px }
                                label {
                                    css { fontSize = 12.px; fontWeight = FontWeight.bold; color = Color("#e2e8f0") }
                                    +"IACA Root Certificate"
                                }
                                select {
                                    value = selectedRoot.id
                                    asDynamic()["aria-label"] = "IACA root certificate"
                                    asDynamic()["data-profile-index"] = idx.toString()
                                    css { cryptoSelectStyle(profile.iacaRoot != defaultProfile.iacaRoot) }
                                    onChange = { e ->
                                        val newRootId = e.target.unsafeCast<HTMLSelectElement>().value
                                        val newRoot = roots.firstOrNull { it.id == newRootId }
                                        if (newRoot != null) {
                                            val wasUsingRootDefault = profile.issuerSigningAlgorithm == selectedRoot.defaultDsAlgorithm
                                            val nextAlgId = if (wasUsingRootDefault) newRoot.defaultDsAlgorithm else profile.issuerSigningAlgorithm
                                            val nextAlg = availableAlgs.firstOrNull { it.id == nextAlgId } ?: selectedAlg
                                            val nextStyle = if (isMdoc && nextAlg.legacyCoseAlgId != null) {
                                                if (wasUsingRootDefault) "legacy" else profile.coseAlgStyle
                                            } else {
                                                "fully_specified"
                                            }
                                            updateProfileAt(
                                                idx,
                                                profile.copy(
                                                    iacaRoot = newRoot.id,
                                                    issuerSigningAlgorithm = nextAlg.id,
                                                    coseAlgStyle = nextStyle,
                                                ),
                                            )
                                        }
                                    }
                                    roots.forEach { r ->
                                        option {
                                            key = r.id
                                            value = r.id
                                            +r.displayName
                                        }
                                    }
                                }
                            }

                            // 2. Issuer Signing Algorithm (DS)
                            div {
                                css { display = Display.flex; flexDirection = FlexDirection.column; gap = 4.px; minWidth = 0.px }
                                label {
                                    css { fontSize = 12.px; fontWeight = FontWeight.bold; color = Color("#e2e8f0") }
                                    +"Issuer Signing Algorithm (DS)"
                                }
                                select {
                                    value = selectedAlg.id
                                    asDynamic()["aria-label"] = "Issuer signing algorithm"
                                    asDynamic()["data-profile-index"] = idx.toString()
                                    css { cryptoSelectStyle(profile.issuerSigningAlgorithm != defaultProfile.issuerSigningAlgorithm) }
                                    onChange = { e ->
                                        val newAlgId = e.target.unsafeCast<HTMLSelectElement>().value
                                        val newAlg = availableAlgs.firstOrNull { it.id == newAlgId }
                                        if (newAlg != null) {
                                            val nextStyle = when {
                                                !isMdoc || newAlg.legacyCoseAlgId == null -> "fully_specified"
                                                selectedAlg.legacyCoseAlgId == null -> "legacy"
                                                else -> profile.coseAlgStyle
                                            }
                                            updateProfileAt(
                                                idx,
                                                profile.copy(
                                                    issuerSigningAlgorithm = newAlg.id,
                                                    coseAlgStyle = nextStyle,
                                                ),
                                            )
                                        }
                                    }
                                    groupedAlgs.forEach { (groupName, groupItems) ->
                                        optgroup {
                                            key = groupName
                                            label = groupName
                                            groupItems.forEach { alg ->
                                                option {
                                                    key = alg.id
                                                    value = alg.id
                                                    +alg.label
                                                }
                                            }
                                        }
                                    }
                                }
                            }

                            // 3. Digest Algorithm (per-row)
                            div {
                                css { display = Display.flex; flexDirection = FlexDirection.column; gap = 4.px; minWidth = 0.px }
                                label {
                                    css { fontSize = 12.px; fontWeight = FontWeight.bold; color = Color("#e2e8f0") }
                                    +"Digest Algorithm"
                                }
                                select {
                                    value = selectedDigest.id
                                    asDynamic()["aria-label"] = "Digest algorithm"
                                    asDynamic()["data-profile-index"] = idx.toString()
                                    css { cryptoSelectStyle(profile.digestAlgorithm != defaultProfile.digestAlgorithm) }
                                    onChange = { e ->
                                        val newDigest = e.target.unsafeCast<HTMLSelectElement>().value
                                        updateProfileAt(idx, profile.copy(digestAlgorithm = newDigest))
                                    }
                                    digests.forEach { d ->
                                        option {
                                            key = d.id
                                            value = d.id
                                            +d.label
                                        }
                                    }
                                }
                                span {
                                    css { fontSize = 11.px; color = Color("#94a3b8") }
                                    +(if (isMdoc) "MSO digestAlgorithm and valueDigests." else "SD-JWT _sd_alg disclosures.")
                                }
                            }

                            // 4. COSE alg Header Style (ISO mdoc only)
                            if (isMdoc) {
                                div {
                                    css { display = Display.flex; flexDirection = FlexDirection.column; gap = 4.px; minWidth = 0.px }
                                    label {
                                        css { fontSize = 12.px; fontWeight = FontWeight.bold; color = Color("#e2e8f0") }
                                        +"COSE alg Header"
                                    }
                                    select {
                                        value = effectiveCoseStyle
                                        disabled = !supportsLegacyCose
                                        asDynamic()["aria-label"] = "COSE algorithm header style"
                                        asDynamic()["data-profile-index"] = idx.toString()
                                        css {
                                            cryptoSelectStyle(effectiveCoseStyle != defaultProfile.coseAlgStyle)
                                            if (!supportsLegacyCose) {
                                                opacity = number(0.7)
                                                cursor = Cursor.notAllowed
                                            }
                                        }
                                        onChange = { e ->
                                            val newStyle = e.target.unsafeCast<HTMLSelectElement>().value
                                            updateProfileAt(idx, profile.copy(coseAlgStyle = newStyle))
                                        }
                                        if (supportsLegacyCose) {
                                            option {
                                                value = "legacy"
                                                +"ISO 18013-5 (${selectedAlg.legacyCoseAlgName}, alg = ${selectedAlg.legacyCoseAlgId})"
                                            }
                                            option {
                                                value = "fully_specified"
                                                +"Fully-specified RFC 9864 (${selectedAlg.id}, alg = ${selectedAlg.coseAlgId})"
                                            }
                                        } else {
                                            option {
                                                value = "fully_specified"
                                                +"Fully-specified only (alg = ${selectedAlg.coseAlgId})"
                                            }
                                        }
                                    }
                                    span {
                                        css { fontSize = 11.px; color = Color("#94a3b8") }
                                        +"Protected alg header in IssuerAuth COSE_Sign1."
                                    }
                                }
                            }
                        }
                    }
                }
            }

            if (isMdoc) {
                span {
                    css { fontSize = 11.px; color = Color("#94a3b8") }
                    +"ISO/IEC 18013-5 mdoc does not allow RSA signing algorithms and defaults to non-fully-specified COSE identifiers (ES256, ES384, ES512, EdDSA)."
                }
            }

            if (profiles.size < MAX_SIGNING_PROFILES) {
                button {
                    type = "button".unsafeCast<ButtonType>()
                    css {
                        alignSelf = AlignSelf.flexStart
                        cryptoResetButtonStyle()
                        borderColor = Color("#3b82f6")
                        color = Color("#93c5fd")
                    }
                    onClick = {
                        updateProfiles(profiles + nextPresetProfile(profiles, isMdoc))
                    }
                    +"+ Add signing profile"
                }
            }

            if (profiles.size > 1) {
                div {
                    css {
                        background = Color("rgba(217, 119, 6, 0.14)")
                        border = Border(1.px, LineStyle.solid, Color("#d97706"))
                        borderRadius = 8.px
                        padding = Padding(8.px, 12.px)
                        fontSize = 12.px
                        color = Color("#fcd34d")
                    }
                    +"Batch credentials are distributed round-robin across these ${profiles.size} signing profiles (and preserved across future MSO refreshes). The wallet must support verifying every selected algorithm."
                }
            }

            // Footer wire summary strip
            div {
                css {
                    background = Color("#0f172a")
                    border = Border(1.px, LineStyle.solid, Color("#334155"))
                    borderRadius = 8.px
                    padding = Padding(8.px, 12.px)
                    display = Display.flex
                    flexDirection = FlexDirection.column
                    gap = 4.px
                }
                profiles.forEachIndexed { idx, profile ->
                    code {
                        key = "summary-$idx"
                        css {
                            fontFamily = FontFamily.monospace
                            fontSize = 11.px
                            color = Color("#93c5fd")
                        }
                        val prefix = if (profiles.size > 1) "#${idx + 1}: " else ""
                        +"$prefix${formatWireSummary(profile)}"
                    }
                }
            }
        }
    }
}

private fun PropertiesBuilder.cryptoSelectStyle(modified: Boolean = false) {
    background = Color("#1e293b")
    color = Color("#f1f5f9")
    border = Border(1.px, LineStyle.solid, Color(if (modified) "#d97706" else "#475569"))
    borderRadius = 7.px
    padding = Padding(7.px, 10.px)
    fontSize = 13.px
    width = 100.pct
    boxSizing = BoxSizing.borderBox
}

private fun PropertiesBuilder.cryptoResetButtonStyle() {
    background = Color("#0f172a")
    color = Color("#e2e8f0")
    border = Border(1.px, LineStyle.solid, Color("#475569"))
    borderRadius = 6.px
    padding = Padding(5.px, 10.px)
    fontSize = 12.px
    fontWeight = FontWeight.bold
    cursor = Cursor.pointer
}
