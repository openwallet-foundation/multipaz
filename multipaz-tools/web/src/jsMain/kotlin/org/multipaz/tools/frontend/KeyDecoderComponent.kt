@file:OptIn(kotlin.time.ExperimentalTime::class)
package org.multipaz.tools.frontend

import emotion.react.css
import react.FC
import react.dom.html.ReactHTML.button
import react.dom.html.ReactHTML.div
import react.dom.html.ReactHTML.h2
import react.dom.html.ReactHTML.h3
import react.dom.html.ReactHTML.input
import react.dom.html.ReactHTML.label
import react.dom.html.ReactHTML.p
import react.dom.html.ReactHTML.pre
import react.dom.html.ReactHTML.span
import react.dom.html.ReactHTML.textarea
import react.useEffectOnce
import react.useEffectWithCleanup
import react.useRef
import react.useState
import web.cssom.*
import web.file.File
import web.file.FileReader
import web.html.InputType
import js.typedarrays.Int8Array
import js.typedarrays.toByteArray
import kotlinx.browser.window
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.launch
import kotlinx.io.bytestring.ByteString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.EcPublicKey
import org.multipaz.crypto.EcPrivateKey
import org.multipaz.crypto.HybridKemPrivateKey
import org.multipaz.crypto.HybridKemPublicKey
import org.multipaz.crypto.HybridPrivateKey
import org.multipaz.crypto.HybridPublicKey
import org.multipaz.crypto.EcPublicKeyDoubleCoordinate
import org.multipaz.crypto.EcPublicKeyOkp
import org.multipaz.crypto.Pkcs12
import org.multipaz.crypto.PublicKey
import org.multipaz.crypto.PrivateKey
import org.multipaz.crypto.RsaPublicKey
import org.multipaz.crypto.RsaPrivateKey
import org.multipaz.crypto.MlDsaPublicKey
import org.multipaz.crypto.MlDsaPrivateKey
import org.multipaz.crypto.MlKemPublicKey
import org.multipaz.crypto.MlKemPrivateKey
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.secureZero
import org.multipaz.cose.CoseKey
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.Cdn
import org.multipaz.util.toHex

internal data class ParsedKeyData(
    val privateKey: PrivateKey?,
    val publicKey: PublicKey,
    val publicReps: FormattedKeyRepresentations,
    val privateReps: FormattedKeyRepresentations?
)

val KeyDecoderComponent = FC {
    var rawInput by useState("")
    var parsedKey by useState<ParsedKeyData?>(null)
    val parsedKeyRef = useRef<PrivateKey>(null)
    val isMountedRef = useRef(true)
    var parseError by useState("")
    var privateKeyTab by useState("jwk")
    var publicKeyTab by useState("jwk")
    var copyPrivateKeySuccess by useState(false)
    var copyPublicKeySuccess by useState(false)

    // PKCS#12 Import Modal State
    var pendingP12Bytes by useState<ByteArray?>(null)
    var isPassphraseModalOpen by useState(false)

    useEffectWithCleanup(Unit) {
        isMountedRef.current = true
        onCleanup {
            isMountedRef.current = false
            parsedKeyRef.current?.close()
            parsedKeyRef.current = null
        }
    }

    fun replaceParsedKey(newData: ParsedKeyData?) {
        val prev = parsedKeyRef.current
        if (prev != null && prev !== newData?.privateKey) {
            prev.close()
        }
        parsedKeyRef.current = newData?.privateKey
        parsedKey = newData
    }

    fun displayPkcs12Key(p12: Pkcs12) {
        mainScope.launch {
            try {
                val priv = p12.privateKey
                val pub = priv.publicKey
                val pubReps = formatPublicKeyForDisplay(pub)
                val privReps = formatPrivateKeyForDisplay(priv)
                if (isMountedRef.current != true) {
                    priv.close()
                    return@launch
                }
                rawInput = privReps.jwkPretty ?: privReps.pem ?: pubReps.jwkPretty ?: ""
                replaceParsedKey(
                    ParsedKeyData(
                        privateKey = priv,
                        publicKey = pub,
                        publicReps = pubReps,
                        privateReps = privReps
                    )
                )
                parseError = ""
            } catch (e: CancellationException) {
                p12.privateKey.close()
                throw e
            } catch (e: Exception) {
                p12.privateKey.close()
                parseError = "Error decoding PKCS#12 key: " + (e.message ?: "Unknown error")
                replaceParsedKey(null)
            }
        }
    }

    fun decodeKey(inputStr: String) {
        mainScope.launch {
            var decodedPriv: PrivateKey? = null
            try {
                val cleanInput = inputStr.trim()
                if (cleanInput.isEmpty()) {
                    replaceParsedKey(null)
                    parseError = ""
                    return@launch
                }

                var pubKey: PublicKey? = null

                // 1. JWK JSON
                if (cleanInput.startsWith("{")) {
                    val jsonObj = Json.parseToJsonElement(cleanInput).jsonObject
                    if (jsonObj.containsKey("d") || jsonObj.containsKey("priv")) {
                        decodedPriv = PrivateKey.fromJwk(jsonObj)
                        pubKey = decodedPriv.publicKey
                    } else {
                        pubKey = PublicKey.fromJwk(jsonObj)
                    }
                }
                // 2. PEM Format
                else if (cleanInput.contains("-----BEGIN")) {
                    if (cleanInput.contains("PRIVATE KEY")) {
                        try {
                            decodedPriv = parsePrivateKeyFromPemWithPublicKey(cleanInput)
                            pubKey = decodedPriv.publicKey
                        } catch (e: Exception) {
                            throw IllegalArgumentException("Failed to decode Private Key PEM: " + (e.message ?: "Invalid PEM"), e)
                        }
                    } else {
                        pubKey = PublicKey.fromPem(cleanInput)
                    }
                }
                // 3. COSE Key / CBOR / CDN / Hex / Base64
                else {
                    val dataItem = try {
                        Cdn.parse(cleanInput)
                    } catch (_: Exception) {
                        val bytes = decodeInputToBytes(cleanInput)
                        Cbor.decode(ByteString(bytes))
                    }
                    val coseKey = CoseKey.fromDataItem(dataItem)
                    decodedPriv = try {
                        coseKey.privateKey
                    } catch (_: Exception) {
                        null
                    }
                    pubKey = decodedPriv?.publicKey ?: coseKey.publicKey
                }

                val targetPubKey = pubKey ?: error("Failed to parse Public Key")
                val pubReps = formatPublicKeyForDisplay(targetPubKey)
                val privReps = decodedPriv?.let { formatPrivateKeyForDisplay(it) }
                if (isMountedRef.current != true) {
                    decodedPriv?.close()
                    return@launch
                }

                replaceParsedKey(
                    ParsedKeyData(
                        privateKey = decodedPriv,
                        publicKey = targetPubKey,
                        publicReps = pubReps,
                        privateReps = privReps
                    )
                )
                decodedPriv = null
                parseError = ""
                updateUrlHashPayload(cleanInput)
            } catch (e: CancellationException) {
                decodedPriv?.close()
                throw e
            } catch (e: Exception) {
                decodedPriv?.close()
                parseError = "Error decoding key: " + (e.message ?: "Unknown error")
                replaceParsedKey(null)
            }
        }
    }

    useEffectOnce {
        val hashPayload = getUrlHashPayload()
        if (hashPayload.isNotEmpty()) {
            rawInput = hashPayload
            decodeKey(hashPayload)
        }
    }

    div {
        css {
            background = Color("#1e293b")
            borderRadius = 16.px
            border = Border(1.px, LineStyle.solid, Color("#334155"))
            padding = 32.px
        }

        h2 {
            css {
                fontSize = 1.8.rem
                fontWeight = FontWeight.bold
                margin = Margin(0.px, 0.px, 16.px, 0.px)
                color = Color("#f8fafc")
            }
            +"Key Decoder"
        }

        if (parsedKey != null || parseError.isNotEmpty()) {
            button {
                css {
                    padding = Padding(10.px, 20.px)
                    fontSize = 14.px
                    fontWeight = FontWeight.bold
                    backgroundColor = Color("#334155")
                    color = Color("#f1f5f9")
                    border = None.none
                    borderRadius = 8.px
                    cursor = Cursor.pointer
                    marginBottom = 24.px
                    hover {
                        backgroundColor = Color("#475569")
                    }
                }
                onClick = {
                    parsedKey = null
                    parseError = ""
                    updateUrlHashPayload("")
                }
                +"← Back to Input"
            }

            if (parseError.isNotEmpty()) {
                div {
                    css {
                        marginTop = 24.px
                        color = Color("#ef4444")
                        fontWeight = FontWeight.bold
                        background = Color("#7f1d1d")
                        padding = Padding(12.px, 16.px)
                        borderRadius = 8.px
                        border = Border(1.px, LineStyle.solid, Color("#fca5a5"))
                    }
                    +parseError
                }
            }

            parsedKey?.let { keyData ->
                val pubKey = keyData.publicKey
                val privKey = keyData.privateKey

                div {
                    css {
                        marginTop = 24.px
                        display = Display.flex
                        flexDirection = FlexDirection.column
                        gap = 24.px
                    }

                    // Card 1: Key Metadata & Capabilities
                    div {
                        css {
                            background = Color("#0f172a")
                            border = Border(1.px, LineStyle.solid, Color("#334155"))
                            borderRadius = 12.px
                            padding = 24.px
                            display = Display.flex
                            flexDirection = FlexDirection.column
                            gap = 16.px
                        }

                        div {
                            css {
                                display = Display.flex
                                justifyContent = JustifyContent.spaceBetween
                                alignItems = AlignItems.center
                                borderBottom = Border(1.px, LineStyle.solid, Color("#1e293b"))
                                paddingBottom = 12.px
                            }
                            h3 {
                                css {
                                    margin = 0.px
                                    fontSize = 1.3.rem
                                    color = Color("#f1f5f9")
                                }
                                +"Key Information"
                            }
                            span {
                                css {
                                    fontSize = 12.px
                                    fontWeight = FontWeight.bold
                                    backgroundColor = Color(if (privKey != null) "#8b5cf6" else "#3b82f6")
                                    color = Color("#ffffff")
                                    padding = Padding(4.px, 10.px)
                                    borderRadius = 20.px
                                }
                                +(if (privKey != null) "Private Key" else "Public Key")
                            }
                        }

                        div {
                            css {
                                display = Display.grid
                                gridTemplateColumns = "repeat(auto-fit, minmax(200px, 1fr))".unsafeCast<GridTemplateColumns>()
                                gap = 16.px
                            }

                            when (pubKey) {
                                is EcPublicKey -> {
                                    val curve = pubKey.curve
                                    div {
                                        span { css { display = Display.block; color = Color("#64748b"); fontSize = 11.px; fontWeight = FontWeight.bold }; +"KEY TYPE / CURVE" }
                                        span { css { color = Color("#38bdf8"); fontWeight = FontWeight.bold; fontSize = 15.px }; +"EC (${curve.name})" }
                                    }
                                    div {
                                        span { css { display = Display.block; color = Color("#64748b"); fontSize = 11.px; fontWeight = FontWeight.bold }; +"KEY SIZE" }
                                        span { css { color = Color("#f1f5f9"); fontSize = 15.px }; +"${curve.bitSize} bits" }
                                    }
                                    div {
                                        span { css { display = Display.block; color = Color("#64748b"); fontSize = 11.px; fontWeight = FontWeight.bold }; +"SIGNING" }
                                        span { css { color = Color(if (curve.supportsSigning) "#10b981" else "#ef4444"); fontSize = 15.px; fontWeight = FontWeight.bold }; +(if (curve.supportsSigning) "Supported" else "Not Supported") }
                                    }
                                    div {
                                        span { css { display = Display.block; color = Color("#64748b"); fontSize = 11.px; fontWeight = FontWeight.bold }; +"KEY AGREEMENT" }
                                        span { css { color = Color(if (curve.supportsKeyAgreement) "#10b981" else "#ef4444"); fontSize = 15.px; fontWeight = FontWeight.bold }; +(if (curve.supportsKeyAgreement) "Supported" else "Not Supported") }
                                    }
                                }
                                is RsaPublicKey -> {
                                    val bitSize = pubKey.modulus.size * 8
                                    div {
                                        span { css { display = Display.block; color = Color("#64748b"); fontSize = 11.px; fontWeight = FontWeight.bold }; +"KEY TYPE" }
                                        span { css { color = Color("#38bdf8"); fontWeight = FontWeight.bold; fontSize = 15.px }; +"RSA" }
                                    }
                                    div {
                                        span { css { display = Display.block; color = Color("#64748b"); fontSize = 11.px; fontWeight = FontWeight.bold }; +"KEY SIZE" }
                                        span { css { color = Color("#f1f5f9"); fontSize = 15.px }; +"$bitSize bits" }
                                    }
                                    div {
                                        span { css { display = Display.block; color = Color("#64748b"); fontSize = 11.px; fontWeight = FontWeight.bold }; +"SIGNING" }
                                        span { css { color = Color("#10b981"); fontSize = 15.px; fontWeight = FontWeight.bold }; +"Supported (RS/PS)" }
                                    }
                                    div {
                                        span { css { display = Display.block; color = Color("#64748b"); fontSize = 11.px; fontWeight = FontWeight.bold }; +"KEY AGREEMENT" }
                                        span { css { color = Color("#ef4444"); fontSize = 15.px; fontWeight = FontWeight.bold }; +"Not Supported" }
                                    }
                                }
                                is MlDsaPublicKey -> {
                                    div {
                                        span { css { display = Display.block; color = Color("#64748b"); fontSize = 11.px; fontWeight = FontWeight.bold }; +"KEY TYPE / ALGORITHM" }
                                        span { css { color = Color("#38bdf8"); fontWeight = FontWeight.bold; fontSize = 15.px }; +"ML-DSA (${pubKey.algorithm.name})" }
                                    }
                                    div {
                                        span { css { display = Display.block; color = Color("#64748b"); fontSize = 11.px; fontWeight = FontWeight.bold }; +"PUBLIC KEY SIZE" }
                                        span { css { color = Color("#f1f5f9"); fontSize = 15.px }; +"${pubKey.encoded.size} bytes" }
                                    }
                                    div {
                                        span { css { display = Display.block; color = Color("#64748b"); fontSize = 11.px; fontWeight = FontWeight.bold }; +"SIGNING" }
                                        span { css { color = Color("#10b981"); fontSize = 15.px; fontWeight = FontWeight.bold }; +"Supported (FIPS 204)" }
                                    }
                                    div {
                                        span { css { display = Display.block; color = Color("#64748b"); fontSize = 11.px; fontWeight = FontWeight.bold }; +"CATEGORY" }
                                        span {
                                            css { color = Color("#38bdf8"); fontSize = 15.px; fontWeight = FontWeight.bold }
                                            +when (pubKey.algorithm) {
                                                Algorithm.ML_DSA_44 -> "NIST Level 2 (Post-Quantum)"
                                                Algorithm.ML_DSA_65 -> "NIST Level 3 (Post-Quantum)"
                                                Algorithm.ML_DSA_87 -> "NIST Level 5 (Post-Quantum)"
                                                else -> "Post-Quantum"
                                            }
                                        }
                                    }
                                }
                                is HybridPublicKey -> {
                                    div {
                                        span { css { display = Display.block; color = Color("#64748b"); fontSize = 11.px; fontWeight = FontWeight.bold }; +"KEY TYPE / ALGORITHM" }
                                        span { css { color = Color("#38bdf8"); fontWeight = FontWeight.bold; fontSize = 15.px }; +"Hybrid (${pubKey.algorithm.name})" }
                                    }
                                    div {
                                        span { css { display = Display.block; color = Color("#64748b"); fontSize = 11.px; fontWeight = FontWeight.bold }; +"PUBLIC KEY SIZE" }
                                        span { css { color = Color("#f1f5f9"); fontSize = 15.px }; +"${pubKey.encoded.size} bytes" }
                                    }
                                    div {
                                        span { css { display = Display.block; color = Color("#64748b"); fontSize = 11.px; fontWeight = FontWeight.bold }; +"SIGNING" }
                                        span { css { color = Color("#10b981"); fontSize = 15.px; fontWeight = FontWeight.bold }; +"Supported (Composite PQ/T)" }
                                    }
                                    div {
                                        span { css { display = Display.block; color = Color("#64748b"); fontSize = 11.px; fontWeight = FontWeight.bold }; +"CATEGORY" }
                                        span {
                                            css { color = Color("#38bdf8"); fontSize = 15.px; fontWeight = FontWeight.bold }
                                            +when (pubKey.algorithm) {
                                                Algorithm.ML_DSA_44_ES256,
                                                Algorithm.ML_DSA_44_ED25519 -> "NIST Level 2 (PQ/T Hybrid)"
                                                Algorithm.ML_DSA_65_ES256,
                                                Algorithm.ML_DSA_65_ES384 -> "NIST Level 3 (PQ/T Hybrid)"
                                                Algorithm.ML_DSA_87_ES384 -> "NIST Level 5 (PQ/T Hybrid)"
                                                else -> "PQ/T Hybrid"
                                            }
                                        }
                                    }
                                }
                            is MlKemPublicKey -> {
                                    div {
                                        span { css { display = Display.block; color = Color("#64748b"); fontSize = 11.px; fontWeight = FontWeight.bold }; +"KEY TYPE / ALGORITHM" }
                                        span { css { color = Color("#38bdf8"); fontWeight = FontWeight.bold; fontSize = 15.px }; +"ML-KEM (${pubKey.algorithm.name})" }
                                    }
                                    div {
                                        span { css { display = Display.block; color = Color("#64748b"); fontSize = 11.px; fontWeight = FontWeight.bold }; +"PUBLIC KEY SIZE" }
                                        span { css { color = Color("#f1f5f9"); fontSize = 15.px }; +"${pubKey.encoded.size} bytes" }
                                    }
                                    div {
                                        span { css { display = Display.block; color = Color("#64748b"); fontSize = 11.px; fontWeight = FontWeight.bold }; +"KEY ENCAPSULATION" }
                                        span { css { color = Color("#10b981"); fontSize = 15.px; fontWeight = FontWeight.bold }; +"Supported (FIPS 203)" }
                                    }
                                    div {
                                        span { css { display = Display.block; color = Color("#64748b"); fontSize = 11.px; fontWeight = FontWeight.bold }; +"CATEGORY" }
                                        span {
                                            css { color = Color("#38bdf8"); fontSize = 15.px; fontWeight = FontWeight.bold }
                                            +when (pubKey.algorithm) {
                                                Algorithm.ML_KEM_512 -> "NIST Level 1 (Post-Quantum)"
                                                Algorithm.ML_KEM_768 -> "NIST Level 3 (Post-Quantum)"
                                                Algorithm.ML_KEM_1024 -> "NIST Level 5 (Post-Quantum)"
                                                else -> "Post-Quantum"
                                            }
                                        }
                                    }
                                }
                            is HybridKemPublicKey -> {
                                div {
                                    span { css { display = Display.block; color = Color("#64748b"); fontSize = 11.px; fontWeight = FontWeight.bold }; +"KEY TYPE / ALGORITHM" }
                                    span { css { color = Color("#38bdf8"); fontWeight = FontWeight.bold; fontSize = 15.px }; +"Hybrid KEM (${pubKey.algorithm.name})" }
                                }
                                div {
                                    span { css { display = Display.block; color = Color("#64748b"); fontSize = 11.px; fontWeight = FontWeight.bold }; +"PUBLIC KEY SIZE" }
                                    span { css { color = Color("#f1f5f9"); fontSize = 15.px }; +"${pubKey.encoded.size} bytes" }
                                }
                                div {
                                    span { css { display = Display.block; color = Color("#64748b"); fontSize = 11.px; fontWeight = FontWeight.bold }; +"KEY ENCAPSULATION" }
                                    span { css { color = Color("#10b981"); fontSize = 15.px; fontWeight = FontWeight.bold }; +"Supported (PQ/T Hybrid KEM)" }
                                }
                                div {
                                    span { css { display = Display.block; color = Color("#64748b"); fontSize = 11.px; fontWeight = FontWeight.bold }; +"CATEGORY" }
                                    span {
                                        css { color = Color("#38bdf8"); fontSize = 15.px; fontWeight = FontWeight.bold }
                                        +when (pubKey.algorithm) {
                                            Algorithm.MLKEM768_P256,
                                            Algorithm.MLKEM768_X25519 -> "NIST Level 3 (PQ/T Hybrid KEM)"
                                            Algorithm.MLKEM1024_P384 -> "NIST Level 5 (PQ/T Hybrid KEM)"
                                            else -> "PQ/T Hybrid KEM"
                                        }
                                    }
                                }
                            }
                            }
                        }
                    }

                    // Card 2: Key Parameters & Coordinates
                    div {
                        css {
                            background = Color("#0f172a")
                            border = Border(1.px, LineStyle.solid, Color("#334155"))
                            borderRadius = 12.px
                            padding = 24.px
                            display = Display.flex
                            flexDirection = FlexDirection.column
                            gap = 16.px
                        }

                        h3 {
                            css {
                                margin = 0.px
                                fontSize = 1.3.rem
                                color = Color("#f1f5f9")
                                borderBottom = Border(1.px, LineStyle.solid, Color("#1e293b"))
                                paddingBottom = 12.px
                            }
                            +"Key Parameters & Coordinates"
                        }

                        when (pubKey) {
                            is EcPublicKey -> {
                                val coordsString = when (pubKey) {
                                    is EcPublicKeyDoubleCoordinate -> "X: ${pubKey.x.toHex()}\nY: ${pubKey.y.toHex()}"
                                    is EcPublicKeyOkp -> "X: ${pubKey.x.toHex()}"
                                }

                                div {
                                    span { css { color = Color("#64748b"); fontWeight = FontWeight.bold; fontSize = 12.px; textTransform = TextTransform.uppercase }; +"Public Key Coordinates" }
                                    pre {
                                        css {
                                            background = Color("#1e293b")
                                            padding = 16.px
                                            borderRadius = 8.px
                                            fontFamily = FontFamily.monospace
                                            fontSize = 12.px
                                            color = Color("#38bdf8")
                                            marginTop = 8.px
                                            overflowX = "auto".unsafeCast<Overflow>()
                                            border = Border(1.px, LineStyle.solid, Color("#334155"))
                                        }
                                        +coordsString
                                    }
                                }

                                if (privKey is EcPrivateKey) {
                                    val dString = "d: ${privKey.d.toLowerHex()}"
                                    div {
                                        span { css { color = Color("#64748b"); fontWeight = FontWeight.bold; fontSize = 12.px; textTransform = TextTransform.uppercase }; +"Private Key Parameter (d)" }
                                        pre {
                                            css {
                                                background = Color("#1e293b")
                                                padding = 16.px
                                                borderRadius = 8.px
                                                fontFamily = FontFamily.monospace
                                                fontSize = 12.px
                                                color = Color("#34d399")
                                                marginTop = 8.px
                                                overflowX = "auto".unsafeCast<Overflow>()
                                                border = Border(1.px, LineStyle.solid, Color("#334155"))
                                            }
                                            +dString
                                        }
                                    }
                                }
                            }
                            is RsaPublicKey -> {
                                val nString = "n (Modulus, ${pubKey.modulus.size * 8} bits):\n${pubKey.modulus.toHex()}"
                                val eString = "e (Public Exponent):\n${pubKey.publicExponent.toHex()}"
                                div {
                                    span { css { color = Color("#64748b"); fontWeight = FontWeight.bold; fontSize = 12.px; textTransform = TextTransform.uppercase }; +"Public Modulus (n)" }
                                    pre {
                                        css {
                                            background = Color("#1e293b")
                                            padding = 16.px
                                            borderRadius = 8.px
                                            fontFamily = FontFamily.monospace
                                            fontSize = 12.px
                                            color = Color("#38bdf8")
                                            marginTop = 8.px
                                            overflowX = "auto".unsafeCast<Overflow>()
                                            border = Border(1.px, LineStyle.solid, Color("#334155"))
                                        }
                                        +nString
                                    }
                                }
                                div {
                                    span { css { color = Color("#64748b"); fontWeight = FontWeight.bold; fontSize = 12.px; textTransform = TextTransform.uppercase }; +"Public Exponent (e)" }
                                    pre {
                                        css {
                                            background = Color("#1e293b")
                                            padding = 16.px
                                            borderRadius = 8.px
                                            fontFamily = FontFamily.monospace
                                            fontSize = 12.px
                                            color = Color("#38bdf8")
                                            marginTop = 8.px
                                            overflowX = "auto".unsafeCast<Overflow>()
                                            border = Border(1.px, LineStyle.solid, Color("#334155"))
                                        }
                                        +eString
                                    }
                                }
                                if (privKey is RsaPrivateKey) {
                                    val dString = "d (Private Exponent):\n${privKey.privateExponent.toLowerHex()}"
                                    div {
                                        span { css { color = Color("#64748b"); fontWeight = FontWeight.bold; fontSize = 12.px; textTransform = TextTransform.uppercase }; +"Private Exponent (d)" }
                                        pre {
                                            css {
                                                background = Color("#1e293b")
                                                padding = 16.px
                                                borderRadius = 8.px
                                                fontFamily = FontFamily.monospace
                                                fontSize = 12.px
                                                color = Color("#34d399")
                                                marginTop = 8.px
                                                overflowX = "auto".unsafeCast<Overflow>()
                                                border = Border(1.px, LineStyle.solid, Color("#334155"))
                                            }
                                            +dString
                                        }
                                    }
                                    val pBytes = privKey.p
                                    val qBytes = privKey.q
                                    if (pBytes != null && qBytes != null) {
                                        val primesString = "p:\n${pBytes.toLowerHex()}\n\nq:\n${qBytes.toLowerHex()}"
                                        div {
                                            span { css { color = Color("#64748b"); fontWeight = FontWeight.bold; fontSize = 12.px; textTransform = TextTransform.uppercase }; +"Prime Factors (p, q)" }
                                            pre {
                                                css {
                                                    background = Color("#1e293b")
                                                    padding = 16.px
                                                    borderRadius = 8.px
                                                    fontFamily = FontFamily.monospace
                                                    fontSize = 12.px
                                                    color = Color("#34d399")
                                                    marginTop = 8.px
                                                    overflowX = "auto".unsafeCast<Overflow>()
                                                    border = Border(1.px, LineStyle.solid, Color("#334155"))
                                                }
                                                +primesString
                                            }
                                        }
                                    }
                                }
                            }
                            is MlDsaPublicKey -> {
                                div {
                                    span { css { color = Color("#64748b"); fontWeight = FontWeight.bold; fontSize = 12.px; textTransform = TextTransform.uppercase }; +"Public Key (pk, ${pubKey.encoded.size} bytes)" }
                                    pre {
                                        css {
                                            background = Color("#1e293b")
                                            padding = 16.px
                                            borderRadius = 8.px
                                            fontFamily = FontFamily.monospace
                                            fontSize = 12.px
                                            color = Color("#38bdf8")
                                            marginTop = 8.px
                                            overflowX = "auto".unsafeCast<Overflow>()
                                            border = Border(1.px, LineStyle.solid, Color("#334155"))
                                        }
                                        +pubKey.encoded.toHex()
                                    }
                                }
                                if (privKey is MlDsaPrivateKey) {
                                    val (encodedSize, encodedHex) = formatPrivateKeyBytes(privKey.encoded)
                                    div {
                                        span { css { color = Color("#64748b"); fontWeight = FontWeight.bold; fontSize = 12.px; textTransform = TextTransform.uppercase }; +"Private Key (sk, $encodedSize bytes)" }
                                        pre {
                                            css {
                                                background = Color("#1e293b")
                                                padding = 16.px
                                                borderRadius = 8.px
                                                fontFamily = FontFamily.monospace
                                                fontSize = 12.px
                                                color = Color("#34d399")
                                                marginTop = 8.px
                                                overflowX = "auto".unsafeCast<Overflow>()
                                                border = Border(1.px, LineStyle.solid, Color("#334155"))
                                            }
                                            +encodedHex
                                        }
                                    }
                                }
                            }
                            is HybridPublicKey -> {
                                div {
                                    span { css { color = Color("#64748b"); fontWeight = FontWeight.bold; fontSize = 12.px; textTransform = TextTransform.uppercase }; +"Composite Public Key (${pubKey.encoded.size} bytes)" }
                                    pre {
                                        css {
                                            background = Color("#1e293b")
                                            padding = 16.px
                                            borderRadius = 8.px
                                            fontFamily = FontFamily.monospace
                                            fontSize = 12.px
                                            color = Color("#38bdf8")
                                            marginTop = 8.px
                                            overflowX = "auto".unsafeCast<Overflow>()
                                            border = Border(1.px, LineStyle.solid, Color("#334155"))
                                        }
                                        +pubKey.encoded.toHex()
                                    }
                                }
                                if (privKey is HybridPrivateKey) {
                                    val (encodedSize, encodedHex) = formatPrivateKeyBytes(privKey.encoded)
                                    div {
                                        span { css { color = Color("#64748b"); fontWeight = FontWeight.bold; fontSize = 12.px; textTransform = TextTransform.uppercase }; +"Composite Private Key ($encodedSize bytes)" }
                                        pre {
                                            css {
                                                background = Color("#1e293b")
                                                padding = 16.px
                                                borderRadius = 8.px
                                                fontFamily = FontFamily.monospace
                                                fontSize = 12.px
                                                color = Color("#34d399")
                                                marginTop = 8.px
                                                overflowX = "auto".unsafeCast<Overflow>()
                                                border = Border(1.px, LineStyle.solid, Color("#334155"))
                                            }
                                            +encodedHex
                                        }
                                    }
                                }
                            }
                            is MlKemPublicKey -> {
                                div {
                                    span { css { color = Color("#64748b"); fontWeight = FontWeight.bold; fontSize = 12.px; textTransform = TextTransform.uppercase }; +"Encapsulation Key (ek, ${pubKey.encoded.size} bytes)" }
                                    pre {
                                        css {
                                            background = Color("#1e293b")
                                            padding = 16.px
                                            borderRadius = 8.px
                                            fontFamily = FontFamily.monospace
                                            fontSize = 12.px
                                            color = Color("#38bdf8")
                                            marginTop = 8.px
                                            overflowX = "auto".unsafeCast<Overflow>()
                                            border = Border(1.px, LineStyle.solid, Color("#334155"))
                                        }
                                        +pubKey.encoded.toHex()
                                    }
                                }
                                if (privKey is MlKemPrivateKey) {
                                    val (encodedSize, encodedHex) = formatPrivateKeyBytes(privKey.encoded)
                                    div {
                                        span { css { color = Color("#64748b"); fontWeight = FontWeight.bold; fontSize = 12.px; textTransform = TextTransform.uppercase }; +"Decapsulation Key (dk, $encodedSize bytes)" }
                                        pre {
                                            css {
                                                background = Color("#1e293b")
                                                padding = 16.px
                                                borderRadius = 8.px
                                                fontFamily = FontFamily.monospace
                                                fontSize = 12.px
                                                color = Color("#34d399")
                                                marginTop = 8.px
                                                overflowX = "auto".unsafeCast<Overflow>()
                                                border = Border(1.px, LineStyle.solid, Color("#334155"))
                                            }
                                            +encodedHex
                                        }
                                    }
                                }
                            }
                            is HybridKemPublicKey -> {
                                div {
                                    span { css { color = Color("#64748b"); fontWeight = FontWeight.bold; fontSize = 12.px; textTransform = TextTransform.uppercase }; +"Encapsulation Key (ek, ${pubKey.encoded.size} bytes)" }
                                    pre {
                                        css {
                                            background = Color("#1e293b")
                                            padding = 16.px
                                            borderRadius = 8.px
                                            fontFamily = FontFamily.monospace
                                            fontSize = 12.px
                                            color = Color("#38bdf8")
                                            marginTop = 8.px
                                            overflowX = "auto".unsafeCast<Overflow>()
                                            border = Border(1.px, LineStyle.solid, Color("#334155"))
                                        }
                                        +pubKey.encoded.toHex()
                                    }
                                }
                                if (privKey is HybridKemPrivateKey && privKey.hasSeed) {
                                    val (encodedSize, encodedHex) = formatPrivateKeyBytes(privKey.encoded)
                                    div {
                                        span { css { color = Color("#64748b"); fontWeight = FontWeight.bold; fontSize = 12.px; textTransform = TextTransform.uppercase }; +"Private Key / Seed ($encodedSize bytes)" }
                                        pre {
                                            css {
                                                background = Color("#1e293b")
                                                padding = 16.px
                                                borderRadius = 8.px
                                                fontFamily = FontFamily.monospace
                                                fontSize = 12.px
                                                color = Color("#34d399")
                                                marginTop = 8.px
                                                overflowX = "auto".unsafeCast<Overflow>()
                                                border = Border(1.px, LineStyle.solid, Color("#334155"))
                                            }
                                            +encodedHex
                                        }
                                    }
                                }
                            }
                        }
                    }

                    // Card 3 & 4: Encoded Representations (Public & Private Keys)
                    div {
                        css {
                            display = Display.grid
                            gridTemplateColumns = (if (privKey != null) "repeat(auto-fit, minmax(min(100%, 280px), 1fr))" else "1fr").unsafeCast<GridTemplateColumns>()
                            gap = 24.px
                        }

                        // Public Key Representations
                        div {
                            css {
                                background = Color("#0f172a")
                                border = Border(1.px, LineStyle.solid, Color("#334155"))
                                borderRadius = 12.px
                                padding = 24.px
                                display = Display.flex
                                flexDirection = FlexDirection.column
                                gap = 16.px
                            }
                            h3 {
                                css { margin = 0.px; fontSize = 1.3.rem; color = Color("#f1f5f9") }
                                +"Public Key Representations"
                            }

                            div {
                                css {
                                    display = Display.flex
                                    gap = 8.px
                                    background = Color("#1e293b")
                                    padding = 4.px
                                    borderRadius = 8.px
                                }
                                listOf(
                                    "jwk" to "JWK (JSON)",
                                    "cose" to "COSE Hex",
                                    "diagnostic" to "CDN",
                                    "pem" to "PEM"
                                ).forEach { (tabId, tabTitle) ->
                                    button {
                                        css {
                                            padding = Padding(6.px, 12.px)
                                            border = None.none
                                            borderRadius = 6.px
                                            fontSize = 12.px
                                            fontWeight = FontWeight.bold
                                            cursor = Cursor.pointer
                                            if (publicKeyTab == tabId) {
                                                background = Color("#3b82f6")
                                                color = Color("#ffffff")
                                            } else {
                                                background = Color("transparent")
                                                color = Color("#94a3b8")
                                                hover { color = Color("#f1f5f9") }
                                            }
                                        }
                                        onClick = { publicKeyTab = tabId; copyPublicKeySuccess = false }
                                        +tabTitle
                                    }
                                }
                            }

                            val pubContent = when (publicKeyTab) {
                                "jwk" -> keyData.publicReps.jwkPretty
                                "cose" -> keyData.publicReps.coseHex
                                "diagnostic" -> keyData.publicReps.cdn
                                else -> keyData.publicReps.pem
                            }
                            val pubUnavailableReason = when (publicKeyTab) {
                                "jwk" -> keyData.publicReps.jwkUnavailableReason
                                "cose", "diagnostic" -> keyData.publicReps.coseUnavailableReason
                                else -> keyData.publicReps.pemUnavailableReason
                            }

                            if (pubContent != null) {
                                textarea {
                                    css {
                                        width = 100.pct
                                        height = 240.px
                                        background = Color("#1e293b")
                                        border = Border(1.px, LineStyle.solid, Color("#334155"))
                                        borderRadius = 8.px
                                        color = Color("#38bdf8")
                                        fontFamily = FontFamily.monospace
                                        fontSize = 12.px
                                        padding = 12.px
                                        resize = "none".unsafeCast<Resize>()
                                        focus { outline = None.none }
                                    }
                                    readOnly = true
                                    value = pubContent
                                }
                            } else {
                                div {
                                    css {
                                        width = 100.pct
                                        height = 240.px
                                        background = Color("#1e293b")
                                        border = Border(1.px, LineStyle.dashed, Color("#475569"))
                                        borderRadius = 8.px
                                        color = Color("#94a3b8")
                                        fontSize = 13.px
                                        padding = 16.px
                                        boxSizing = BoxSizing.borderBox
                                        display = Display.flex
                                        alignItems = AlignItems.center
                                        justifyContent = JustifyContent.center
                                        textAlign = TextAlign.center
                                    }
                                    +(pubUnavailableReason ?: "This format is unavailable for the decoded key.")
                                }
                            }

                            button {
                                css {
                                    padding = Padding(10.px, 20.px)
                                    fontSize = 14.px
                                    fontWeight = FontWeight.bold
                                    backgroundColor = Color(if (copyPublicKeySuccess) "#10b981" else "#334155")
                                    color = Color("#ffffff")
                                    border = None.none
                                    borderRadius = 8.px
                                    cursor = Cursor.pointer
                                    hover {
                                        backgroundColor = Color(if (copyPublicKeySuccess) "#10b981" else "#475569")
                                    }
                                    disabled {
                                        backgroundColor = Color("#1e293b")
                                        color = Color("#64748b")
                                        cursor = Cursor.notAllowed
                                    }
                                }
                                disabled = pubContent == null
                                onClick = {
                                    if (pubContent != null) {
                                        window.navigator.asDynamic().clipboard.writeText(pubContent)
                                        copyPublicKeySuccess = true
                                    }
                                }
                                +(if (copyPublicKeySuccess) "Copied!" else "Copy Public Key")
                            }
                        }

                        // Private Key Representations (if present)
                        if (privKey != null) {
                            div {
                                css {
                                    background = Color("#0f172a")
                                    border = Border(1.px, LineStyle.solid, Color("#334155"))
                                    borderRadius = 12.px
                                    padding = 24.px
                                    display = Display.flex
                                    flexDirection = FlexDirection.column
                                    gap = 16.px
                                }
                                h3 {
                                    css { margin = 0.px; fontSize = 1.3.rem; color = Color("#f1f5f9") }
                                    +"Private Key Representations"
                                }

                                div {
                                    css {
                                        display = Display.flex
                                        gap = 8.px
                                        background = Color("#1e293b")
                                        padding = 4.px
                                        borderRadius = 8.px
                                    }
                                    listOf(
                                        "jwk" to "JWK (JSON)",
                                        "cose" to "COSE Hex",
                                        "diagnostic" to "CDN",
                                        "pem" to "PEM"
                                    ).forEach { (tabId, tabTitle) ->
                                        button {
                                            css {
                                                padding = Padding(6.px, 12.px)
                                                border = None.none
                                                borderRadius = 6.px
                                                fontSize = 12.px
                                                fontWeight = FontWeight.bold
                                                cursor = Cursor.pointer
                                                if (privateKeyTab == tabId) {
                                                    background = Color("#3b82f6")
                                                    color = Color("#ffffff")
                                                } else {
                                                    background = Color("transparent")
                                                    color = Color("#94a3b8")
                                                    hover { color = Color("#f1f5f9") }
                                                }
                                            }
                                            onClick = { privateKeyTab = tabId; copyPrivateKeySuccess = false }
                                            +tabTitle
                                        }
                                    }
                                }

                                val privContent = when (privateKeyTab) {
                                    "jwk" -> keyData.privateReps?.jwkPretty
                                    "cose" -> keyData.privateReps?.coseHex
                                    "diagnostic" -> keyData.privateReps?.cdn
                                    else -> keyData.privateReps?.pem
                                }
                                val privUnavailableReason = when (privateKeyTab) {
                                    "jwk" -> keyData.privateReps?.jwkUnavailableReason
                                    "cose", "diagnostic" -> keyData.privateReps?.coseUnavailableReason
                                    else -> keyData.privateReps?.pemUnavailableReason
                                }

                                if (privContent != null) {
                                    textarea {
                                        css {
                                            width = 100.pct
                                            height = 240.px
                                            background = Color("#1e293b")
                                            border = Border(1.px, LineStyle.solid, Color("#334155"))
                                            borderRadius = 8.px
                                            color = Color("#34d399")
                                            fontFamily = FontFamily.monospace
                                            fontSize = 12.px
                                            padding = 12.px
                                            resize = "none".unsafeCast<Resize>()
                                            focus { outline = None.none }
                                        }
                                        readOnly = true
                                        value = privContent
                                    }
                                } else {
                                    div {
                                        css {
                                            width = 100.pct
                                            height = 240.px
                                            background = Color("#1e293b")
                                            border = Border(1.px, LineStyle.dashed, Color("#475569"))
                                            borderRadius = 8.px
                                            color = Color("#94a3b8")
                                            fontSize = 13.px
                                            padding = 16.px
                                            boxSizing = BoxSizing.borderBox
                                            display = Display.flex
                                            alignItems = AlignItems.center
                                            justifyContent = JustifyContent.center
                                            textAlign = TextAlign.center
                                        }
                                        +(privUnavailableReason ?: "This format is unavailable for the decoded key.")
                                    }
                                }

                                button {
                                    css {
                                        padding = Padding(10.px, 20.px)
                                        fontSize = 14.px
                                        fontWeight = FontWeight.bold
                                        backgroundColor = Color(if (copyPrivateKeySuccess) "#10b981" else "#334155")
                                        color = Color("#ffffff")
                                        border = None.none
                                        borderRadius = 8.px
                                        cursor = Cursor.pointer
                                        hover {
                                            backgroundColor = Color(if (copyPrivateKeySuccess) "#10b981" else "#475569")
                                        }
                                        disabled {
                                            backgroundColor = Color("#1e293b")
                                            color = Color("#64748b")
                                            cursor = Cursor.notAllowed
                                        }
                                    }
                                    disabled = privContent == null
                                    onClick = {
                                        if (privContent != null) {
                                            window.navigator.asDynamic().clipboard.writeText(privContent)
                                            copyPrivateKeySuccess = true
                                        }
                                    }
                                    +(if (copyPrivateKeySuccess) "Copied!" else "Copy Private Key")
                                }
                            }
                        }
                    }
                }
            }
        } else {
            p {
                css {
                    color = Color("#94a3b8")
                    marginBottom = 24.px
                }
                +"Decode and inspect EC, RSA, ML-DSA, ML-KEM, and PQ/T Hybrid public and private keys. Supports JWK (JSON), COSE Key (CBOR Hex/Base64/CDN), and PEM formats."
            }

            div {
                css {
                    display = Display.flex
                    justifyContent = JustifyContent.spaceBetween
                    alignItems = AlignItems.center
                    marginBottom = 8.px
                }

                label {
                    css {
                        fontWeight = FontWeight.bold
                        color = Color("#cbd5e1")
                    }
                    +"Public or Private Key (JWK, COSE CBOR/CDN, or PEM):"
                }

                div {
                    css {
                        display = Display.flex
                        gap = 8.px
                        alignItems = AlignItems.center
                    }

                    if (rawInput.isNotEmpty()) {
                        button {
                            css {
                                background = Color("#334155")
                                border = None.none
                                color = Color("#f1f5f9")
                                padding = Padding(4.px, 12.px)
                                borderRadius = 6.px
                                cursor = Cursor.pointer
                                fontSize = 13.px
                                hover { background = Color("#475569") }
                            }
                            onClick = {
                                rawInput = ""
                                replaceParsedKey(null)
                                parseError = ""
                                updateUrlHashPayload("")
                            }
                            +"🗑️ Clear"
                        }
                    }

                    label {
                        css {
                            background = Color("#334155")
                            border = None.none
                            color = Color("#f1f5f9")
                            padding = Padding(4.px, 12.px)
                            borderRadius = 6.px
                            cursor = Cursor.pointer
                            fontSize = 13.px
                            hover { background = Color("#475569") }
                        }
                        +"📁 Load data"
                        input {
                            type = "file".unsafeCast<InputType>()
                            accept = ".json,.pem,.cbor,.hex,.p12,.pfx,.txt,*/*"
                            css { display = None.none }
                            onChange = { event ->
                                val fileList = event.target.asDynamic().files
                                if (fileList != null && fileList.length > 0) {
                                    val file = fileList[0].unsafeCast<File>()
                                    if (file.name.endsWith(".p12", ignoreCase = true) || file.name.endsWith(".pfx", ignoreCase = true)) {
                                        loadPkcs12File(
                                            file = file,
                                            onLoaded = { p12 -> displayPkcs12Key(p12) },
                                            onNeedPassphrase = { bytes ->
                                                pendingP12Bytes = bytes
                                                isPassphraseModalOpen = true
                                            },
                                            onError = { parseError = it }
                                        )
                                    } else {
                                        val reader = FileReader()
                                        reader.asDynamic().onload = {
                                            val arrayBuffer = reader.result.unsafeCast<js.buffer.ArrayBuffer>()
                                            val bytes = Int8Array(arrayBuffer).toByteArray()
                                            val text = bytes.decodeToString()
                                            if (text.startsWith("{") || text.contains("-----BEGIN") || text.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' || it.isWhitespace() }) {
                                                rawInput = text.trim()
                                            } else {
                                                rawInput = ByteString(bytes).toHex()
                                            }
                                        }
                                        reader.readAsArrayBuffer(file)
                                    }
                                }
                            }
                        }
                    }
                }
            }

            textarea {
                css {
                    width = 100.pct
                    height = 200.px
                    background = Color("#0f172a")
                    border = Border(1.px, LineStyle.solid, Color("#475569"))
                    borderRadius = 8.px
                    color = Color("#f1f5f9")
                    fontFamily = FontFamily.monospace
                    padding = 12.px
                    resize = "none".unsafeCast<Resize>()
                    marginBottom = 4.px
                    focus {
                        outline = None.none
                        borderColor = Color("#3b82f6")
                    }
                }
                value = rawInput
                placeholder = "Paste key here (JWK JSON, COSE Key CBOR/CDN, or PEM format)..."
                onChange = { rawInput = it.target.value }
            }

            DetectedInputBadge {
                input = rawInput
            }

            button {
                css {
                    padding = Padding(12.px, 24.px)
                    fontSize = 16.px
                    fontWeight = FontWeight.bold
                    backgroundColor = Color("#3b82f6")
                    color = Color("#ffffff")
                    border = None.none
                    borderRadius = 8.px
                    cursor = Cursor.pointer
                    transition = "all 0.2s".unsafeCast<Transition>()
                    hover { backgroundColor = Color("#2563eb") }
                    disabled {
                        backgroundColor = Color("#475569")
                        cursor = Cursor.notAllowed
                    }
                }
                disabled = rawInput.trim().isEmpty()
                onClick = { decodeKey(rawInput) }
                +"Decode Key"
            }
        }

        Pkcs12PassphraseModalComponent {
            isOpen = isPassphraseModalOpen
            onClose = { isPassphraseModalOpen = false }
            rawBytes = pendingP12Bytes
            onDecoded = { p12 -> displayPkcs12Key(p12) }
        }
    }
}

private fun ByteArray.toLowerHex(): String {
    val digits = "0123456789abcdef"
    val chars = CharArray(size * 2)
    for (i in indices) {
        val b = this[i].toInt() and 0xff
        chars[i * 2] = digits[b ushr 4]
        chars[i * 2 + 1] = digits[b and 0x0f]
    }
    return chars.concatToString()
}

private fun formatPrivateKeyBytes(bytes: ByteArray): Pair<Int, String> = try {
    bytes.size to bytes.toLowerHex()
} finally {
    bytes.secureZero()
}
