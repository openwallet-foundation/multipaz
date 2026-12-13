@file:OptIn(kotlin.time.ExperimentalTime::class)

package org.multipaz.tools.frontend

import emotion.react.css
import org.multipaz.crypto.Crypto
import org.multipaz.util.Platform
import react.ChildrenBuilder
import react.FC
import react.Props
import react.dom.html.ReactHTML.a
import react.dom.html.ReactHTML.button
import react.dom.html.ReactHTML.code
import react.dom.html.ReactHTML.div
import react.dom.html.ReactHTML.h2
import react.dom.html.ReactHTML.h3
import react.dom.html.ReactHTML.li
import react.dom.html.ReactHTML.p
import react.dom.html.ReactHTML.span
import react.dom.html.ReactHTML.ul
import web.cssom.AlignItems
import web.cssom.Border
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
import web.cssom.None
import web.cssom.Padding
import web.cssom.TextDecoration
import web.cssom.TextTransform
import web.cssom.number
import web.cssom.px

external interface AboutArchitectureProps : Props {
    var onNavigateTab: (String) -> Unit
}

private data class BrowserCapabilitiesSummary(
    val curves: List<String>,
    val pqAndHybridSigning: List<String>,
    val pqAndHybridKem: List<String>,
    val symmetricCiphers: List<String>,
    val webApis: List<Pair<String, Boolean>>,
)

private fun safeReadNames(block: () -> List<String>): List<String> =
    try {
        block().distinct()
    } catch (_: Throwable) {
        emptyList()
    }

private fun detectBrowserCapabilities(): BrowserCapabilitiesSummary {
    val curves = safeReadNames { Crypto.supportedCurves.map { it.jwkName }.sorted() }
    val pqSigning = safeReadNames {
        (Crypto.supportedMlDsaAlgorithms + Crypto.supportedHybridSigningAlgorithms)
            .map { it.description }
            .sorted()
    }
    val pqKem = safeReadNames {
        (Crypto.supportedMlKemAlgorithms + Crypto.supportedHybridKemAlgorithms)
            .map { it.description }
            .sorted()
    }
    val symmetric = safeReadNames { Crypto.supportedEncryptionAlgorithms.map { it.description }.sorted() }

    val hasWebCrypto = try {
        js("typeof crypto !== 'undefined' && typeof crypto.subtle !== 'undefined'") as Boolean
    } catch (_: Throwable) {
        false
    }
    val hasWebBluetooth = try {
        js("typeof navigator !== 'undefined' && typeof navigator.bluetooth !== 'undefined'") as Boolean
    } catch (_: Throwable) {
        false
    }
    val hasDcApi = try {
        js("typeof window !== 'undefined' && typeof window.DigitalCredential !== 'undefined'") as Boolean
    } catch (_: Throwable) {
        false
    }
    val hasIndexedDb = try {
        js("typeof indexedDB !== 'undefined'") as Boolean
    } catch (_: Throwable) {
        false
    }
    val hasBarcodeDetector = try {
        js("typeof window !== 'undefined' && typeof window.BarcodeDetector !== 'undefined'") as Boolean
    } catch (_: Throwable) {
        false
    }

    val webApis = listOf(
        "Web Crypto (crypto.subtle)" to hasWebCrypto,
        "IndexedDB" to hasIndexedDb,
        "Web Bluetooth (navigator.bluetooth)" to hasWebBluetooth,
        "W3C Digital Credentials API" to hasDcApi,
        "Native BarcodeDetector (+ jsQR fallback)" to hasBarcodeDetector,
    )
    return BrowserCapabilitiesSummary(
        curves = curves,
        pqAndHybridSigning = pqSigning,
        pqAndHybridKem = pqKem,
        symmetricCiphers = symmetric,
        webApis = webApis,
    )
}

private fun ChildrenBuilder.renderBadge(text: String, bgColor: String, textColor: String, borderColor: String) {
    span {
        css {
            display = Display.inlineBlock
            padding = Padding(4.px, 10.px)
            borderRadius = 999.px
            background = Color(bgColor)
            color = Color(textColor)
            border = Border(1.px, LineStyle.solid, Color(borderColor))
            fontSize = 12.px
            fontWeight = FontWeight.bold
        }
        +text
    }
}

private fun ChildrenBuilder.renderCodeBadge(text: String) {
    code {
        css {
            fontFamily = FontFamily.monospace
            fontSize = 12.px
            background = Color("#020617")
            color = Color("#93c5fd")
            padding = Padding(2.px, 6.px)
            borderRadius = 4.px
            border = Border(1.px, LineStyle.solid, Color("#334155"))
        }
        +text
    }
}

private fun ChildrenBuilder.renderCapabilityRow(label: String, values: List<String>, emptyText: String) {
    div {
        css {
            display = Display.flex
            flexDirection = FlexDirection.column
            gap = 6.px
            padding = Padding(10.px, 12.px)
            background = Color("#0f172a")
            border = Border(1.px, LineStyle.solid, Color("#334155"))
            borderRadius = 8.px
        }
        div {
            css {
                fontSize = 12.px
                fontWeight = FontWeight.bold
                color = Color("#94a3b8")
                textTransform = TextTransform.uppercase
            }
            +label
        }
        if (values.isEmpty()) {
            span {
                css { fontSize = 13.px; color = Color("#94a3b8") }
                +emptyText
            }
        } else {
            div {
                css { display = Display.flex; flexWrap = FlexWrap.wrap; gap = 6.px }
                values.forEach { renderCodeBadge(it) }
            }
        }
    }
}

private fun ChildrenBuilder.renderLocalCard(title: String, summary: String, items: List<String>) {
    div {
        css {
            background = Color("#1e293b")
            border = Border(1.px, LineStyle.solid, Color("#334155"))
            borderRadius = 12.px
            padding = 20.px
            display = Display.flex
            flexDirection = FlexDirection.column
            gap = 10.px
        }
        div {
            css {
                display = Display.flex
                alignItems = AlignItems.center
                justifyContent = JustifyContent.spaceBetween
                gap = 8.px
            }
            h3 {
                css { margin = 0.px; fontSize = 17.px; color = Color("#f1f5f9") }
                +title
            }
            renderBadge("Local", "#064e3b", "#34d399", "#059669")
        }
        p {
            css { margin = 0.px; fontSize = 14.px; color = Color("#94a3b8"); lineHeight = number(1.5) }
            +summary
        }
        ul {
            css {
                margin = 0.px
                paddingLeft = 18.px
                display = Display.flex
                flexDirection = FlexDirection.column
                gap = 6.px
                color = Color("#cbd5e1")
                fontSize = 13.px
                lineHeight = number(1.45)
            }
            items.forEach { item -> li { +item } }
        }
    }
}

private fun ChildrenBuilder.renderServerDetailRow(label: String, value: String) {
    div {
        css { fontSize = 13.px; color = Color("#cbd5e1"); lineHeight = number(1.5) }
        span {
            css { fontWeight = FontWeight.bold; color = Color("#f1f5f9") }
            +"$label: "
        }
        +value
    }
}

private fun ChildrenBuilder.renderServerCard(
    title: String,
    badge: String,
    triggers: String,
    endpoints: List<String>,
    dataAndRetention: String,
    note: String? = null,
) {
    div {
        css {
            background = Color("#1e293b")
            border = Border(1.px, LineStyle.solid, Color("#334155"))
            borderRadius = 12.px
            padding = 20.px
            display = Display.flex
            flexDirection = FlexDirection.column
            gap = 10.px
        }
        div {
            css {
                display = Display.flex
                alignItems = AlignItems.center
                justifyContent = JustifyContent.spaceBetween
                flexWrap = FlexWrap.wrap
                gap = 8.px
            }
            h3 {
                css { margin = 0.px; fontSize = 17.px; color = Color("#f1f5f9") }
                +title
            }
            renderBadge(badge, "#451a03", "#fbbf24", "#b45309")
        }
        renderServerDetailRow("When it runs", triggers)
        if (endpoints.isNotEmpty()) {
            div {
                css {
                    display = Display.flex
                    alignItems = AlignItems.center
                    flexWrap = FlexWrap.wrap
                    gap = 6.px
                }
                span {
                    css { fontSize = 13.px; fontWeight = FontWeight.bold; color = Color("#f1f5f9") }
                    +"Endpoints:"
                }
                endpoints.forEach { renderCodeBadge(it) }
            }
        }
        renderServerDetailRow("Data & retention", dataAndRetention)
        if (note != null) {
            renderServerDetailRow("Note", note)
        }
    }
}

val AboutArchitectureComponent: FC<AboutArchitectureProps> = FC { props ->
    val caps = detectBrowserCapabilities()

    div {
        css {
            display = Display.flex
            flexDirection = FlexDirection.column
            gap = 28.px
        }

        // Section 1: Hero & Live Browser Capabilities
        div {
            css {
                background = Color("#1e293b")
                border = Border(1.px, LineStyle.solid, Color("#334155"))
                borderRadius = 14.px
                padding = 24.px
                display = Display.flex
                flexDirection = FlexDirection.column
                gap = 16.px
            }
            div {
                css {
                    display = Display.flex
                    alignItems = AlignItems.center
                    justifyContent = JustifyContent.spaceBetween
                    flexWrap = FlexWrap.wrap
                    gap = 10.px
                }
                h2 {
                    css { margin = 0.px; fontSize = 24.px; color = Color("#f1f5f9") }
                    +"Multipaz in the Browser: Architecture & Server Usage"
                }
                renderBadge("Multipaz SDK ${Platform.version} on Kotlin/JS", "#172554", "#60a5fa", "#1d4ed8")
            }
            p {
                css { margin = 0.px; fontSize = 15.px; color = Color("#cbd5e1"); lineHeight = number(1.6) }
                +(
                    "Multipaz Developer Tools runs the open-source Kotlin Multiplatform Multipaz SDK " +
                        "(multipaz, multipaz-doctypes, multipaz-utopia, and multipaz-longfellow) compiled " +
                        "directly to JavaScript in your browser — the exact same protocol, encoding, and " +
                        "cryptographic verification engine used in native Android, iOS, and JVM applications."
                    )
            }
            p {
                css { margin = 0.px; fontSize = 14.px; color = Color("#94a3b8"); lineHeight = number(1.55) }
                +(
                    "Core parsing, encoding, key generation, X.509 issuance, and credential verification " +
                        "execute locally on your device. Only four narrow server capabilities touch " +
                        "multipaz-tools/server (opt-in short links, /verifier & /verifier-openid4vp trust " +
                        "roots & test-key certification, opt-in Annex A relay, and opt-in OpenID4VP URI " +
                        "Scheme relay), and each is listed explicitly below."
                    )
            }

            div {
                css {
                    background = Color("#020617")
                    border = Border(1.px, LineStyle.solid, Color("#334155"))
                    borderRadius = 10.px
                    padding = 16.px
                    display = Display.flex
                    flexDirection = FlexDirection.column
                    gap = 10.px
                }
                div {
                    css {
                        display = Display.flex
                        alignItems = AlignItems.center
                        justifyContent = JustifyContent.spaceBetween
                        flexWrap = FlexWrap.wrap
                        gap = 8.px
                    }
                    h3 {
                        css { margin = 0.px; fontSize = 15.px; color = Color("#f1f5f9") }
                        +"Detected in Your Browser Right Now"
                    }
                    renderBadge("Live Runtime Probe", "#064e3b", "#34d399", "#059669")
                }
                renderCapabilityRow(
                    label = "Elliptic Curves (Crypto.supportedCurves)",
                    values = caps.curves,
                    emptyText = "None detected in current Web Crypto environment",
                )
                renderCapabilityRow(
                    label = "Post-Quantum & Hybrid Signing (ML-DSA & Hybrid PQ/T)",
                    values = caps.pqAndHybridSigning,
                    emptyText = "Not exposed by Crypto.supportedMlDsaAlgorithms in this runtime",
                )
                renderCapabilityRow(
                    label = "Post-Quantum & Hybrid KEM (ML-KEM & Hybrid PQ/T)",
                    values = caps.pqAndHybridKem,
                    emptyText = "Not exposed by Crypto.supportedMlKemAlgorithms in this runtime",
                )
                renderCapabilityRow(
                    label = "Symmetric Ciphers (Crypto.supportedEncryptionAlgorithms)",
                    values = caps.symmetricCiphers,
                    emptyText = "None detected",
                )
                div {
                    css { display = Display.flex; flexWrap = FlexWrap.wrap; gap = 8.px; marginTop = 2.px }
                    caps.webApis.forEach { (name, available) ->
                        renderBadge(
                            text = if (available) "$name: Available" else "$name: Unavailable",
                            bgColor = if (available) "#064e3b" else "#1e293b",
                            textColor = if (available) "#34d399" else "#94a3b8",
                            borderColor = if (available) "#059669" else "#475569",
                        )
                    }
                }
            }
        }

        // Section 2: What Runs 100% Locally in Your Browser
        div {
            css { display = Display.flex; flexDirection = FlexDirection.column; gap = 14.px }
            div {
                css { display = Display.flex; alignItems = AlignItems.center; gap = 10.px; flexWrap = FlexWrap.wrap }
                h2 {
                    css { margin = 0.px; fontSize = 20.px; color = Color("#f1f5f9") }
                    +"What Runs 100% Locally in Your Browser"
                }
                renderBadge("100% Client-Side", "#064e3b", "#34d399", "#059669")
            }
            div {
                css {
                    display = Display.grid
                    gridTemplateColumns = "repeat(auto-fit, minmax(min(100%, 280px), 1fr))".unsafeCast<GridTemplateColumns>()
                    gap = 16.px
                }
                renderLocalCard(
                    title = "Binary Encodings & Containers",
                    summary = "Every decoder, encoder, and diagnostic inspector executes entirely in local memory.",
                    items = listOf(
                        "CBOR and CBOR Diagnostic Notation (CDN) encoding, decoding, and pretty-printing.",
                        "ASN.1 DER/BER/PEM structure decoding and NDEF record parsing.",
                        "Deflate / Zlib compression, binary/hex/base64url conversion, and Multipaz Event decoding.",
                        "Multipaz Pass (.mpzpass) archive creation and inspection.",
                    ),
                )
                renderLocalCard(
                    title = "Keys, X.509 & PKCS#12",
                    summary = "Private keys and passwords remain strictly inside your browser tab.",
                    items = listOf(
                        "Key generation and decoding across COSE, JWK, PEM, PKCS#8, and SPKI formats.",
                        "X.509 certificate parsing, chain validation, and local certificate generation.",
                        "PKCS#12 (.p12 / .pfx) passphrase decryption, inspection, and archival export.",
                        "Supports classical EC, RSA, Post-Quantum ML-DSA, and Hybrid PQ/T keys.",
                    ),
                )
                renderLocalCard(
                    title = "Identity Protocols & Verification",
                    summary = "Full credential cryptographic validation executes via the Multipaz SDK locally.",
                    items = listOf(
                        "ISO/IEC 18013-5 (1st & 2nd Ed.) DeviceRequest, DeviceResponse, MSO, and HPKE " +
                            "EncryptedDocuments.",
                        "IETF SD-JWT & SD-JWT VC parsing, selective disclosure inspection, and Key Binding checks.",
                        "ISO/IEC 23220-5 portrait equivalence (CHV_1) and transaction data requests.",
                        "Client-side TrustManager (X.509 IACAs & signed VICAL imports) stored in IndexedDB.",
                    ),
                )
                renderLocalCard(
                    title = "Direct Browser-to-Wallet Transports",
                    summary = "Same-device and proximity exchanges talk directly to the wallet without any relay.",
                    items = listOf(
                        "W3C Digital Credentials API (ISO/IEC 18013-7 Annex C) via window.DigitalCredential.",
                        "ISO/IEC 18013-5 proximity BLE over Web Bluetooth (both Reader QR & Device QR).",
                        "In-browser QR code scanning from webcam or raster images via BarcodeDetector / jsQR.",
                        "Ephemeral SessionEncryption and device engagement keys generated and closed in-browser.",
                    ),
                )
            }
        }

        // Section 3: What Uses the Server (Complete Transparency)
        div {
            css { display = Display.flex; flexDirection = FlexDirection.column; gap = 14.px }
            div {
                css { display = Display.flex; alignItems = AlignItems.center; gap = 10.px; flexWrap = FlexWrap.wrap }
                h2 {
                    css { margin = 0.px; fontSize = 20.px; color = Color("#f1f5f9") }
                    +"What Uses the Server (Complete Transparency)"
                }
                renderBadge("Server Endpoints", "#451a03", "#fbbf24", "#b45309")
            }
            div {
                css { display = Display.flex; flexDirection = FlexDirection.column; gap = 14.px }
                renderServerCard(
                    title = "1. Short Links (Opt-in)",
                    badge = "Only When Created",
                    triggers = "Called only when you click 'Create Short Link' and confirm. Disabled in both the UI " +
                        "and server on sensitive key/PKCS#12 routes (/pkcs12, /key-decoder, and aliases).",
                    endpoints = listOf("POST /api/shorten", "GET /s/{code}"),
                    dataAndRetention = "Stores only the relative page path and #hash fragment encoding the tool " +
                        "input (up to 256 KiB) in server SQLite for up to 30 days from last access (LRU cap of " +
                        "10,000 links; rate-limited to 1 link per 10 seconds per IP).",
                    note = "Anyone with the 6-character short code can open the link, so avoid shortening sensitive " +
                        "or private payloads.",
                )
                renderServerCard(
                    title = "2. Verifiers — Built-in Trust Roots & Key Certification (/verifier & /verifier-openid4vp)",
                    badge = "Verifier Tools",
                    triggers = "Opening /verifier or /verifier-openid4vp fetches the server's three public test reader root CAs (p384, " +
                        "mldsa65, pqt) and server-configured built-in trusted issuer roots (IACA X.509 " +
                        "certificates and Signed VICALs). Certification is called only for the built-in test " +
                        "reader key pools; self-signed ephemeral and imported keys never call certify-keys.",
                    endpoints = listOf(
                        "GET /api/verifier/reader-roots",
                        "GET /verifier/reader-root/{profile}.{pem|der}",
                        "GET /api/verifier/trusted-issuers",
                        "POST /api/verifier/certify-keys",
                    ),
                    dataAndRetention = "GET endpoints return public server configuration only (no user data sent). " +
                        "POST /api/verifier/certify-keys sends COSE public keys only (up to 10 per batch) to " +
                        "obtain 7-day test X.509 certificates chained to the test root CA. Private keys stay " +
                        "in your browser's IndexedDB and never leave your device. Stateless with " +
                        "Cache-Control: no-store (rate-limited to 60 keys per 10 minutes per IP).",
                )
                renderServerCard(
                    title = "3. Verifier — ISO 18013-7 Annex A Cross-Device Relay (Opt-in)",
                    badge = "Annex A Only",
                    triggers = "Used only when you start an ISO/IEC 18013-7 Annex A cross-device session from " +
                        "/verifier. Never used by W3C Digital Credentials API (Annex C) or Web Bluetooth proximity.",
                    endpoints = listOf(
                        "POST /api/annex-a/sessions",
                        "GET /api/annex-a/sessions/{id}/poll",
                        "POST /api/annex-a/sessions/{id}/reply",
                        "DELETE /api/annex-a/sessions/{id}",
                        "POST /api/annex-a/s/{id}",
                    ),
                    dataAndRetention = "Relays opaque CBOR envelopes (DeviceEngagement and end-to-end " +
                        "SessionEncryption ciphertexts) between browser and wallet. Ephemeral session keys remain " +
                        "strictly in browser and wallet, so the server cannot decrypt DeviceRequest or " +
                        "DeviceResponse payloads. Held in memory only (never written to disk), deleted on " +
                        "completion or cancellation, and expired after 5 minutes (Cache-Control: no-store).",
                )
                renderServerCard(
                    title = "4. OpenID4VP Verifier — URI Scheme Relay (/verifier-openid4vp, Opt-in)",
                    badge = "URI Scheme Only",
                    triggers = "Used only when you start a cross-device or deep-link URI Scheme session from " +
                        "/verifier-openid4vp (request_uri GET/POST or request= by value direct_post relay). " +
                        "Never used by W3C Digital Credentials API.",
                    endpoints = listOf(
                        "POST /api/openid4vp/sessions",
                        "PUT /api/openid4vp/sessions/{id}/request-object",
                        "POST /api/openid4vp/sessions/{id}/request-object",
                        "GET /api/openid4vp/sessions/{id}/poll",
                        "DELETE /api/openid4vp/sessions/{id}",
                        "GET/POST /api/openid4vp/s/{id}/request",
                        "POST /api/openid4vp/s/{id}/response",
                    ),
                    dataAndRetention = "Temporarily relays signed Request Objects and opaque encrypted JWE " +
                        "(direct_post.jwt) or direct_post form payloads. ECDH-ES response decryption keys and " +
                        "verifier private keys stay strictly in browser memory. Held in RAM only, deleted on " +
                        "completion or cancellation, and expired after 5 minutes (Cache-Control: no-store).",
                )
                renderServerCard(
                    title = "5. Static Assets, Typography & Local Browser Storage",
                    badge = "Host & Browser",
                    triggers = "Page load serves the compiled static bundle (/multipaz-tools.js) from this origin " +
                        "with a strict Content-Security-Policy (connect-src 'self').",
                    endpoints = listOf("GET /multipaz-tools.js"),
                    dataAndRetention = "Fonts and icons (Outfit, JetBrains Mono, Material Symbols Outlined) load " +
                        "from fonts.googleapis.com / fonts.gstatic.com. Verifier test keys and custom trusted issuer " +
                        "CAs/VICALs live locally in IndexedDB; credential responses stay in memory only for the " +
                        "active result, and localStorage is used only for transient (≤15s) hand-offs to " +
                        "/mdocDeviceResponse.",
                )
            }
        }

        // Section 4: Quick Navigation / Source Links
        div {
            css {
                background = Color("#1e293b")
                border = Border(1.px, LineStyle.solid, Color("#334155"))
                borderRadius = 12.px
                padding = 20.px
                display = Display.flex
                alignItems = AlignItems.center
                justifyContent = JustifyContent.spaceBetween
                flexWrap = FlexWrap.wrap
                gap = 12.px
            }
            div {
                css { display = Display.flex; flexWrap = FlexWrap.wrap; gap = 10.px }
                listOf(
                    "iso18013-5-verifier" to "Try ISO 18013-5 Verifier",
                    "openid4vp-verifier" to "Try OpenID4VP Verifier",
                    "cbor-decode" to "Open CBOR Decoder",
                    "key-generator" to "Open Key Generator",
                ).forEach { (tabId, label) ->
                    button {
                        css {
                            padding = Padding(10.px, 16.px)
                            borderRadius = 8.px
                            border = None.none
                            background = Color("#2563eb")
                            color = Color("#ffffff")
                            fontSize = 14.px
                            fontWeight = FontWeight.bold
                            cursor = Cursor.pointer
                            hover {
                                background = Color("#1d4ed8")
                            }
                        }
                        onClick = { props.onNavigateTab(tabId) }
                        +label
                    }
                }
            }
            a {
                href = "https://github.com/openwallet-foundation/multipaz"
                rel = "noopener noreferrer"
                asDynamic().target = "_blank"
                css {
                    color = Color("#60a5fa")
                    fontSize = 14.px
                    fontWeight = FontWeight.bold
                    textDecoration = None.none
                    hover {
                        textDecoration = TextDecoration.underline
                    }
                }
                +"Inspect Multipaz Source on GitHub →"
            }
        }
    }
}
