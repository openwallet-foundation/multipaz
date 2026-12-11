@file:OptIn(
    kotlin.time.ExperimentalTime::class,
    kotlin.js.ExperimentalWasmJsInterop::class,
)

package org.multipaz.tools.frontend.verifier

import kotlinx.browser.document
import kotlinx.browser.window
import kotlinx.coroutines.await
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.runTest
import kotlinx.io.bytestring.ByteString
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import org.multipaz.asn1.ASN1Integer
import org.multipaz.cbor.Bstr
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.Cdn
import org.multipaz.cbor.CdnGeneratorOptions
import org.multipaz.cbor.RawCbor
import org.multipaz.cbor.Simple
import org.multipaz.cbor.Tagged
import org.multipaz.cbor.Tstr
import org.multipaz.cbor.buildCborArray
import org.multipaz.cbor.buildCborMap
import org.multipaz.cbor.toDataItem
import org.multipaz.cose.Cose
import org.multipaz.cose.CoseNumberLabel
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.X500Name
import org.multipaz.crypto.X509Cert
import org.multipaz.crypto.X509CertChain
import org.multipaz.document.buildDocumentStore
import org.multipaz.documenttype.ISO_23220_5_CHV_1_DATA_ELEMENT
import org.multipaz.documenttype.ISO_23220_5_CHV_1_NAMESPACE
import org.multipaz.documenttype.knowntypes.DrivingLicense
import org.multipaz.documenttype.knowntypes.EUPersonalID
import org.multipaz.mdoc.connectionmethod.MdocConnectionMethod
import org.multipaz.mdoc.connectionmethod.MdocEngagementType
import org.multipaz.mdoc.credential.KeyBoundMdocCredential
import org.multipaz.mdoc.engagement.ReaderEngagement
import org.multipaz.mdoc.engagement.buildReaderEngagement
import org.multipaz.mdoc.issuersigned.buildIssuerNamespaces
import org.multipaz.mdoc.mso.MobileSecurityObject
import org.multipaz.mdoc.request.DeviceRequest
import org.multipaz.mdoc.request.ElementReference
import org.multipaz.mdoc.request.EncryptionParameters
import org.multipaz.mdoc.response.DeviceResponse
import org.multipaz.mdoc.response.EncryptedDocuments
import org.multipaz.mdoc.response.MdocDocument
import org.multipaz.mdoc.response.OtherDocument
import org.multipaz.mdoc.response.buildDeviceResponse
import org.multipaz.mdoc.util.MdocUtil
import org.multipaz.mdoc.vical.SignedVical
import org.multipaz.mdoc.vical.Vical
import org.multipaz.mdoc.vical.VicalCertificateInfo
import org.multipaz.request.MdocRequestedClaim
import org.multipaz.revocation.IdentifierList
import org.multipaz.revocation.RevocationStatus
import org.multipaz.revocation.StatusList
import org.multipaz.sdjwt.SdJwt
import org.multipaz.securearea.CreateKeySettings
import org.multipaz.securearea.SecureAreaRepository
import org.multipaz.securearea.software.SoftwareSecureArea
import org.multipaz.storage.ephemeral.EphemeralStorage
import org.multipaz.tools.frontend.mainScope
import org.multipaz.trustmanagement.TrustEntryVical
import org.multipaz.trustmanagement.TrustEntryX509Cert
import org.multipaz.trustmanagement.TrustMetadata
import org.multipaz.util.UUID
import org.multipaz.util.fromBase64Url
import org.multipaz.util.toBase64
import org.multipaz.util.toBase64Url
import org.multipaz.util.toHex
import org.multipaz.util.zlibDeflate
import react.FC
import react.Props
import react.create
import react.dom.client.createRoot
import react.useEffect
import react.useState
import web.dom.Element
import kotlin.js.Promise
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Clock
import kotlin.time.Duration.Companion.days

class Iso180135VerifierUiTest {

    private suspend fun awaitBrowserTick(ms: Int = 50) {
        Promise<Unit> { resolve, _ ->
            window.setTimeout({ resolve(Unit) }, ms)
        }.await()
    }

    private fun findButton(
        root: org.w3c.dom.Element,
        predicate: (org.w3c.dom.HTMLButtonElement) -> Boolean,
    ): org.w3c.dom.HTMLButtonElement? {
        val btns = root.querySelectorAll("button")
        for (i in 0 until btns.length) {
            val btn = btns.item(i) as? org.w3c.dom.HTMLButtonElement ?: continue
            if (predicate(btn)) return btn
        }
        return null
    }

    private fun setControlledInput(input: org.w3c.dom.HTMLInputElement, newVal: String) {
        val inpDyn: dynamic = input
        js(
            "var d = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, 'value');" +
                "d.set.call(inpDyn, newVal);" +
                "inpDyn.dispatchEvent(new Event('input', { bubbles: true }));" +
                "inpDyn.dispatchEvent(new Event('change', { bubbles: true }));"
        )
    }

    private fun setControlledTextArea(textarea: org.w3c.dom.HTMLTextAreaElement, newVal: String) {
        val taDyn: dynamic = textarea
        js(
            "var d = Object.getOwnPropertyDescriptor(window.HTMLTextAreaElement.prototype, 'value');" +
                "d.set.call(taDyn, newVal);" +
                "taDyn.dispatchEvent(new Event('input', { bubbles: true }));" +
                "taDyn.dispatchEvent(new Event('change', { bubbles: true }));"
        )
    }

    private fun setControlledSelect(select: org.w3c.dom.HTMLSelectElement, newVal: String) {
        val selDyn: dynamic = select
        js(
            "var d = Object.getOwnPropertyDescriptor(window.HTMLSelectElement.prototype, 'value');" +
                "d.set.call(selDyn, newVal);" +
                "selDyn.dispatchEvent(new Event('change', { bubbles: true }));"
        )
    }

    @Test
    fun testIssuerIdentifierParsingConfigBoundsAndSignedVicalCollection() = runTest {
        // 1. Positive parseIssuerIdentifierAki cases (hex variants + base64url including '0x...' prefix)
        assertEquals("aabbccdd" to "qrvM3Q", parseIssuerIdentifierAki("aa:BB:cc:dd", "hex"))
        assertEquals("aabbccdd" to "qrvM3Q", parseIssuerIdentifierAki("0xAABBCCDD", "hex"))
        assertEquals("aabbccdd" to "qrvM3Q", parseIssuerIdentifierAki("aa bb cc dd", "hex"))
        assertEquals("aabbccdd" to "qrvM3Q", parseIssuerIdentifierAki("qrvM3Q", "base64url"))

        // Strict inputFormat = "base64url": valid base64url starting with "0x" must NOT be misparsed as hex
        val zeroXPrefixedBytes = byteArrayOf(0xD3.toByte(), 0x10, 0x00)
        assertEquals("0xAA", zeroXPrefixedBytes.toBase64Url())
        assertEquals("d31000" to "0xAA", parseIssuerIdentifierAki("0xAA", "base64url"))
        assertEquals("aa" to "qg", parseIssuerIdentifierAki("0xAA", "hex"))

        // 2. Negative parseIssuerIdentifierAki cases
        assertFailsWith<IllegalArgumentException> { parseIssuerIdentifierAki("", "hex") }
        assertFailsWith<IllegalArgumentException> { parseIssuerIdentifierAki("abc", "hex") }
        assertFailsWith<IllegalArgumentException> { parseIssuerIdentifierAki("zzzz", "hex") }
        assertFailsWith<IllegalArgumentException> { parseIssuerIdentifierAki("qrvM3Q==", "base64url") }
        assertFailsWith<IllegalArgumentException> { parseIssuerIdentifierAki("a".repeat(258), "hex") }
        assertFailsWith<IllegalArgumentException> { parseIssuerIdentifierAki("aabb", "binary") }

        // 3. parseIssuerIdentifiersHexList positive + bounds
        assertEquals(
            listOf("aabbccdd", "0102"),
            parseIssuerIdentifiersHexList("0xAA:BB:CC:DD,\n0102\naabbccdd"),
        )
        val tooMany = (1..33).joinToString(",") { it.toString(16).padStart(2, '0') }
        assertFailsWith<IllegalArgumentException> { parseIssuerIdentifiersHexList(tooMany) }
        assertFailsWith<IllegalArgumentException> { parseIssuerIdentifiersHexList("aa,bad") }

        // 4. DeviceRequest JSON & CBOR round-trip + negative bounds enforcement
        val validCfg = DeviceRequestConfig(
            title = "AKI Roundtrip",
            docRequests = listOf(
                DocRequestConfig(
                    docType = DrivingLicense.MDL_DOCTYPE,
                    namespaces = listOf(
                        NamespaceConfig(
                            DrivingLicense.MDL_NAMESPACE,
                            listOf(DataElementConfig("given_name", false)),
                        )
                    ),
                    issuerIdentifiersHex = "0xAA:BB:CC:DD\n11:22",
                )
            ),
            readerAuthAllKeyRefs = emptyList(),
        )
        val built = buildSignedDeviceRequest(
            config = validCfg,
            sessionTranscript = Simple.NULL,
            allZkSpecs = emptyList(),
            resolveSigningKey = { _ -> throw AssertionError("No signing key expected") },
        )
        val roundTripped = configFromDeviceRequest(built.deviceRequest)
        assertEquals("aabbccdd\n1122", roundTripped.docRequests[0].issuerIdentifiersHex)

        val jsonRoundTripped = deviceRequestConfigFromJsonString(deviceRequestConfigToJsonObject(validCfg).toString())
        assertEquals("aabbccdd\n1122", jsonRoundTripped.docRequests[0].issuerIdentifiersHex)

        // Negative: malformed & over-limit AKI in JSON template and buildSignedDeviceRequest
        val badJson = """{"title":"Bad","docRequests":[""" +
            """{"docType":"org.iso.18013.5.1.mDL","issuerIdentifiersHex":"nothex",""" +
            """"namespaces":[{"name":"ns","elements":[{"name":"a","intentToRetain":false}]}]}]}"""
        assertFailsWith<IllegalArgumentException> { deviceRequestConfigFromJsonString(badJson) }

        val oversizedHex = "aa".repeat(129)
        assertFailsWith<IllegalArgumentException> {
            buildSignedDeviceRequest(
                config = validCfg.copy(
                    docRequests = listOf(validCfg.docRequests[0].copy(issuerIdentifiersHex = oversizedHex)),
                ),
                sessionTranscript = Simple.NULL,
                allZkSpecs = emptyList(),
                resolveSigningKey = { _ -> throw AssertionError("Unused") },
            )
        }

        // 5. collectTrustedAuthorityOptions: X.509 + valid VICAL accepted; tampered VICAL signature rejected
        val now = kotlin.time.Instant.fromEpochSeconds(Clock.System.now().epochSeconds)
        val ca1Priv = Crypto.createEcPrivateKey(EcCurve.P256)
        val ca1Cert = MdocUtil.generateIacaCertificate(
            iacaKey = AsymmetricKey.AnonymousExplicit(ca1Priv),
            subject = X500Name.fromName("C=US,CN=Direct Root CA"),
            serial = ASN1Integer(801),
            validFrom = now - 1.days,
            validUntil = now + 30.days,
        )
        val ca2Priv = Crypto.createEcPrivateKey(EcCurve.P256)
        val ca2Cert = MdocUtil.generateIacaCertificate(
            iacaKey = AsymmetricKey.AnonymousExplicit(ca2Priv),
            subject = X500Name.fromName("C=US,CN=Valid VICAL IACA"),
            serial = ASN1Integer(802),
            validFrom = now - 1.days,
            validUntil = now + 30.days,
        )
        val ca3Priv = Crypto.createEcPrivateKey(EcCurve.P256)
        val ca3Cert = MdocUtil.generateIacaCertificate(
            iacaKey = AsymmetricKey.AnonymousExplicit(ca3Priv),
            subject = X500Name.fromName("C=US,CN=Tampered VICAL IACA"),
            serial = ASN1Integer(803),
            validFrom = now - 1.days,
            validUntil = now + 30.days,
        )
        val vicalSignerPriv = Crypto.createEcPrivateKey(EcCurve.P256)
        val vicalSignerCert = X509Cert.Builder(
            publicKey = vicalSignerPriv.publicKey,
            signingKey = AsymmetricKey.anonymous(vicalSignerPriv, Algorithm.ESP256),
            serialNumber = ASN1Integer(804),
            subject = X500Name.fromName("C=US,CN=VICAL Provider"),
            issuer = X500Name.fromName("C=US,CN=VICAL Provider"),
            validFrom = now - 1.days,
            validUntil = now + 30.days,
        ).includeSubjectKeyIdentifier().build()

        val validVicalBytes = SignedVical(
            vical = Vical(
                version = "1.0",
                vicalProvider = "Provider",
                date = now,
                nextUpdate = now + 10.days,
                notAfter = null,
                vicalIssueID = 1L,
                certificateInfos = listOf(
                    VicalCertificateInfo(certificate = ca1Cert, docTypes = listOf("org.custom.doc")),
                    VicalCertificateInfo(certificate = ca2Cert, docTypes = listOf(DrivingLicense.MDL_DOCTYPE)),
                ),
                vicalUrl = null,
                extensions = emptyMap(),
            ),
            vicalProviderCertificateChain = X509CertChain(listOf(vicalSignerCert)),
        ).generate(AsymmetricKey.X509CertifiedExplicit(X509CertChain(listOf(vicalSignerCert)), vicalSignerPriv))

        val badVicalBytes = SignedVical(
            vical = Vical(
                version = "1.0",
                vicalProvider = "BadProvider",
                date = now,
                nextUpdate = now + 10.days,
                notAfter = null,
                vicalIssueID = 2L,
                certificateInfos = listOf(
                    VicalCertificateInfo(certificate = ca3Cert, docTypes = listOf(DrivingLicense.MDL_DOCTYPE)),
                ),
                vicalUrl = null,
                extensions = emptyMap(),
            ),
            vicalProviderCertificateChain = X509CertChain(listOf(vicalSignerCert)),
        ).generate(AsymmetricKey.X509CertifiedExplicit(X509CertChain(listOf(vicalSignerCert)), vicalSignerPriv))
            .copyOf().apply { this[lastIndex] = (this[lastIndex].toInt() xor 0xFF).toByte() }

        val expiredCaPriv = Crypto.createEcPrivateKey(EcCurve.P256)
        val expiredCaCert = MdocUtil.generateIacaCertificate(
            iacaKey = AsymmetricKey.AnonymousExplicit(expiredCaPriv),
            subject = X500Name.fromName("C=US,CN=Expired VICAL IACA"),
            serial = ASN1Integer(805),
            validFrom = now - 10.days,
            validUntil = now + 30.days,
        )
        val futureCaPriv = Crypto.createEcPrivateKey(EcCurve.P256)
        val futureCaCert = MdocUtil.generateIacaCertificate(
            iacaKey = AsymmetricKey.AnonymousExplicit(futureCaPriv),
            subject = X500Name.fromName("C=US,CN=Future VICAL IACA"),
            serial = ASN1Integer(806),
            validFrom = now - 1.days,
            validUntil = now + 30.days,
        )
        val expiredVicalBytes = SignedVical(
            vical = Vical(
                version = "1.0",
                vicalProvider = "ExpiredProvider",
                date = now - 10.days,
                nextUpdate = now - 1.days,
                notAfter = now - 1.days,
                vicalIssueID = 3L,
                certificateInfos = listOf(
                    VicalCertificateInfo(certificate = expiredCaCert, docTypes = listOf(DrivingLicense.MDL_DOCTYPE)),
                ),
                vicalUrl = null,
                extensions = emptyMap(),
            ),
            vicalProviderCertificateChain = X509CertChain(listOf(vicalSignerCert)),
        ).generate(AsymmetricKey.X509CertifiedExplicit(X509CertChain(listOf(vicalSignerCert)), vicalSignerPriv))

        val futureVicalBytes = SignedVical(
            vical = Vical(
                version = "1.0",
                vicalProvider = "FutureProvider",
                date = now + 1.days,
                nextUpdate = now + 10.days,
                notAfter = now + 10.days,
                vicalIssueID = 4L,
                certificateInfos = listOf(
                    VicalCertificateInfo(certificate = futureCaCert, docTypes = listOf(DrivingLicense.MDL_DOCTYPE)),
                ),
                vicalUrl = null,
                extensions = emptyMap(),
            ),
            vicalProviderCertificateChain = X509CertChain(listOf(vicalSignerCert)),
        ).generate(AsymmetricKey.X509CertifiedExplicit(X509CertChain(listOf(vicalSignerCert)), vicalSignerPriv))

        val options = collectTrustedAuthorityOptions(
            activeEntries = listOf(
                TrustEntryX509Cert(
                    identifier = "root-1",
                    metadata = TrustMetadata(displayName = "Direct Root CA"),
                    certificate = ca1Cert,
                ),
                TrustEntryVical(
                    identifier = "vical-valid",
                    metadata = TrustMetadata(displayName = "Valid VICAL"),
                    encodedSignedVical = ByteString(validVicalBytes),
                ),
                TrustEntryVical(
                    identifier = "vical-tampered",
                    metadata = TrustMetadata(displayName = "Tampered VICAL"),
                    encodedSignedVical = ByteString(badVicalBytes),
                ),
                TrustEntryVical(
                    identifier = "vical-expired",
                    metadata = TrustMetadata(displayName = "Expired VICAL"),
                    encodedSignedVical = ByteString(expiredVicalBytes),
                ),
                TrustEntryVical(
                    identifier = "vical-future",
                    metadata = TrustMetadata(displayName = "Future VICAL"),
                    encodedSignedVical = ByteString(futureVicalBytes),
                ),
            ),
            atTime = now,
        )
        val byHex = options.associateBy { it.akiHex }
        val ca1Hex = ca1Cert.subjectKeyIdentifier!!.toHex().lowercase()
        val ca2Hex = ca2Cert.subjectKeyIdentifier!!.toHex().lowercase()
        val ca3Hex = ca3Cert.subjectKeyIdentifier!!.toHex().lowercase()
        val expiredHex = expiredCaCert.subjectKeyIdentifier!!.toHex().lowercase()
        val futureHex = futureCaCert.subjectKeyIdentifier!!.toHex().lowercase()
        assertTrue(ca1Hex in byHex)
        assertEquals(listOf("org.custom.doc"), byHex[ca1Hex]!!.docTypes)
        assertTrue(ca2Hex in byHex)
        assertFalse(ca3Hex in byHex, "Tampered SignedVical entry must be rejected")
        assertFalse(expiredHex in byHex, "Expired SignedVical (notAfter < atTime) must be excluded")
        assertFalse(futureHex in byHex, "Not-yet-valid SignedVical (date > atTime) must be excluded")

        assertFailsWith<IllegalArgumentException> {
            parseX509CertChainFromInput("A".repeat(2 * 1024 * 1024 + 1))
        }
    }

    @Test
    fun testRequestWorkbenchStepParityKnownClaimsIssuerPickerUseCasesImportAndBugFixes() = runTest {
        val repo = createVerifierDocTypeRepository()
        val now = kotlin.time.Instant.fromEpochSeconds(Clock.System.now().epochSeconds)
        val caPriv = Crypto.createEcPrivateKey(EcCurve.P256)
        val caCert = MdocUtil.generateIacaCertificate(
            iacaKey = AsymmetricKey.AnonymousExplicit(caPriv),
            subject = X500Name.fromName("C=US,CN=ISO Issuer Root"),
            serial = ASN1Integer(810),
            validFrom = now - 1.days,
            validUntil = now + 30.days,
        )
        val caSkiHex = caCert.subjectKeyIdentifier!!.toHex().lowercase()

        val optMdl = TrustedAuthorityOption(
            akiHex = "11223344",
            akiBase64Url = byteArrayOf(0x11, 0x22, 0x33, 0x44).toBase64Url(),
            label = "State DMV CA",
            docTypes = listOf(DrivingLicense.MDL_DOCTYPE),
        )
        val optOther = TrustedAuthorityOption(
            akiHex = "55667788",
            akiBase64Url = byteArrayOf(0x55, 0x66, 0x77, 0x88.toByte()).toBase64Url(),
            label = "Other Issuer",
            docTypes = listOf(EUPersonalID.EUPID_VCT),
        )

        val initialConfig = DeviceRequestConfig(
            title = "Workbench Parity Test",
            versionMode = "1.1",
            docRequests = listOf(
                DocRequestConfig(
                    docType = DrivingLicense.MDL_DOCTYPE,
                    namespaces = listOf(
                        NamespaceConfig(
                            DrivingLicense.MDL_NAMESPACE,
                            listOf(DataElementConfig("given_name", false)),
                        )
                    ),
                    zkEnabled = true,
                    readerAuthKeyRef = KeyRefs.BUILTIN_P384,
                ),
                DocRequestConfig(
                    docType = EUPersonalID.EUPID_VCT,
                    docFormat = "dc+sd-jwt",
                    namespaces = listOf(
                        NamespaceConfig("_", listOf(DataElementConfig("sdjwtkb_given_name", false)))
                    ),
                    dataElementIdentifierMapping = listOf(MappingEntryConfig("sdjwtkb_given_name", "[\"given_name\"]")),
                ),
            ),
            deviceRequestInfoEnabled = true,
            useCases = listOf(
                UseCaseConfig(
                    mandatory = true,
                    documentSets = listOf(DocumentSetConfig(listOf(0, 1))),
                )
            ),
            readerAuthAllKeyRefs = emptyList(),
        )

        val importSampleCfg = DeviceRequestConfig(
            title = "Imported From Hex",
            docRequests = listOf(
                DocRequestConfig(
                    docType = DrivingLicense.MDL_DOCTYPE,
                    namespaces = listOf(
                        NamespaceConfig(
                            DrivingLicense.MDL_NAMESPACE,
                            listOf(DataElementConfig("family_name", false)),
                        )
                    ),
                )
            ),
            readerAuthAllKeyRefs = emptyList(),
        )
        val validImportHex = Cbor.encode(
            buildSignedDeviceRequest(
                config = importSampleCfg,
                sessionTranscript = Simple.NULL,
                allZkSpecs = emptyList(),
                resolveSigningKey = { _ -> throw AssertionError("No signer") },
            ).deviceRequest.toDataItem()
        ).toHex()

        var latestConfig = initialConfig
        var manageIssuersClicked = false
        var importedPayloadSeen: String? = null
        val container = document.createElement("div")
        document.body!!.appendChild(container)
        val root = createRoot(container.unsafeCast<Element>())
        try {
            val harness = FC<Props> {
                var cfg by useState(initialConfig)
                RequestWorkbenchStep {
                    this.config = cfg
                    this.docTypeRepo = repo
                    this.longfellowCircuits = getDefaultLongfellowCircuits()
                    this.poolStatuses = listOf(
                        BuiltInPoolStatus(
                            profileId = "p384",
                            displayName = "P-384",
                            algorithm = Algorithm.ESP384,
                            browserSupported = true,
                            cachedKeyCount = 1,
                            nextExpiryEpochSeconds = null,
                            lastError = null,
                        )
                    )
                    this.importedKeys = emptyList()
                    this.ephemeralKeys = emptyList()
                    this.trustedAuthorityOptions = listOf(optOther, optMdl)
                    this.onChangeConfig = { next ->
                        latestConfig = next
                        cfg = next
                    }
                    this.onBackToSelect = {}
                    this.onOpenKeysModal = {}
                    this.onOpenTrustedIssuers = { manageIssuersClicked = true }
                    this.onImportDeviceRequest = { raw ->
                        val parsed = parseEncodedDeviceRequestInput(raw)
                        importedPayloadSeen = raw
                        val converted = configFromDeviceRequest(parsed, docTypeRepo = repo)
                        latestConfig = converted
                        cfg = converted
                    }
                }
            }
            root.render(harness.create())
            repeat(20) {
                awaitBrowserTick(50)
                if (container.textContent.orEmpty().contains("Known Claims (click to toggle)")) return@repeat
            }

            // 1. Known mdoc claims across all namespaces (including CHV_1) click-to-toggle
            val doc0Card = container.textContent.orEmpty()
            assertTrue(doc0Card.contains(DrivingLicense.MDL_NAMESPACE), "Expected mDL namespace in known claims")
            assertTrue(doc0Card.contains(DrivingLicense.AAMVA_NAMESPACE), "Expected AAMVA namespace in known claims")
            assertTrue(doc0Card.contains(ISO_23220_5_CHV_1_NAMESPACE), "Expected CHV_1 namespace in known claims")

            val donorChip = findButton(container) { it.textContent?.trim() == "organ_donor" }
            assertNotNull(donorChip, "Expected clickable AAMVA known claim chip")
            donorChip.click()
            awaitBrowserTick(50)
            assertTrue(
                latestConfig.docRequests[0].namespaces
                    .find { it.name == DrivingLicense.AAMVA_NAMESPACE }
                    ?.elements?.any { it.name == "organ_donor" } == true,
                "Expected organ_donor added to AAMVA namespace",
            )

            val chvChip = findButton(container) { it.textContent?.trim() == ISO_23220_5_CHV_1_DATA_ELEMENT }
            assertNotNull(chvChip, "Expected clickable CHV_1 known claim chip")
            chvChip.click()
            awaitBrowserTick(50)
            assertTrue(
                latestConfig.docRequests[0].namespaces
                    .find { it.name == ISO_23220_5_CHV_1_NAMESPACE }
                    ?.elements?.any { it.name == ISO_23220_5_CHV_1_DATA_ELEMENT } == true,
                "Expected CHV_1 added to ISO_23220_5_CHV_1_NAMESPACE",
            )

            // 2. Regression checks: Encryption tab does NOT duplicate ReaderAuth; ZKP tab has no WASM note
            findButton(container) { it.textContent.orEmpty().contains("🔒 Encrypted Docs") }!!.click()
            awaitBrowserTick(50)
            val readerAuthBadgeCount = Regex("🔑 Doc ReaderAuth").findAll(container.textContent.orEmpty()).count()
            assertEquals(1, readerAuthBadgeCount, "Duplicate Doc ReaderAuth badge must not appear in encryption tab")

            findButton(container) { it.textContent.orEmpty().contains("🛡 ZKP") }!!.click()
            awaitBrowserTick(50)
            assertFalse(
                container.textContent.orEmpty().contains("pending WASM support"),
                "Stale WASM pending note must be removed from ZKP tab",
            )

            // 3. SD-JWT known claims toggle keeps "_" namespace + dataElementIdentifierMapping in sync
            assertTrue(
                container.textContent.orEmpty().contains("Requested SD-JWT Claims"),
                "Expected Requested SD-JWT Claims header",
            )
            // Scope inside the docRequests[1] SD-JWT card (docRequests[0] also has a 'family_name' mdoc button)
            val sdJwtHeader = (0 until container.querySelectorAll("h4").length)
                .mapNotNull { container.querySelectorAll("h4").item(it) }
                .firstOrNull { it.textContent?.trim() == "Requested SD-JWT Claims" }
            val sdJwtSection = sdJwtHeader?.parentElement as? org.w3c.dom.Element
            assertNotNull(sdJwtSection, "Expected Requested SD-JWT Claims container")
            val familyChip = findButton(sdJwtSection) { it.textContent?.trim() == "family_name" }
            assertNotNull(familyChip, "Expected clickable SD-JWT claim chip")
            familyChip.click()
            awaitBrowserTick(50)
            assertTrue(
                latestConfig.docRequests[1].namespaces.find { it.name == "_" }
                    ?.elements?.any { it.name == "sdjwtkb_family_name" } == true,
                "Expected sdjwtkb_family_name in '_' namespace",
            )
            assertTrue(
                latestConfig.docRequests[1].dataElementIdentifierMapping.any {
                    it.dataElementName == "sdjwtkb_family_name" && it.jsonPathText.contains("family_name")
                },
                "Expected dataElementIdentifierMapping entry for sdjwtkb_family_name",
            )

            val customPathInput = container.querySelector(
                "input[placeholder='Custom JSON claim path (dot-separated, e.g. address.locality)...']"
            ) as? org.w3c.dom.HTMLInputElement
            assertNotNull(customPathInput)
            setControlledInput(customPathInput, "custom_group.locality")
            awaitBrowserTick(50)
            findButton(container) { it.textContent?.trim() == "+ Add Claim" }!!.click()
            awaitBrowserTick(50)
            assertTrue(
                latestConfig.docRequests[1].dataElementIdentifierMapping.any {
                    it.dataElementName == "sdjwtkb_custom_group_locality" &&
                        it.jsonPathText == """["custom_group","locality"]"""
                },
                "Expected custom_group.locality mapping entry",
            )

            // 4. Promoted Issuer Identifiers picker: chip toggle, header badge, b64url -> hex conversion, X.509 SKI
            val issuerToggle = findButton(container) {
                it.textContent.orEmpty().contains("Issuer Identifiers (issuerIdentifiers)")
            }
            assertNotNull(issuerToggle)
            issuerToggle.click()
            awaitBrowserTick(50)

            findButton(container) { it.textContent.orEmpty().contains("State DMV CA") }!!.click()
            awaitBrowserTick(50)
            assertEquals("11223344", latestConfig.docRequests[0].issuerIdentifiersHex)
            assertTrue(
                container.textContent.orEmpty().contains("🛡 Issuers (1)"),
                "Expected header badge '🛡 Issuers (1)'",
            )

            findButton(container) { it.textContent?.trim() == "Manage Trusted Issuers" }!!.click()
            assertTrue(manageIssuersClicked, "Expected Manage Trusted Issuers callback")

            val fmtSelect = container.querySelector("select[title='AKI input format']")
                as? org.w3c.dom.HTMLSelectElement
            assertNotNull(fmtSelect)
            setControlledSelect(fmtSelect, "base64url")
            awaitBrowserTick(50)
            val b64Input = container.querySelector(
                "input[title='Base64url trusted authority AKI']"
            ) as? org.w3c.dom.HTMLInputElement
            assertNotNull(b64Input)
            setControlledInput(
                b64Input,
                byteArrayOf(0xAA.toByte(), 0xBB.toByte(), 0xCC.toByte(), 0xDD.toByte()).toBase64Url(),
            )
            awaitBrowserTick(50)
            findButton(container) { it.textContent?.trim() == "+ Add AKI" }!!.click()
            awaitBrowserTick(50)
            assertEquals("11223344\naabbccdd", latestConfig.docRequests[0].issuerIdentifiersHex)

            findButton(container) { it.textContent?.trim() == "Extract from X.509 Cert" }!!.click()
            awaitBrowserTick(50)
            val certPasteInput = container.querySelector(
                "input[title='Paste X.509 certificate PEM, Hex, or Base64 to extract SKI']"
            ) as? org.w3c.dom.HTMLInputElement
            assertNotNull(certPasteInput)
            setControlledInput(certPasteInput, caCert.toPem())
            awaitBrowserTick(50)
            findButton(container) { it.textContent?.trim() == "+ Extract AKI" }!!.click()
            awaitBrowserTick(50)
            assertTrue(
                latestConfig.docRequests[0].issuerIdentifiersHex.contains(caSkiHex),
                "Expected extracted X.509 SKI hex in issuerIdentifiersHex",
            )

            val issuerSection = issuerToggle.parentElement as? org.w3c.dom.Element
            assertNotNull(issuerSection, "Expected Issuer Identifiers section container")
            findButton(issuerSection) { it.textContent?.trim() == "Clear" }!!.click()
            awaitBrowserTick(50)
            assertEquals("", latestConfig.docRequests[0].issuerIdentifiersHex)

            // 5. Upgraded UseCases presets & Mandatory/Optional toggle
            findButton(container) { it.textContent.orEmpty().contains("Configure UseCases") }!!.click()
            awaitBrowserTick(50)
            findButton(container) { it.textContent?.trim() == "Any One (OR)" }!!.click()
            awaitBrowserTick(50)
            assertEquals(1, latestConfig.useCases.size)
            assertEquals(listOf(listOf(0), listOf(1)), latestConfig.useCases[0].documentSets.map { it.docRequestIds })

            findButton(container) { it.textContent?.trim() == "Required + Optional" }!!.click()
            awaitBrowserTick(50)
            assertEquals(2, latestConfig.useCases.size)
            assertTrue(latestConfig.useCases[0].mandatory, "UseCase 0 should be mandatory")
            assertFalse(latestConfig.useCases[1].mandatory, "UseCase 1 should be optional")

            findButton(container) { it.textContent?.trim() == "Mandatory" }!!.click()
            awaitBrowserTick(50)
            assertFalse(latestConfig.useCases[0].mandatory)

            // 6. Inline Import DeviceRequest drawer (error stays open; valid hex imports cleanly)
            findButton(container) { it.textContent.orEmpty().contains("Import DeviceRequest") }!!.click()
            awaitBrowserTick(50)
            val importArea = container.querySelector(
                "textarea[placeholder='Paste CBOR hex, base64/base64url, W3C JSON, or CDN...']"
            ) as? org.w3c.dom.HTMLTextAreaElement
            assertNotNull(importArea)
            setControlledTextArea(importArea, "not-valid-hex")
            awaitBrowserTick(50)
            findButton(container) { it.textContent?.trim() == "Import Request" }!!.click()
            awaitBrowserTick(50)
            assertNotNull(
                container.querySelector(
                    "textarea[placeholder='Paste CBOR hex, base64/base64url, W3C JSON, or CDN...']"
                ),
                "Invalid import input must keep drawer open and show error",
            )

            setControlledTextArea(importArea, validImportHex)
            awaitBrowserTick(50)
            findButton(container) { it.textContent?.trim() == "Import Request" }!!.click()
            awaitBrowserTick(50)
            assertEquals(validImportHex, importedPayloadSeen)
            assertEquals("family_name", latestConfig.docRequests[0].namespaces[0].elements[0].name)
        } finally {
            root.unmount()
            container.remove()
        }
    }

    @Test
    fun testResultViewerPanelRevocationStatusSdJwtTableAndTrustBadge() = runTest {
        val now = kotlin.time.Instant.fromEpochSeconds(Clock.System.now().epochSeconds)
        val certFrom = now - 2.days
        val certUntil = now + 30.days
        val docTypeRepo = createVerifierDocTypeRepository()
        val rt = VerifierRuntime.initialize()

        // Build mdoc CA + DS cert + MdocDocument with RevocationStatus.StatusList
        val iacaPriv = Crypto.createEcPrivateKey(EcCurve.P256)
        val iacaCert = MdocUtil.generateIacaCertificate(
            iacaKey = AsymmetricKey.AnonymousExplicit(iacaPriv),
            subject = X500Name.fromName("C=US,CN=ISO Result Test IACA"),
            serial = ASN1Integer(901),
            validFrom = certFrom,
            validUntil = certUntil,
        )
        val dsPriv = Crypto.createEcPrivateKey(EcCurve.P256)
        val dsCert = MdocUtil.generateDsCertificate(
            iacaKey = AsymmetricKey.X509CertifiedExplicit(X509CertChain(listOf(iacaCert)), iacaPriv),
            dsKey = dsPriv.publicKey,
            subject = X500Name.fromName("C=US,CN=ISO Result Test DS"),
            serial = ASN1Integer(902),
            validFrom = certFrom,
            validUntil = certUntil,
        )
        val dsKey = AsymmetricKey.X509CertifiedExplicit(X509CertChain(listOf(dsCert, iacaCert)), dsPriv)

        val storage = EphemeralStorage()
        val secureArea = SoftwareSecureArea.create(storage)
        val secureAreaRepo = SecureAreaRepository.Builder().add(secureArea).build()
        val docStore = buildDocumentStore(storage = storage, secureAreaRepository = secureAreaRepo) {}
        val storeDoc = docStore.createDocument()
        val issuerNs = buildIssuerNamespaces(randomProvider = Random(7)) {
            addNamespace(DrivingLicense.MDL_NAMESPACE) {
                addDataElement("given_name", Tstr("Erika"))
            }
        }
        val mdlCred = KeyBoundMdocCredential.create(
            document = storeDoc,
            asReplacementForIdentifier = null,
            domain = "iso_result_test",
            secureArea = secureArea,
            docType = DrivingLicense.MDL_DOCTYPE,
            createKeySettings = CreateKeySettings(algorithm = Algorithm.ESP256),
        )
        val mso = MobileSecurityObject(
            version = "1.0",
            docType = DrivingLicense.MDL_DOCTYPE,
            signedAt = certFrom,
            validFrom = certFrom,
            validUntil = certUntil,
            expectedUpdate = certUntil,
            digestAlgorithm = Algorithm.SHA256,
            valueDigests = issuerNs.getValueDigests(Algorithm.SHA256),
            deviceKey = mdlCred.getAttestation().publicKey,
            revocationStatus = RevocationStatus.StatusList(
                idx = 7,
                uri = "https://status.example.org/mdoc-list",
                certificate = null,
            ),
        )
        val taggedMso = Cbor.encode(Tagged(Tagged.ENCODED_CBOR, Bstr(Cbor.encode(mso.toDataItem()))))
        val issuerAuth = Cbor.encode(
            Cose.coseSign1Sign(
                signingKey = dsKey,
                message = taggedMso,
                includeMessageInPayload = true,
                protectedHeaders = mapOf(
                    CoseNumberLabel(Cose.COSE_LABEL_ALG) to Algorithm.ES256.coseAlgorithmIdentifier!!.toDataItem(),
                ),
                unprotectedHeaders = mapOf(
                    CoseNumberLabel(Cose.COSE_LABEL_X5CHAIN) to dsKey.certChain.toCoseX5Chain(),
                ),
            ).toDataItem()
        )
        mdlCred.certify(
            ByteString(
                Cbor.encode(
                    buildCborMap {
                        put("nameSpaces", issuerNs.toDataItem())
                        put("issuerAuth", RawCbor(issuerAuth))
                    }
                )
            )
        )
        val st = buildCborArray { add(Simple.NULL); add(Simple.NULL); add(Simple.NULL) }
        val presentedMdoc = MdocDocument.fromPresentment(
            sessionTranscript = st,
            eReaderKey = null,
            credential = mdlCred,
            requestedClaims = listOf(
                MdocRequestedClaim(
                    docType = DrivingLicense.MDL_DOCTYPE,
                    namespaceName = DrivingLicense.MDL_NAMESPACE,
                    dataElementName = "given_name",
                    intentToRetain = false,
                )
            ),
            docRequestIds = listOf(0),
        )

        // Build SD-JWT OtherDocument with valid PNG portrait, dangerous SVG portrait string, and StatusList
        val pngBytes = byteArrayOf(0x89.toByte(), 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D)
        val svgB64 = "<svg xmlns='http://www.w3.org/2000/svg'/>".encodeToByteArray().toBase64()
        val svgDataUri = "data:image/svg+xml;base64,$svgB64"
        val sdJwtHolderPriv = Crypto.createEcPrivateKey(EcCurve.P256)
        val transcriptBytes = Cbor.encode(Tagged(Tagged.ENCODED_CBOR, Bstr(Cbor.encode(st))))
        val transcriptHashB64 = Crypto.digest(Algorithm.SHA256, transcriptBytes).toBase64Url()
        val issuedSdJwt = SdJwt.create(
            issuerKey = dsKey,
            kbKey = sdJwtHolderPriv.publicKey,
            claims = buildJsonObject {
                put("given_name", "Erika")
                put("portrait", pngBytes.toBase64Url())
                put("signature_usual_mark", svgDataUri)
            },
            nonSdClaims = buildJsonObject {
                put("iss", "https://issuer.example")
                put("vct", EUPersonalID.EUPID_VCT)
                put("nbf", certFrom.epochSeconds)
                put(
                    "status",
                    buildJsonObject {
                        put(
                            "status_list",
                            buildJsonObject {
                                put("idx", 42)
                                put("uri", "https://status.example.org/sdjwt-list")
                            },
                        )
                    },
                )
            },
            creationTime = now - 1.days,
            expiresIn = 10.days,
        ).present(
            signingKey = AsymmetricKey.anonymous(sdJwtHolderPriv, Algorithm.ESP256),
            nonce = transcriptHashB64,
            audience = transcriptHashB64,
            creationTime = now,
        )
        val compressedSdJwt = ByteString(issuedSdJwt.compactSerialization.encodeToByteArray().zlibDeflate())
        val devResp = buildDeviceResponse(sessionTranscript = st, status = DeviceResponse.STATUS_OK) {
            addDocument(presentedMdoc)
            addOtherDocument(OtherDocument("dc+sd-jwt", compressedSdJwt, docRequestIds = listOf(1)))
        }.apply {
            verify(sessionTranscript = st, atTime = now)
        }
        val responseResult = VerifierResponseResult(
            transport = VerifierTransport.ANNEX_C,
            timestampEpochMs = now.toEpochMilliseconds(),
            title = "Result Test",
            deviceResponse = devResp,
            deviceRequest = null,
            sessionTranscript = st,
            docEncryptionKeys = emptyMap(),
            verificationError = "",
            transportError = "",
            rawRequestHex = "",
            rawResponseHex = "",
            rawSessionTranscriptHex = "",
            rawEncryptionInfoHex = "",
            rawW3cJson = "",
            readerEngagementUri = "",
            verificationStatus = "verified",
        )

        val container = document.createElement("div")
        document.body!!.appendChild(container)
        val root = createRoot(container.unsafeCast<Element>())
        try {
            rt.builtInTrustManager.setEntries(emptyList())
            root.render(
                ResultViewerPanel.create {
                    this.result = responseResult
                    this.docTypeRepo = docTypeRepo
                    this.runtime = rt
                    this.trustEntriesVersion = 1
                    this.hasTrustedIssuers = false
                    this.onOpenTrustedIssuers = {}
                    this.onOpenInParser = {}
                    this.onOpenX509Inspector = {}
                    this.onBackToConfigure = {}
                }
            )

            var untrustedRendered = false
            repeat(40) {
                awaitBrowserTick(50)
                val t = container.textContent.orEmpty()
                if (t.contains("VERIFIED • CHECK TRUST") &&
                    t.contains("https://status.example.org/mdoc-list") &&
                    t.contains("https://status.example.org/sdjwt-list") &&
                    t.contains("given_name")
                ) {
                    untrustedRendered = true
                    return@repeat
                }
            }
            val actualRendered = container.textContent.orEmpty()
            assertTrue(
                actualRendered.contains("VERIFIED • CHECK TRUST"),
                "Expected 'VERIFIED • CHECK TRUST' badge. Rendered: ${actualRendered.take(800)}",
            )
            assertTrue(
                actualRendered.contains("https://status.example.org/mdoc-list"),
                "Expected mdoc status list URI. Rendered: ${actualRendered.take(800)}",
            )
            assertTrue(
                actualRendered.contains("https://status.example.org/sdjwt-list"),
                "Expected SD-JWT status list URI. Rendered: ${actualRendered.take(800)}",
            )
            assertTrue(
                actualRendered.contains("given_name"),
                "Expected SD-JWT disclosed claim 'given_name'. Rendered: ${actualRendered.take(800)}",
            )
            assertTrue(untrustedRendered)
            assertEquals(
                0,
                container.querySelectorAll("a").length,
                "RevocationStatus URIs must not render as clickable <a> tags",
            )
            val imgs = container.querySelectorAll("img")
            assertEquals(1, imgs.length, "Only safe PNG raster portrait should render as <img>, not SVG")
            val portraitImg = imgs.item(0) as org.w3c.dom.HTMLImageElement
            assertTrue(portraitImg.src.startsWith("data:image/png;base64,"))

            // Expand collapsible SD-JWT inspector
            val inspectBtn = findButton(container) { it.textContent?.trim() == "Inspect Disclosed SD-JWT" }
            assertNotNull(inspectBtn)
            inspectBtn.click()
            awaitBrowserTick(50)
            assertTrue(container.textContent.orEmpty().contains("Hide Raw SD-JWT Inspector"))

            // Check testOnly = true issuer keeps badge at VERIFIED • CHECK TRUST (never green VERIFIED)
            rt.builtInTrustManager.setEntries(
                listOf(
                    TrustEntryX509Cert(
                        identifier = "test-iaca-testonly",
                        metadata = TrustMetadata(displayName = "Test-Only IACA", testOnly = true),
                        certificate = iacaCert,
                    )
                )
            )
            root.render(
                ResultViewerPanel.create {
                    this.result = responseResult
                    this.docTypeRepo = docTypeRepo
                    this.runtime = rt
                    this.trustEntriesVersion = 2
                    this.hasTrustedIssuers = true
                    this.onOpenTrustedIssuers = {}
                    this.onOpenInParser = {}
                    this.onOpenX509Inspector = {}
                    this.onBackToConfigure = {}
                }
            )
            var testOnlyRendered = false
            repeat(40) {
                awaitBrowserTick(50)
                val t = container.textContent.orEmpty()
                if (t.contains("VERIFIED • CHECK TRUST") && t.contains("Test-Only IACA")) {
                    testOnlyRendered = true
                    return@repeat
                }
            }
            assertTrue(
                testOnlyRendered,
                "testOnly = true issuer must keep VERIFIED • CHECK TRUST badge, never green VERIFIED",
            )

            // Now add non-test CA trust entry and bump trustEntriesVersion -> badge upgrades to VERIFIED
            rt.builtInTrustManager.setEntries(
                listOf(
                    TrustEntryX509Cert(
                        identifier = "test-iaca",
                        metadata = TrustMetadata(displayName = "Test IACA", testOnly = false),
                        certificate = iacaCert,
                    )
                )
            )
            root.render(
                ResultViewerPanel.create {
                    this.result = responseResult
                    this.docTypeRepo = docTypeRepo
                    this.runtime = rt
                    this.trustEntriesVersion = 3
                    this.hasTrustedIssuers = true
                    this.onOpenTrustedIssuers = {}
                    this.onOpenInParser = {}
                    this.onOpenX509Inspector = {}
                    this.onBackToConfigure = {}
                }
            )
            var trustedRendered = false
            repeat(40) {
                awaitBrowserTick(50)
                val t = container.textContent.orEmpty()
                if (t.contains("VERIFIED") && !t.contains("VERIFIED • CHECK TRUST")) {
                    trustedRendered = true
                    return@repeat
                }
            }
            assertTrue(trustedRendered, "Trusted non-test CA issuers must render VERIFIED without CHECK TRUST")

            // Encrypted-only response awaiting decryption must NEVER fail open to green VERIFIED
            val encPriv = Crypto.createEcPrivateKey(EcCurve.P256)
            val encParams = EncryptionParameters.fromValues(encPriv.publicKey)
            val encSt = EncryptedDocuments.buildSessionTranscript(st, encParams)
            val encMdoc = MdocDocument.fromPresentment(
                sessionTranscript = encSt,
                eReaderKey = null,
                credential = mdlCred,
                requestedClaims = listOf(
                    MdocRequestedClaim(
                        docType = DrivingLicense.MDL_DOCTYPE,
                        namespaceName = DrivingLicense.MDL_NAMESPACE,
                        dataElementName = "given_name",
                        intentToRetain = false,
                    )
                ),
                docRequestIds = listOf(0),
            )
            val encOnlyResp = buildDeviceResponse(sessionTranscript = st, status = DeviceResponse.STATUS_OK) {
                addEncryptedDocuments(encParams, docRequestIds = listOf(0)) {
                    addDocument(encMdoc)
                }
            }.apply {
                verify(sessionTranscript = st, atTime = now)
            }
            val encOnlyResult = responseResult.copy(deviceResponse = encOnlyResp)
            root.render(
                ResultViewerPanel.create {
                    this.result = encOnlyResult
                    this.docTypeRepo = docTypeRepo
                    this.runtime = rt
                    this.trustEntriesVersion = 4
                    this.hasTrustedIssuers = true
                    this.onOpenTrustedIssuers = {}
                    this.onOpenInParser = {}
                    this.onOpenX509Inspector = {}
                    this.onBackToConfigure = {}
                }
            )
            var encOnlyPending = false
            repeat(40) {
                awaitBrowserTick(50)
                val t = container.textContent.orEmpty()
                if (t.contains("VERIFIED • CHECK TRUST") && t.contains("EncryptedDocuments Block")) {
                    encOnlyPending = true
                    return@repeat
                }
            }
            assertTrue(encOnlyPending, "Encrypted-only response without verified plaintext must not fail open to VERIFIED")

            // SD-JWT fallback when issuer signature verification fails must warn and block trust badge
            val parts = issuedSdJwt.compactSerialization.split("~")
            val jwtSegs = parts[0].split(".")
            val tamperedSig = jwtSegs[2].mapIndexed { idx, ch ->
                if (idx == 0) (if (ch == 'A') 'B' else 'A') else ch
            }.joinToString("")
            val tamperedCompact = (listOf("${jwtSegs[0]}.${jwtSegs[1]}.$tamperedSig") + parts.drop(1))
                .joinToString("~")
            val badSdCompressed = ByteString(tamperedCompact.encodeToByteArray().zlibDeflate())
            val badSdResp = buildDeviceResponse(sessionTranscript = st, status = DeviceResponse.STATUS_OK) {
                addOtherDocument(OtherDocument("dc+sd-jwt", badSdCompressed, docRequestIds = listOf(1)))
            }
            val badSdResult = responseResult.copy(deviceResponse = badSdResp)
            root.render(
                ResultViewerPanel.create {
                    this.result = badSdResult
                    this.docTypeRepo = docTypeRepo
                    this.runtime = rt
                    this.trustEntriesVersion = 5
                    this.hasTrustedIssuers = true
                    this.onOpenTrustedIssuers = {}
                    this.onOpenInParser = {}
                    this.onOpenX509Inspector = {}
                    this.onBackToConfigure = {}
                }
            )
            var unverifiedWarnShown = false
            repeat(40) {
                awaitBrowserTick(50)
                val t = container.textContent.orEmpty()
                if (t.contains("⚠ UNVERIFIED CLAIMS") && t.contains("VERIFIED • CHECK TRUST")) {
                    unverifiedWarnShown = true
                    return@repeat
                }
            }
            assertTrue(
                unverifiedWarnShown,
                "Unverified SD-JWT fallback must show UNVERIFIED CLAIMS banner and VERIFIED • CHECK TRUST",
            )
            assertFalse(
                container.textContent.orEmpty().contains("Trusted Issuer"),
                "Unverified SD-JWT fallback must suppress trusted issuer badge",
            )
        } finally {
            rt.builtInTrustManager.setEntries(emptyList())
            root.unmount()
            container.remove()
        }
    }

    @Test
    fun testAlternativeDataElementsMultiOptionAndMultiElementEditor() = runTest {
        val repo = createVerifierDocTypeRepository()
        val initialConfig = DeviceRequestConfig(
            title = "Alternatives Test",
            versionMode = "1.1",
            docRequests = listOf(
                DocRequestConfig(
                    docType = DrivingLicense.MDL_DOCTYPE,
                    namespaces = listOf(
                        NamespaceConfig(
                            DrivingLicense.MDL_NAMESPACE,
                            listOf(
                                DataElementConfig("given_name", false),
                                DataElementConfig("age_over_18", false),
                            ),
                        )
                    ),
                )
            ),
            deviceRequestInfoEnabled = true,
            useCases = listOf(UseCaseConfig(mandatory = true, documentSets = listOf(DocumentSetConfig(listOf(0))))),
            readerAuthAllKeyRefs = emptyList(),
        )
        var latestConfig = initialConfig
        val container = document.createElement("div")
        document.body!!.appendChild(container)
        val root = createRoot(container.unsafeCast<Element>())
        try {
            val harness = FC<Props> {
                var cfg by useState(initialConfig)
                RequestWorkbenchStep {
                    this.config = cfg
                    this.docTypeRepo = repo
                    this.longfellowCircuits = emptyList()
                    this.poolStatuses = emptyList()
                    this.importedKeys = emptyList()
                    this.ephemeralKeys = emptyList()
                    this.trustedAuthorityOptions = emptyList()
                    this.onChangeConfig = { next ->
                        latestConfig = next
                        cfg = next
                    }
                    this.onBackToSelect = {}
                    this.onOpenKeysModal = {}
                    this.onOpenTrustedIssuers = null
                    this.onImportDeviceRequest = null
                }
            }
            root.render(harness.create())
            repeat(20) {
                awaitBrowserTick(50)
                if (container.textContent.orEmpty().contains("Constraints & Alternatives")) return@repeat
            }

            // Open Constraints & Alternatives tab and add a rule
            findButton(container) { it.textContent.orEmpty().contains("Constraints & Alternatives") }!!.click()
            awaitBrowserTick(50)
            findButton(container) { it.textContent?.trim() == "+ Add Alternative Rule" }!!.click()
            awaitBrowserTick(50)

            assertEquals(1, latestConfig.docRequests[0].alternativeDataElements.size)

            // Outer rule list has no order semantics (no up/down buttons); inner option arrows render disabled.
            assertEquals(0, container.querySelectorAll("button[title='Move alternative rule up']").length)
            assertEquals(0, container.querySelectorAll("button[title='Move alternative rule down']").length)
            val singleOptUp = container.querySelector(
                "button[title='Move alternative option up']"
            ) as? org.w3c.dom.HTMLButtonElement
            val singleOptDown = container.querySelector(
                "button[title='Move alternative option down']"
            ) as? org.w3c.dom.HTMLButtonElement
            assertNotNull(singleOptUp)
            assertNotNull(singleOptDown)
            assertTrue(singleOptUp.disabled, "Expected option-up disabled when only 1 option exists")
            assertTrue(singleOptDown.disabled, "Expected option-down disabled when only 1 option exists")

            // Pick age_over_18 as the requested element to replace
            val reqSelect = container.querySelector(
                "select[title='Pick requested element to replace']"
            ) as? org.w3c.dom.HTMLSelectElement
            assertNotNull(reqSelect, "Expected requested element selector")
            setControlledSelect(reqSelect, "1")
            awaitBrowserTick(50)
            assertEquals(
                ElementRefConfig(DrivingLicense.MDL_NAMESPACE, "age_over_18"),
                latestConfig.docRequests[0].alternativeDataElements[0].requestedElement,
            )

            // Option 1: set first element to birth_date, then add second AND element age_over_21
            val firstElIdInput = container.querySelector(
                "input[title='Alternative element identifier']"
            ) as? org.w3c.dom.HTMLInputElement
            assertNotNull(firstElIdInput)
            setControlledInput(firstElIdInput, "birth_date")
            awaitBrowserTick(50)

            findButton(container) { it.textContent?.trim() == "+ Add Element (AND)" }!!.click()
            awaitBrowserTick(50)
            val altInputsAfterAnd = container.querySelectorAll("input[title='Alternative element identifier']")
            assertEquals(2, altInputsAfterAnd.length, "Expected 2 AND elements in Option 1")
            setControlledInput(altInputsAfterAnd.item(1) as org.w3c.dom.HTMLInputElement, "age_over_21")
            awaitBrowserTick(50)
            assertTrue(container.textContent.orEmpty().contains("AND"), "Expected AND badge for 2nd element")

            // Add Option 2 (OR) and populate it with issue_date via input
            val addOptBtn = findButton(container) { it.textContent?.trim() == "+ Add Option (OR)" }
            assertNotNull(addOptBtn, "Expected '+ Add Option (OR)' button")
            addOptBtn.click()
            awaitBrowserTick(50)
            assertTrue(container.textContent.orEmpty().contains("OR Option 2:"), "Expected 'OR Option 2:' label")
            assertTrue(container.textContent.orEmpty().contains("Preferred"), "Expected 'Preferred' badge on Option 1")

            val optUpBtns = container.querySelectorAll("button[title='Move alternative option up']")
            val optDownBtns = container.querySelectorAll("button[title='Move alternative option down']")
            assertEquals(2, optUpBtns.length)
            assertEquals(2, optDownBtns.length)
            assertTrue((optUpBtns.item(0) as org.w3c.dom.HTMLButtonElement).disabled)
            assertFalse((optUpBtns.item(1) as org.w3c.dom.HTMLButtonElement).disabled)
            assertFalse((optDownBtns.item(0) as org.w3c.dom.HTMLButtonElement).disabled)
            assertTrue((optDownBtns.item(1) as org.w3c.dom.HTMLButtonElement).disabled)

            val altInputsAfterOr = container.querySelectorAll("input[title='Alternative element identifier']")
            assertEquals(3, altInputsAfterOr.length, "Expected 3 total alternative elements across 2 options")
            setControlledInput(altInputsAfterOr.item(2) as org.w3c.dom.HTMLInputElement, "issue_date")
            awaitBrowserTick(50)

            val altRule = latestConfig.docRequests[0].alternativeDataElements[0]
            assertEquals(2, altRule.alternativeSets.size, "Expected 2 OR options")
            assertEquals(
                listOf(
                    ElementRefConfig(DrivingLicense.MDL_NAMESPACE, "birth_date"),
                    ElementRefConfig(DrivingLicense.MDL_NAMESPACE, "age_over_21"),
                ),
                altRule.alternativeSets[0],
            )
            assertEquals(
                listOf(ElementRefConfig(DrivingLicense.MDL_NAMESPACE, "issue_date")),
                altRule.alternativeSets[1],
            )
            val expectedSummary =
                "org.iso.18013.5.1/age_over_18 → " +
                    "org.iso.18013.5.1/birth_date + org.iso.18013.5.1/age_over_21 OR " +
                    "org.iso.18013.5.1/issue_date"
            assertTrue(
                container.textContent.orEmpty().contains(expectedSummary),
                "Expected summary banner with '+' AND and 'OR'. Rendered: ${container.textContent.orEmpty().take(900)}",
            )

            // Verify CBOR DeviceRequest round-trip produces matching AlternativeDataElementSet
            val built = buildSignedDeviceRequest(
                config = latestConfig,
                sessionTranscript = Simple.NULL,
                allZkSpecs = emptyList(),
                resolveSigningKey = { _ -> throw AssertionError("Unused") },
            )
            val builtAlts = built.deviceRequest.docRequests[0].docRequestInfo!!.alternativeDataElements
            assertEquals(1, builtAlts.size)
            assertEquals(ElementReference(DrivingLicense.MDL_NAMESPACE, "age_over_18"), builtAlts[0].requestedElement)
            assertEquals(
                listOf(
                    listOf(
                        ElementReference(DrivingLicense.MDL_NAMESPACE, "birth_date"),
                        ElementReference(DrivingLicense.MDL_NAMESPACE, "age_over_21"),
                    ),
                    listOf(ElementReference(DrivingLicense.MDL_NAMESPACE, "issue_date")),
                ),
                builtAlts[0].alternativeElementSets,
            )

            // Move Option 2 up via preference arrow -> [issue_date] becomes Preferred Option 1
            (container.querySelectorAll("button[title='Move alternative option up']").item(1) as org.w3c.dom.HTMLButtonElement).click()
            awaitBrowserTick(50)
            val reorderedSets = latestConfig.docRequests[0].alternativeDataElements[0].alternativeSets
            assertEquals(
                listOf(ElementRefConfig(DrivingLicense.MDL_NAMESPACE, "issue_date")),
                reorderedSets[0],
            )
            assertEquals(
                listOf(
                    ElementRefConfig(DrivingLicense.MDL_NAMESPACE, "birth_date"),
                    ElementRefConfig(DrivingLicense.MDL_NAMESPACE, "age_over_21"),
                ),
                reorderedSets[1],
            )
            val reorderedSummary =
                "org.iso.18013.5.1/age_over_18 → " +
                    "org.iso.18013.5.1/issue_date OR " +
                    "org.iso.18013.5.1/birth_date + org.iso.18013.5.1/age_over_21"
            assertTrue(container.textContent.orEmpty().contains(reorderedSummary))
            val builtReorderedOpts = buildSignedDeviceRequest(
                config = latestConfig,
                sessionTranscript = Simple.NULL,
                allZkSpecs = emptyList(),
                resolveSigningKey = { _ -> throw AssertionError("Unused") },
            )
            assertEquals(
                listOf(
                    listOf(ElementReference(DrivingLicense.MDL_NAMESPACE, "issue_date")),
                    listOf(
                        ElementReference(DrivingLicense.MDL_NAMESPACE, "birth_date"),
                        ElementReference(DrivingLicense.MDL_NAMESPACE, "age_over_21"),
                    ),
                ),
                builtReorderedOpts.deviceRequest.docRequests[0].docRequestInfo!!.alternativeDataElements[0]
                    .alternativeElementSets,
            )

            // Move Option 1 down via preference arrow -> restores original option order
            (container.querySelectorAll("button[title='Move alternative option down']").item(0) as org.w3c.dom.HTMLButtonElement).click()
            awaitBrowserTick(50)
            val restoredSets = latestConfig.docRequests[0].alternativeDataElements[0].alternativeSets
            assertEquals(
                listOf(
                    ElementRefConfig(DrivingLicense.MDL_NAMESPACE, "birth_date"),
                    ElementRefConfig(DrivingLicense.MDL_NAMESPACE, "age_over_21"),
                ),
                restoredSets[0],
            )
            assertEquals(
                listOf(ElementRefConfig(DrivingLicense.MDL_NAMESPACE, "issue_date")),
                restoredSets[1],
            )
            val builtRestoredOpts = buildSignedDeviceRequest(
                config = latestConfig,
                sessionTranscript = Simple.NULL,
                allZkSpecs = emptyList(),
                resolveSigningKey = { _ -> throw AssertionError("Unused") },
            )
            assertEquals(
                listOf(
                    listOf(
                        ElementReference(DrivingLicense.MDL_NAMESPACE, "birth_date"),
                        ElementReference(DrivingLicense.MDL_NAMESPACE, "age_over_21"),
                    ),
                    listOf(ElementReference(DrivingLicense.MDL_NAMESPACE, "issue_date")),
                ),
                builtRestoredOpts.deviceRequest.docRequests[0].docRequestInfo!!.alternativeDataElements[0]
                    .alternativeElementSets,
            )

            // Add a second alternative rule (still no outer rule reorder arrows), then remove it
            findButton(container) { it.textContent?.trim() == "+ Add Alternative Rule" }!!.click()
            awaitBrowserTick(50)
            assertEquals(2, latestConfig.docRequests[0].alternativeDataElements.size)
            assertEquals(
                ElementRefConfig(DrivingLicense.MDL_NAMESPACE, "given_name"),
                latestConfig.docRequests[0].alternativeDataElements[1].requestedElement,
            )
            assertEquals(0, container.querySelectorAll("button[title='Move alternative rule up']").length)
            assertEquals(0, container.querySelectorAll("button[title='Move alternative rule down']").length)

            val removeRuleBtns = container.querySelectorAll("button[title='Remove alternative rule']")
            assertEquals(2, removeRuleBtns.length)
            (removeRuleBtns.item(1) as org.w3c.dom.HTMLButtonElement).click()
            awaitBrowserTick(50)
            assertEquals(1, latestConfig.docRequests[0].alternativeDataElements.size)

            // Remove 2nd AND element, then remove Option 2
            val removeElBtn = container.querySelector(
                "button[title='Remove element from option']"
            ) as? org.w3c.dom.HTMLButtonElement
            assertNotNull(removeElBtn)
            removeElBtn.click()
            awaitBrowserTick(50)
            assertEquals(1, latestConfig.docRequests[0].alternativeDataElements[0].alternativeSets[0].size)

            val removeOptBtns = container.querySelectorAll("button[title='Remove alternative option']")
            assertEquals(2, removeOptBtns.length)
            (removeOptBtns.item(1) as org.w3c.dom.HTMLButtonElement).click()
            awaitBrowserTick(50)
            assertEquals(1, latestConfig.docRequests[0].alternativeDataElements[0].alternativeSets.size)
        } finally {
            root.unmount()
            container.remove()
        }
    }

    @Test
    fun testEditRawDeviceRequestCdnModeSigningSyncAndBounds() = runTest {
        val now = Clock.System.now()
        val readerPriv = Crypto.createEcPrivateKey(EcCurve.P256)
        val readerCert = X509Cert.Builder(
            publicKey = readerPriv.publicKey,
            signingKey = AsymmetricKey.anonymous(readerPriv, Algorithm.ESP256),
            serialNumber = ASN1Integer(901),
            subject = X500Name.fromName("C=US,CN=Raw CDN Test Reader"),
            issuer = X500Name.fromName("C=US,CN=Raw CDN Test Reader"),
            validFrom = now - 1.days,
            validUntil = now + 30.days,
        ).includeSubjectKeyIdentifier().build()
        val readerKey = AsymmetricKey.X509CertifiedExplicit(
            certChain = X509CertChain(listOf(readerCert)),
            privateKey = readerPriv,
        )
        val transcript = buildCborArray {
            add(Simple.NULL)
            add(Simple.NULL)
            add("raw-cdn-test")
        }

        val repo = createVerifierDocTypeRepository()
        val initialConfig = DeviceRequestConfig(
            title = "Raw CDN Test",
            versionMode = "1.1",
            docRequests = listOf(
                DocRequestConfig(
                    docType = DrivingLicense.MDL_DOCTYPE,
                    namespaces = listOf(
                        NamespaceConfig(
                            DrivingLicense.MDL_NAMESPACE,
                            listOf(DataElementConfig("given_name", false)),
                        )
                    ),
                )
            ),
            deviceRequestInfoEnabled = true,
            useCases = listOf(UseCaseConfig(mandatory = true, documentSets = listOf(DocumentSetConfig(listOf(0))))),
            readerAuthAllKeyRefs = listOf(KeyRefs.BUILTIN_P384),
        )
        val initialBuilt = buildSignedDeviceRequest(
            config = initialConfig,
            sessionTranscript = transcript,
            allZkSpecs = emptyList(),
            resolveSigningKey = { _ -> readerKey to false },
        )
        val initialPreviewItem = initialBuilt.deviceRequest.toDataItem()

        var latestConfig = initialConfig
        val container = document.createElement("div")
        document.body!!.appendChild(container)
        val root = createRoot(container.unsafeCast<Element>())
        try {
            val harness = FC<Props> {
                var cfg by useState(initialConfig)
                RequestWorkbenchStep {
                    this.config = cfg
                    this.docTypeRepo = repo
                    this.longfellowCircuits = emptyList()
                    this.poolStatuses = emptyList()
                    this.importedKeys = emptyList()
                    this.ephemeralKeys = emptyList()
                    this.trustedAuthorityOptions = emptyList()
                    this.previewDeviceRequest = initialPreviewItem
                    this.onChangeConfig = { next ->
                        latestConfig = next
                        cfg = next
                    }
                    this.onBackToSelect = {}
                    this.onOpenKeysModal = {}
                    this.onOpenTrustedIssuers = null
                    this.onImportDeviceRequest = null
                }
            }
            root.render(harness.create())
            repeat(20) {
                awaitBrowserTick(50)
                if (container.textContent.orEmpty().contains("Edit Raw DeviceRequest CDN")) return@repeat
            }

            // 1. Toggle into Raw DeviceRequest CDN mode; verify readerAuthAll stripped and visual cards hidden
            val enterRawBtn = findButton(container) { it.textContent?.trim() == "Edit Raw DeviceRequest CDN" }
            assertNotNull(enterRawBtn)
            enterRawBtn.click()
            awaitBrowserTick(50)

            assertNotNull(findButton(container) { it.textContent?.trim() == "Switch to Visual Builder" })
            val seededCdn = latestConfig.rawDeviceRequestCdnOverride
            assertNotNull(seededCdn)
            assertTrue(seededCdn.contains(DrivingLicense.MDL_DOCTYPE))
            assertFalse(seededCdn.contains("readerAuthAll"), "Expected readerAuthAll stripped from editable CDN")
            assertFalse(container.textContent.orEmpty().contains("Requested Namespaces & Data Elements"))
            assertFalse(hasMissingV11UseCases(latestConfig))

            val rawArea = container.querySelector("textarea[title='Raw DeviceRequest CDN']")
                as? org.w3c.dom.HTMLTextAreaElement
            assertNotNull(rawArea)

            // 2. Build edited raw CDN with family_name:true + deviceRequestInfo custom_ext:42 and Format CDN
            val editedReq = DeviceRequest.Builder(
                sessionTranscript = Simple.NULL,
                deviceRequestInfo = org.multipaz.mdoc.request.DeviceRequestInfo.fromValues(
                    useCases = listOf(
                        org.multipaz.mdoc.request.UseCase(
                            mandatory = true,
                            documentSets = listOf(org.multipaz.mdoc.request.DocumentSet(listOf(0))),
                            purposeHints = emptyMap(),
                        )
                    ),
                    otherInfo = mapOf("custom_ext" to 42L.toDataItem()),
                ),
                version = "1.1",
            ).addDocRequest(
                docType = DrivingLicense.MDL_DOCTYPE,
                nameSpaces = mapOf(
                    DrivingLicense.MDL_NAMESPACE to mapOf("given_name" to false, "family_name" to true)
                ),
            ).build()
            val compactEditedCdn = Cdn.encode(editedReq.toDataItem(), CdnGeneratorOptions.Default)
            setControlledTextArea(rawArea, compactEditedCdn)
            awaitBrowserTick(50)
            findButton(container) { it.textContent?.trim() == "Format CDN" }!!.click()
            awaitBrowserTick(50)

            val builtEdited = buildSignedDeviceRequest(
                config = latestConfig,
                sessionTranscript = transcript,
                allZkSpecs = emptyList(),
                resolveSigningKey = { _ -> readerKey to false },
            )
            assertEquals(
                true,
                builtEdited.deviceRequest.docRequests[0].nameSpaces[DrivingLicense.MDL_NAMESPACE]?.get("family_name"),
            )
            assertEquals(
                42L,
                builtEdited.deviceRequest.deviceRequestInfo?.dataItem?.getOrNull("custom_ext")?.asNumber,
            )
            builtEdited.deviceRequest.verifyReaderAuthentication(sessionTranscript = transcript, atTime = now)

            // 3. v1.0 CDN with readerAuthAll selected fails closed until Reader Authentication is cleared
            val v10Req = DeviceRequest.Builder(
                sessionTranscript = Simple.NULL,
                deviceRequestInfo = null,
                version = "1.0",
            ).addDocRequest(
                docType = DrivingLicense.MDL_DOCTYPE,
                nameSpaces = mapOf(DrivingLicense.MDL_NAMESPACE to mapOf("given_name" to false)),
            ).build()
            setControlledTextArea(rawArea, Cdn.encode(v10Req.toDataItem(), CdnGeneratorOptions.Pretty))
            awaitBrowserTick(50)
            assertTrue(container.textContent.orEmpty().contains("DeviceRequest CDN error:"))
            assertFailsWith<IllegalArgumentException> {
                buildSignedDeviceRequest(
                    config = latestConfig,
                    sessionTranscript = transcript,
                    allZkSpecs = emptyList(),
                    resolveSigningKey = { _ -> readerKey to false },
                )
            }

            findButton(container) { it.textContent?.trim() == "Clear" }!!.click()
            awaitBrowserTick(50)
            assertFalse(container.textContent.orEmpty().contains("DeviceRequest CDN error:"))
            val builtV10 = buildSignedDeviceRequest(
                config = latestConfig,
                sessionTranscript = transcript,
                allZkSpecs = emptyList(),
                resolveSigningKey = { _ -> throw AssertionError("Unsigned v1.0 must not request signing key") },
            )
            assertEquals("1.0", builtV10.deviceRequest.version)

            // 4. Malformed CDN shows error & fails build; switching back reverts cleanly to visual fields
            setControlledTextArea(rawArea, "{")
            awaitBrowserTick(50)
            assertTrue(container.textContent.orEmpty().contains("DeviceRequest CDN error:"))
            assertFailsWith<Throwable> {
                buildSignedDeviceRequest(
                    config = latestConfig,
                    sessionTranscript = transcript,
                    allZkSpecs = emptyList(),
                    resolveSigningKey = { _ -> readerKey to false },
                )
            }

            findButton(container) { it.textContent?.trim() == "Switch to Visual Builder" }!!.click()
            awaitBrowserTick(50)
            assertEquals(null, latestConfig.rawDeviceRequestCdnOverride)
            assertEquals(
                listOf("given_name"),
                latestConfig.docRequests[0].namespaces[0].elements.map { it.name },
            )

            // 5. Re-enter raw mode, enter valid edited CDN with document_number & test_flag, switch back & sync
            findButton(container) { it.textContent?.trim() == "Edit Raw DeviceRequest CDN" }!!.click()
            awaitBrowserTick(50)
            val syncArea = container.querySelector("textarea[title='Raw DeviceRequest CDN']")
                as org.w3c.dom.HTMLTextAreaElement
            val syncReq = DeviceRequest.Builder(
                sessionTranscript = Simple.NULL,
                deviceRequestInfo = org.multipaz.mdoc.request.DeviceRequestInfo.fromValues(
                    useCases = listOf(
                        org.multipaz.mdoc.request.UseCase(
                            mandatory = true,
                            documentSets = listOf(org.multipaz.mdoc.request.DocumentSet(listOf(0))),
                            purposeHints = emptyMap(),
                        )
                    ),
                    otherInfo = mapOf("test_flag" to true.toDataItem()),
                ),
                version = "1.1",
            ).addDocRequest(
                docType = DrivingLicense.MDL_DOCTYPE,
                nameSpaces = mapOf(DrivingLicense.MDL_NAMESPACE to mapOf("document_number" to true)),
            ).build()
            setControlledTextArea(syncArea, Cdn.encode(syncReq.toDataItem(), CdnGeneratorOptions.Pretty))
            awaitBrowserTick(50)
            findButton(container) { it.textContent?.trim() == "Switch to Visual Builder" }!!.click()
            awaitBrowserTick(50)

            assertEquals(null, latestConfig.rawDeviceRequestCdnOverride)
            assertEquals(
                listOf("document_number"),
                latestConfig.docRequests[0].namespaces[0].elements.map { it.name },
            )
            assertEquals(true, latestConfig.docRequests[0].namespaces[0].elements[0].intentToRetain)
            assertEquals(
                listOf(OtherInfoEntryConfig("test_flag", "true")),
                latestConfig.deviceRequestOtherInfo,
            )

            // 6. Template JSON serialization & negative bounds checks
            val withRaw = initialConfig.copy(rawDeviceRequestCdnOverride = compactEditedCdn)
            val rtJson = deviceRequestConfigToJsonString(withRaw)
            assertEquals(compactEditedCdn, deviceRequestConfigFromJsonString(rtJson).rawDeviceRequestCdnOverride)
            val nullOverride = deviceRequestConfigFromJsonString(
                """{"title":"t","docRequests":[],"rawDeviceRequestCdnOverride":null}"""
            )
            assertEquals(null, nullOverride.rawDeviceRequestCdnOverride)

            val privateKeyPayloads = listOf(
                "-----BEGIN PRIVATE KEY-----\nabcd",
                """{"kty":"EC","crv":"P-256","x":"1","y":"2","d":"secret"}""",
                "{1: 2, -1: 1, -4: h'01020304'}",
            )
            for (secret in privateKeyPayloads) {
                assertTrue(containsPrivateKeyMaterial(secret), "Expected private key detection for: $secret")
                val leakCfg = initialConfig.copy(rawDeviceRequestCdnOverride = secret)
                assertFalse(deviceRequestConfigToJsonString(leakCfg).contains("rawDeviceRequestCdnOverride"))
                assertFailsWith<IllegalArgumentException> {
                    deviceRequestConfigFromJsonString(
                        buildJsonObject {
                            put("title", "secret")
                            put("rawDeviceRequestCdnOverride", secret)
                        }.toString()
                    )
                }
            }
            assertFalse(containsPrivateKeyMaterial("""{"kty":"EC","crv":"P-256","x":"1","y":"2"}"""))
            assertFalse(containsPrivateKeyMaterial(compactEditedCdn))

            val oversized = "a".repeat(512 * 1024 + 1)
            assertFailsWith<IllegalArgumentException> { parseRawDeviceRequestCdn(oversized) }
            assertFailsWith<IllegalArgumentException> {
                buildSignedDeviceRequest(
                    config = initialConfig.copy(rawDeviceRequestCdnOverride = oversized),
                    sessionTranscript = transcript,
                    allZkSpecs = emptyList(),
                    resolveSigningKey = { _ -> readerKey to false },
                )
            }
            assertFailsWith<IllegalArgumentException> { parseRawDeviceRequestCdn("[1, 2]") }
            assertFailsWith<IllegalArgumentException> {
                parseRawDeviceRequestCdn("""{"version": "1.1", "docRequests": []}""")
            }
            assertFailsWith<IllegalArgumentException> {
                deviceRequestConfigFromJsonString(
                    buildJsonObject {
                        put("title", "too-big")
                        put("rawDeviceRequestCdnOverride", oversized)
                    }.toString()
                )
            }
        } finally {
            readerPriv.close()
            root.unmount()
            container.remove()
        }
    }

    @Test
    fun testBlankCustomRequestStartsEmptyAllowsRemovingToZeroAndUnpopulatedAdd() = runTest {
        val repo = createVerifierDocTypeRepository()
        val emptyCfg = DeviceRequestConfig(
            title = "Blank",
            docRequests = emptyList(),
            useCases = emptyList(),
            readerAuthAllKeyRefs = emptyList(),
        )
        assertFalse(hasMissingV11UseCases(emptyCfg))
        val emptyErr = assertFailsWith<IllegalArgumentException> {
            buildSignedDeviceRequest(
                config = emptyCfg,
                sessionTranscript = Simple.NULL,
                allZkSpecs = emptyList(),
                resolveSigningKey = { _ -> throw AssertionError("Unused") },
            )
        }
        assertTrue(emptyErr.message.orEmpty().contains("At least one DocRequest must be configured"))

        val unpopulatedErr = assertFailsWith<IllegalArgumentException> {
            buildSignedDeviceRequest(
                config = emptyCfg.copy(docRequests = listOf(DocRequestConfig(docType = "", namespaces = emptyList()))),
                sessionTranscript = Simple.NULL,
                allZkSpecs = emptyList(),
                resolveSigningKey = { _ -> throw AssertionError("Unused") },
            )
        }
        assertTrue(unpopulatedErr.message.orEmpty().contains("requires a DocType / VCT"))

        var latestConfig = emptyCfg
        val container = document.createElement("div")
        document.body!!.appendChild(container)
        val root = createRoot(container.unsafeCast<Element>())
        try {
            val harness = FC<Props> {
                var inWorkbench by useState(false)
                var cfg by useState(emptyCfg)
                var transport by useState(VerifierTransport.ANNEX_C)
                var buildErr by useState("")
                var previewHex by useState("")
                var previewJson by useState("")
                var previewItem by useState<org.multipaz.cbor.DataItem?>(null)

                useEffect(inWorkbench, cfg, transport) {
                    if (!inWorkbench) return@useEffect
                    if (cfg.docRequests.isEmpty() && cfg.rawDeviceRequestCdnOverride == null) {
                        previewItem = null
                        previewHex = ""
                        previewJson = ""
                        buildErr = "At least one DocRequest must be configured"
                        return@useEffect
                    }
                    mainScope.launch {
                        try {
                            val built = buildSignedDeviceRequest(
                                config = cfg,
                                sessionTranscript = Simple.NULL,
                                allZkSpecs = emptyList(),
                                resolveSigningKey = { _ -> throw AssertionError("No key configured") },
                            )
                            val item = built.deviceRequest.toDataItem()
                            val encoded = Cbor.encode(item)
                            previewItem = item
                            previewHex = encoded.toHex()
                            previewJson = """{"protocol":"org-iso-mdoc"}"""
                            buildErr = ""
                        } catch (e: Throwable) {
                            previewItem = null
                            previewHex = ""
                            previewJson = ""
                            buildErr = e.message ?: "Failed to build DeviceRequest"
                        }
                    }
                }

                if (!inWorkbench) {
                    SelectRequestStep {
                        this.docTypeRepo = repo
                        this.multiDocRequests = emptyList()
                        this.longfellowCircuits = emptyList()
                        this.defaultKeyRef = null
                        this.onSelectConfig = { selected ->
                            latestConfig = selected
                            cfg = selected
                            inWorkbench = true
                        }
                    }
                } else {
                    RequestWorkbenchStep {
                        this.config = cfg
                        this.docTypeRepo = repo
                        this.longfellowCircuits = emptyList()
                        this.poolStatuses = emptyList()
                        this.importedKeys = emptyList()
                        this.ephemeralKeys = emptyList()
                        this.trustedAuthorityOptions = emptyList()
                        this.previewDeviceRequest = previewItem
                        this.onChangeConfig = { next ->
                            latestConfig = next
                            cfg = next
                        }
                        this.onBackToSelect = { inWorkbench = false }
                        this.onOpenKeysModal = {}
                        this.onOpenTrustedIssuers = null
                        this.onImportDeviceRequest = null
                    }
                    RequestPreviewPanel {
                        this.config = cfg
                        this.transport = transport
                        this.origin = "https://verifier.example"
                        this.nonceHex = "00".repeat(32)
                        this.hpkePrivateKey = null
                        this.annexAScheme = "mdoc://"
                        this.bleMaxWriteSize = 512
                        this.sessionEncryptionCurve = EcCurve.P256
                        this.previewDeviceRequest = previewItem
                        this.previewW3cJson = previewJson
                        this.previewDevReqHex = previewHex
                        this.previewReaderEngagement = null
                        this.previewReaderEngagementHex = ""
                        this.previewVersion = "1.1"
                        this.previewSignatures = emptyList()
                        this.previewPlaceholderUsed = false
                        this.buildError = buildErr
                        this.isInvoking = false
                        this.invokeError = ""
                        this.onChangeTransport = { transport = it }
                        this.onChangeOrigin = {}
                        this.onChangeNonceHex = {}
                        this.onRegenerateNonce = {}
                        this.onRegenerateHpkeKey = {}
                        this.onChangeAnnexAScheme = {}
                        this.onChangeBleMaxWriteSize = {}
                        this.onChangeSessionEncryptionCurve = {}
                        this.onInvokeAnnexC = {}
                        this.onInvokeAnnexA = {}
                        this.onInvokeProximityBle = {}
                        this.onInvokeProximityBleDeviceQr = {}
                        this.onManualDecryptAnnexC = {}
                        this.onShareTemplate = {}
                        this.onOpenTrustedIssuers = null
                        this.onOpenInParser = {}
                    }
                }
            }

            root.render(harness.create())
            repeat(20) {
                awaitBrowserTick(50)
                if (container.textContent.orEmpty().contains("+ Blank Custom Request")) return@repeat
            }

            val blankCustomBtn = findButton(container) { it.textContent?.trim() == "+ Blank Custom Request" }
            assertNotNull(blankCustomBtn, "Expected '+ Blank Custom Request' button")
            blankCustomBtn.click()
            awaitBrowserTick(50)
            awaitBrowserTick(50)

            assertTrue(latestConfig.docRequests.isEmpty(), "Blank Custom Request must start with 0 DocRequests")
            assertTrue(latestConfig.useCases.isEmpty(), "Blank Custom Request must start with 0 UseCases")
            assertTrue(container.textContent.orEmpty().contains("No DocRequests configured yet"))
            assertTrue(container.textContent.orEmpty().contains("At least one DocRequest must be configured"))
            assertFalse(container.textContent.orEmpty().contains("18013-5 v1.1 requires UseCases"))

            val annexCBtn = findButton(container) { it.textContent.orEmpty().contains("Request Credentials (Annex C)") }
            assertNotNull(annexCBtn)
            assertTrue(annexCBtn.disabled, "Annex C invoke button must be disabled when 0 DocRequests exist")

            // Switch to Annex A and confirm Annex A CTA is also disabled with 0 DocRequests
            val annexATab = findButton(container) { it.textContent?.trim() == VerifierTransport.ANNEX_A.label }
            assertNotNull(annexATab, "Expected Annex A transport button")
            annexATab.click()
            awaitBrowserTick(50)
            val annexABtn = findButton(container) { it.textContent.orEmpty().contains("Generate Annex A QR") }
            assertNotNull(annexABtn)
            assertTrue(annexABtn.disabled, "Annex A invoke button must be disabled when 0 DocRequests exist")
            val annexCTab = findButton(container) { it.textContent?.trim() == VerifierTransport.ANNEX_C.label }
            assertNotNull(annexCTab, "Expected Annex C transport button")
            annexCTab.click()
            awaitBrowserTick(50)

            // "+ Add DocRequest" creates an unpopulated DocRequest without pre-selecting mDL
            val addDocBtn = findButton(container) { it.textContent?.trim() == "+ Add DocRequest" }
            assertNotNull(addDocBtn, "Expected '+ Add DocRequest' button")
            addDocBtn.click()
            awaitBrowserTick(50)
            awaitBrowserTick(50)
            assertEquals(1, latestConfig.docRequests.size)
            assertEquals("", latestConfig.docRequests[0].docType)
            assertTrue(latestConfig.docRequests[0].namespaces.isEmpty())
            val docTypeInput = container.querySelector(
                "input[title='DocType or VCT identifier']"
            ) as? org.w3c.dom.HTMLInputElement
            assertNotNull(docTypeInput)
            assertEquals("", docTypeInput.value)
            assertTrue(container.textContent.orEmpty().contains("requires a DocType / VCT"))
            assertTrue(
                findButton(container) { it.textContent.orEmpty().contains("Request Credentials (Annex C)") }!!.disabled,
                "Annex C invoke button must stay disabled while DocRequest is unpopulated",
            )

            // Select known mDL DocType -> populates DocType & sample elements -> CTA becomes enabled
            val dtSelect = container.querySelector(
                "select[title='Select known DocumentType or VCT']"
            ) as? org.w3c.dom.HTMLSelectElement
            assertNotNull(dtSelect)
            setControlledSelect(dtSelect, "mdoc:${DrivingLicense.MDL_DOCTYPE}")
            awaitBrowserTick(50)
            awaitBrowserTick(50)
            assertEquals(DrivingLicense.MDL_DOCTYPE, latestConfig.docRequests[0].docType)
            assertTrue(latestConfig.docRequests[0].namespaces.isNotEmpty())
            assertFalse(
                findButton(container) { it.textContent.orEmpty().contains("Request Credentials (Annex C)") }!!.disabled,
                "Annex C invoke button must enable once DocRequest is populated cleanly",
            )

            // "Remove DocRequest" must remain available even on the sole DocRequest #0 and drop back to 0
            val removeDocBtn = findButton(container) { it.textContent?.trim() == "Remove DocRequest" }
            assertNotNull(removeDocBtn, "Expected 'Remove DocRequest' button even when only 1 DocRequest exists")
            removeDocBtn.click()
            awaitBrowserTick(50)
            awaitBrowserTick(50)

            assertTrue(latestConfig.docRequests.isEmpty(), "Expected 0 DocRequests after removing the sole card")
            assertTrue(latestConfig.useCases.isEmpty(), "Expected UseCases cleaned up when removing to 0")
            assertTrue(container.textContent.orEmpty().contains("No DocRequests configured yet"))
            assertTrue(container.textContent.orEmpty().contains("At least one DocRequest must be configured"))
            assertTrue(
                findButton(container) { it.textContent.orEmpty().contains("Request Credentials (Annex C)") }!!.disabled,
            )
        } finally {
            root.unmount()
            container.remove()
        }
    }

    @Test
    fun testRequestPreviewAndResultViewerShowMdocreaderUriScheme() = runTest {
        val docTypeRepo = createVerifierDocTypeRepository()
        val rt = VerifierRuntime.initialize()
        val serviceUuid = UUID.fromString("00000002-a123-48ce-896b-4c76973373e6")
        val eReaderKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val reItem = buildReaderEngagement(
            eReaderKey = eReaderKey.publicKey,
            version = "1.1",
        ) {
            addConnectionMethod(MdocConnectionMethod.Ble.GattPeripheral(uuid = serviceUuid))
        }.toDataItem(MdocEngagementType.READER_QR)
        val encodedRe = Cbor.encode(reItem)
        val readerEngagementUri = "${ReaderEngagement.QR_URI_PREFIX}${encodedRe.toBase64Url()}"
        val emptyCfg = DeviceRequestConfig(
            title = "Blank",
            docRequests = emptyList(),
            useCases = emptyList(),
        )

        val previewContainer = document.createElement("div")
        document.body!!.appendChild(previewContainer)
        val previewRoot = createRoot(previewContainer.unsafeCast<Element>())
        try {
            previewRoot.render(
                RequestPreviewPanel.create {
                    this.config = emptyCfg
                    this.transport = VerifierTransport.PROXIMITY_BLE_READER_QR
                    this.origin = "https://verifier.example"
                    this.nonceHex = "00".repeat(32)
                    this.hpkePrivateKey = null
                    this.annexAScheme = "mdoc"
                    this.bleMaxWriteSize = 512
                    this.sessionEncryptionCurve = EcCurve.P256
                    this.previewDeviceRequest = null
                    this.previewW3cJson = ""
                    this.previewDevReqHex = ""
                    this.previewReaderEngagement = reItem
                    this.previewReaderEngagementHex = encodedRe.toHex()
                    this.previewVersion = "1.1"
                    this.previewSignatures = emptyList()
                    this.previewPlaceholderUsed = false
                    this.buildError = ""
                    this.isInvoking = false
                    this.invokeError = ""
                    this.onChangeTransport = {}
                    this.onChangeOrigin = {}
                    this.onChangeNonceHex = {}
                    this.onRegenerateNonce = {}
                    this.onRegenerateHpkeKey = {}
                    this.onChangeAnnexAScheme = {}
                    this.onChangeBleMaxWriteSize = {}
                    this.onChangeSessionEncryptionCurve = {}
                    this.onInvokeAnnexC = {}
                    this.onInvokeAnnexA = {}
                    this.onInvokeProximityBle = {}
                    this.onInvokeProximityBleDeviceQr = {}
                    this.onManualDecryptAnnexC = {}
                    this.onShareTemplate = {}
                    this.onOpenTrustedIssuers = null
                    this.onOpenInParser = {}
                }
            )
            var reTabBtn: org.w3c.dom.HTMLButtonElement? = null
            repeat(20) {
                awaitBrowserTick(50)
                reTabBtn = findButton(previewContainer) { it.textContent?.trim() == "ReaderEngagement CBOR" }
                if (reTabBtn != null) return@repeat
            }
            assertNotNull(reTabBtn, "Expected 'ReaderEngagement CBOR' tab button")
            reTabBtn!!.click()
            repeat(20) {
                awaitBrowserTick(50)
                if (previewContainer.textContent.orEmpty().contains("mdocreader:<base64url(ReaderEngagement)>")) {
                    return@repeat
                }
            }
            assertTrue(
                previewContainer.textContent.orEmpty().contains("mdocreader:<base64url(ReaderEngagement)>"),
                "Expected mdocreader: template in RequestPreviewPanel, got: ${previewContainer.textContent}",
            )
        } finally {
            previewRoot.unmount()
            previewContainer.remove()
        }

        val resultContainer = document.createElement("div")
        document.body!!.appendChild(resultContainer)
        val resultRoot = createRoot(resultContainer.unsafeCast<Element>())
        try {
            val responseResult = VerifierResponseResult(
                transport = VerifierTransport.PROXIMITY_BLE_READER_QR,
                timestampEpochMs = Clock.System.now().toEpochMilliseconds(),
                title = "Reader QR Result Test",
                deviceResponse = null,
                deviceRequest = null,
                sessionTranscript = null,
                docEncryptionKeys = emptyMap(),
                verificationError = "",
                transportError = "",
                rawRequestHex = "",
                rawResponseHex = "",
                rawSessionTranscriptHex = "",
                rawEncryptionInfoHex = "",
                rawW3cJson = "",
                readerEngagementUri = readerEngagementUri,
                verificationStatus = "verified",
            )
            resultRoot.render(
                ResultViewerPanel.create {
                    this.result = responseResult
                    this.docTypeRepo = docTypeRepo
                    this.runtime = rt
                    this.trustEntriesVersion = 1
                    this.hasTrustedIssuers = false
                    this.onOpenTrustedIssuers = {}
                    this.onOpenInParser = {}
                    this.onOpenX509Inspector = {}
                    this.onBackToConfigure = {}
                }
            )
            var rawTabBtn: org.w3c.dom.HTMLButtonElement? = null
            repeat(20) {
                awaitBrowserTick(50)
                rawTabBtn = findButton(resultContainer) { it.textContent?.trim() == "Raw CBOR / CDN" }
                if (rawTabBtn != null) return@repeat
            }
            assertNotNull(rawTabBtn, "Expected 'Raw CBOR / CDN' tab button")
            rawTabBtn!!.click()
            repeat(20) {
                awaitBrowserTick(50)
                val t = resultContainer.textContent.orEmpty()
                if (t.contains("ReaderEngagement CBOR Diagnostic") &&
                    t.contains("00000002a12348ce896b4c76973373e6")
                ) {
                    return@repeat
                }
            }
            val rawText = resultContainer.textContent.orEmpty()
            assertTrue(
                rawText.contains("ReaderEngagement CBOR Diagnostic"),
                "Expected ReaderEngagement CBOR Diagnostic heading, got: $rawText",
            )
            assertFalse(
                rawText.contains("Failed to render ReaderEngagement CBOR CDN"),
                "Unexpected CDN decode failure: $rawText",
            )
            assertTrue(
                rawText.contains("00000002a12348ce896b4c76973373e6"),
                "Expected decoded ReaderEngagement UUID hex in CDN output, got: $rawText",
            )
        } finally {
            resultRoot.unmount()
            resultContainer.remove()
        }
    }

    @Test
    fun testResultViewerPanelDisplaysCapturedRevocationArtifactsAndEmbeddedCert() = runTest {
        val now = kotlin.time.Instant.fromEpochSeconds(Clock.System.now().epochSeconds)
        val certFrom = now - 2.days
        val certUntil = now + 30.days
        val docTypeRepo = createVerifierDocTypeRepository()
        val rt = VerifierRuntime.initialize()
        rt.clearRevocationCache()

        val iacaPriv = Crypto.createEcPrivateKey(EcCurve.P256)
        val iacaCert = MdocUtil.generateIacaCertificate(
            iacaKey = AsymmetricKey.AnonymousExplicit(iacaPriv),
            subject = X500Name.fromName("C=US,CN=ISO Artifact Test IACA"),
            serial = ASN1Integer(991),
            validFrom = certFrom,
            validUntil = certUntil,
            revocationAggregationUri = "https://issuer.example/agg",
        )
        val dsPriv = Crypto.createEcPrivateKey(EcCurve.P256)
        val dsCert = MdocUtil.generateDsCertificate(
            iacaKey = AsymmetricKey.X509CertifiedExplicit(X509CertChain(listOf(iacaCert)), iacaPriv),
            dsKey = dsPriv.publicKey,
            subject = X500Name.fromName("C=US,CN=ISO Artifact Test DS"),
            serial = ASN1Integer(992),
            validFrom = certFrom,
            validUntil = certUntil,
        )
        val dsKey = AsymmetricKey.X509CertifiedExplicit(X509CertChain(listOf(dsCert, iacaCert)), dsPriv)

        val storage = EphemeralStorage()
        val secureArea = SoftwareSecureArea.create(storage)
        val secureAreaRepo = SecureAreaRepository.Builder().add(secureArea).build()
        val docStore = buildDocumentStore(storage = storage, secureAreaRepository = secureAreaRepo) {}
        val storeDoc = docStore.createDocument()
        val issuerNs = buildIssuerNamespaces(randomProvider = Random(11)) {
            addNamespace(DrivingLicense.MDL_NAMESPACE) {
                addDataElement("given_name", Tstr("Alice"))
            }
        }
        val mdlCred = KeyBoundMdocCredential.create(
            document = storeDoc,
            asReplacementForIdentifier = null,
            domain = "iso_artifact_test",
            secureArea = secureArea,
            docType = DrivingLicense.MDL_DOCTYPE,
            createKeySettings = CreateKeySettings(algorithm = Algorithm.ESP256),
        )
        val revokedId = ByteString(byteArrayOf(0x11, 0x22, 0x33, 0x44))
        val idListUri = "https://issuer.example/idlist/artifact.cwt"
        val jwtStatusUri = "https://issuer.example/status/artifact.jwt"
        val oversizedStatusUri = "https://issuer.example/status/oversized.cwt"
        val aggUri = "https://issuer.example/agg"

        val idListBytes = IdentifierList(
            identifiers = setOf(revokedId),
            creationTime = now - 1.days,
            expirationTime = now + 2.days,
            aggregationUri = aggUri,
        ).serializeAsCwt(dsKey, idListUri)
        val jwtStatusBytes = StatusList.Builder(2).apply {
            addStatus(0, 1)
        }.build().compress(aggregationUri = aggUri).serializeAsJwt(dsKey, jwtStatusUri).encodeToByteArray()
        val manifestBytes = """{"status_lists":["$idListUri","$jwtStatusUri"]}""".encodeToByteArray()
        val oversizedCwtBytes = ByteArray(MAX_REVOCATION_HASH_LINK_BYTES + 256) { 0xA5.toByte() }

        val mso1 = MobileSecurityObject(
            version = "1.0",
            docType = DrivingLicense.MDL_DOCTYPE,
            signedAt = certFrom,
            validFrom = certFrom,
            validUntil = certUntil,
            expectedUpdate = certUntil,
            digestAlgorithm = Algorithm.SHA256,
            valueDigests = issuerNs.getValueDigests(Algorithm.SHA256),
            deviceKey = mdlCred.getAttestation().publicKey,
            revocationStatus = RevocationStatus.IdentifierList(
                id = revokedId,
                uri = idListUri,
                certificate = dsCert,
            ),
        )
        val taggedMso1 = Cbor.encode(Tagged(Tagged.ENCODED_CBOR, Bstr(Cbor.encode(mso1.toDataItem()))))
        val issuerAuth1 = Cbor.encode(
            Cose.coseSign1Sign(
                signingKey = dsKey,
                message = taggedMso1,
                includeMessageInPayload = true,
                protectedHeaders = mapOf(
                    CoseNumberLabel(Cose.COSE_LABEL_ALG) to Algorithm.ES256.coseAlgorithmIdentifier!!.toDataItem(),
                ),
                unprotectedHeaders = mapOf(
                    CoseNumberLabel(Cose.COSE_LABEL_X5CHAIN) to dsKey.certChain.toCoseX5Chain(),
                ),
            ).toDataItem()
        )
        mdlCred.certify(
            ByteString(
                Cbor.encode(
                    buildCborMap {
                        put("nameSpaces", issuerNs.toDataItem())
                        put("issuerAuth", RawCbor(issuerAuth1))
                    }
                )
            )
        )

        val storeDoc2 = docStore.createDocument()
        val mdlCred2 = KeyBoundMdocCredential.create(
            document = storeDoc2,
            asReplacementForIdentifier = null,
            domain = "iso_artifact_test_2",
            secureArea = secureArea,
            docType = DrivingLicense.MDL_DOCTYPE,
            createKeySettings = CreateKeySettings(algorithm = Algorithm.ESP256),
        )
        val mso2 = MobileSecurityObject(
            version = "1.0",
            docType = DrivingLicense.MDL_DOCTYPE,
            signedAt = certFrom,
            validFrom = certFrom,
            validUntil = certUntil,
            expectedUpdate = certUntil,
            digestAlgorithm = Algorithm.SHA256,
            valueDigests = issuerNs.getValueDigests(Algorithm.SHA256),
            deviceKey = mdlCred2.getAttestation().publicKey,
            revocationStatus = RevocationStatus.StatusList(
                idx = 1,
                uri = oversizedStatusUri,
                certificate = null,
            ),
        )
        val taggedMso2 = Cbor.encode(Tagged(Tagged.ENCODED_CBOR, Bstr(Cbor.encode(mso2.toDataItem()))))
        val issuerAuth2 = Cbor.encode(
            Cose.coseSign1Sign(
                signingKey = dsKey,
                message = taggedMso2,
                includeMessageInPayload = true,
                protectedHeaders = mapOf(
                    CoseNumberLabel(Cose.COSE_LABEL_ALG) to Algorithm.ES256.coseAlgorithmIdentifier!!.toDataItem(),
                ),
                unprotectedHeaders = mapOf(
                    CoseNumberLabel(Cose.COSE_LABEL_X5CHAIN) to dsKey.certChain.toCoseX5Chain(),
                ),
            ).toDataItem()
        )
        mdlCred2.certify(
            ByteString(
                Cbor.encode(
                    buildCborMap {
                        put("nameSpaces", issuerNs.toDataItem())
                        put("issuerAuth", RawCbor(issuerAuth2))
                    }
                )
            )
        )

        val st = buildCborArray { add(Simple.NULL); add(Simple.NULL); add(Simple.NULL) }
        val presentedMdoc1 = MdocDocument.fromPresentment(
            sessionTranscript = st,
            eReaderKey = null,
            credential = mdlCred,
            requestedClaims = listOf(
                MdocRequestedClaim(
                    docType = DrivingLicense.MDL_DOCTYPE,
                    namespaceName = DrivingLicense.MDL_NAMESPACE,
                    dataElementName = "given_name",
                    intentToRetain = false,
                )
            ),
            docRequestIds = listOf(0),
        )
        val presentedMdoc2 = MdocDocument.fromPresentment(
            sessionTranscript = st,
            eReaderKey = null,
            credential = mdlCred2,
            requestedClaims = listOf(
                MdocRequestedClaim(
                    docType = DrivingLicense.MDL_DOCTYPE,
                    namespaceName = DrivingLicense.MDL_NAMESPACE,
                    dataElementName = "given_name",
                    intentToRetain = false,
                )
            ),
            docRequestIds = listOf(1),
        )
        val transcriptBytes = Cbor.encode(Tagged(Tagged.ENCODED_CBOR, Bstr(Cbor.encode(st))))
        val transcriptHashB64 = Crypto.digest(Algorithm.SHA256, transcriptBytes).toBase64Url()
        val sdJwtHolderPriv = Crypto.createEcPrivateKey(EcCurve.P256)
        val issuedSdJwt = SdJwt.create(
            issuerKey = dsKey,
            kbKey = sdJwtHolderPriv.publicKey,
            claims = buildJsonObject { put("given_name", "Alice") },
            nonSdClaims = buildJsonObject {
                put("iss", "https://issuer.example")
                put("vct", EUPersonalID.EUPID_VCT)
                put("nbf", certFrom.epochSeconds)
                put(
                    "status",
                    buildJsonObject {
                        put(
                            "status_list",
                            buildJsonObject {
                                put("idx", 0)
                                put("uri", jwtStatusUri)
                            },
                        )
                    },
                )
            },
            creationTime = now - 1.days,
            expiresIn = 10.days,
        ).present(
            signingKey = AsymmetricKey.anonymous(sdJwtHolderPriv, Algorithm.ESP256),
            nonce = transcriptHashB64,
            audience = transcriptHashB64,
            creationTime = now,
        )
        val compressedSdJwt = ByteString(issuedSdJwt.compactSerialization.encodeToByteArray().zlibDeflate())
        val devResp = buildDeviceResponse(sessionTranscript = st, status = DeviceResponse.STATUS_OK) {
            addDocument(presentedMdoc1)
            addDocument(presentedMdoc2)
            addOtherDocument(OtherDocument("dc+sd-jwt", compressedSdJwt, docRequestIds = listOf(2)))
        }.apply {
            verify(sessionTranscript = st, atTime = now)
        }

        // Seed captured artifacts directly in VerifierRuntime's RevocationArtifactStore
        rt.builtInTrustManager.setEntries(
            listOf(
                TrustEntryX509Cert(
                    identifier = "artifact-test-iaca",
                    metadata = TrustMetadata(displayName = "Artifact Test IACA"),
                    certificate = iacaCert,
                )
            )
        )
        rt.revocationArtifactStore.record(
            uri = idListUri,
            acceptHeader = "application/identifierlist+cwt",
            response = RevocationProxyFetchResponse(status = 200, contentType = "application/identifierlist+cwt"),
            decodedBody = idListBytes,
        )
        rt.revocationArtifactStore.record(
            uri = jwtStatusUri,
            acceptHeader = "application/statuslist+jwt",
            response = RevocationProxyFetchResponse(status = 200, contentType = "application/statuslist+jwt"),
            decodedBody = jwtStatusBytes,
        )
        rt.revocationArtifactStore.record(
            uri = aggUri,
            acceptHeader = "application/json",
            response = RevocationProxyFetchResponse(status = 200, contentType = "application/json"),
            decodedBody = manifestBytes,
        )
        rt.revocationArtifactStore.record(
            uri = oversizedStatusUri,
            acceptHeader = "application/statuslist+cwt",
            response = RevocationProxyFetchResponse(status = 200, contentType = "application/statuslist+cwt"),
            decodedBody = oversizedCwtBytes,
        )

        val openedPaths = mutableListOf<String>()
        val openedX509Pems = mutableListOf<String>()
        val container = document.createElement("div")
        document.body!!.appendChild(container)
        val root = createRoot(container.unsafeCast<Element>())
        try {
            root.render(
                ResultViewerPanel.create {
                    this.result = VerifierResponseResult(
                        transport = VerifierTransport.ANNEX_C,
                        timestampEpochMs = now.toEpochMilliseconds(),
                        title = "Artifact Viewer Test",
                        deviceResponse = devResp,
                        deviceRequest = null,
                        sessionTranscript = st,
                        docEncryptionKeys = emptyMap(),
                        verificationError = "",
                        transportError = "",
                        rawRequestHex = "",
                        rawResponseHex = "",
                        rawSessionTranscriptHex = "",
                        rawEncryptionInfoHex = "",
                        rawW3cJson = "",
                        readerEngagementUri = "",
                        verificationStatus = "verified",
                    )
                    this.docTypeRepo = docTypeRepo
                    this.runtime = rt
                    this.trustEntriesVersion = 1
                    this.hasTrustedIssuers = true
                    this.onOpenTrustedIssuers = {}
                    this.onOpenInParser = { openedPaths += it }
                    this.onOpenX509Inspector = { openedX509Pems += it }
                    this.onBackToConfigure = {}
                }
            )

            // Wait for trust evaluation & auto revocation attempts to settle
            repeat(30) {
                awaitBrowserTick(50)
                if (container.textContent.orEmpty().contains("Alice")) return@repeat
            }

            // Verify "Raw CBOR / CDN" renders decoded revocation artifacts + signer /x509
            val rawTabBtn = findButton(container) { it.textContent?.trim() == "Raw CBOR / CDN" }
            assertNotNull(rawTabBtn)
            rawTabBtn.click()
            repeat(20) {
                awaitBrowserTick(50)
                if (container.textContent.orEmpty().contains("Revocation Artifacts Decoded")) return@repeat
            }
            val rawTabText = container.textContent.orEmpty()
            assertTrue(rawTabText.contains("Revocation Artifacts Decoded"), "Got: $rawTabText")
            assertTrue(rawTabText.contains("identifier_list: 1 revoked identifier(s)"))
            assertTrue(rawTabText.contains("# CWT Claims Payload (decoded)"))
            assertTrue(rawTabText.contains("// JWT Claims Payload"))
            assertTrue(rawTabText.contains("Advertised lists: 2"))
            assertTrue(rawTabText.contains("Embedded Status Signing Certificate"))
            assertTrue(rawTabText.contains("Revocation Token Signer Certificate Chain"))
            val inspectX509Btn = findButton(container) { it.textContent?.trim() == "Inspect /x509" }
            assertNotNull(inspectX509Btn)
            inspectX509Btn.click()
            assertTrue(openedX509Pems.isNotEmpty(), "Expected /x509 inspector callback when clicking Inspect /x509")
            assertNull(container.querySelector("a"), "Must not render untrusted <a> links in Raw CBOR / CDN")

            // Verify "Hex & Artifacts" renders raw payloads, Copy, /cbor#, /sdjwt#, and >64 KiB guard
            val artifactsTabBtn = findButton(container) { it.textContent?.trim() == "Hex & Artifacts" }
            assertNotNull(artifactsTabBtn)
            artifactsTabBtn.click()
            repeat(20) {
                awaitBrowserTick(50)
                if (container.textContent.orEmpty().contains("Revocation Raw Artifacts")) return@repeat
            }
            val artifactsText = container.textContent.orEmpty()
            assertTrue(artifactsText.contains("Revocation Raw Artifacts"), "Got: $artifactsText")
            assertTrue(artifactsText.contains(idListBytes.toHex()))
            assertTrue(artifactsText.contains(jwtStatusBytes.decodeToString().trim()))
            assertTrue(artifactsText.contains("Too large for URL hash inspector (> 64 KiB)"))

            val cborBtns = mutableListOf<org.w3c.dom.HTMLButtonElement>()
            val allBtns = container.querySelectorAll("button")
            for (i in 0 until allBtns.length) {
                val btn = allBtns.item(i) as? org.w3c.dom.HTMLButtonElement ?: continue
                if (btn.textContent?.trim() == "Open in CBOR Decoder ↗") cborBtns += btn
            }
            assertEquals(1, cborBtns.size, "Oversized >64 KiB CWT must not get /cbor# link; only the small CWT should")
            cborBtns.single().click()
            assertTrue(openedPaths.any { it == "/cbor#${idListBytes.toHex()}" }, "Expected /cbor# path, got: $openedPaths")

            val jwtBtn = findButton(container) { it.textContent?.trim() == "Open in JWT / SD-JWT Inspector ↗" }
            assertNotNull(jwtBtn)
            jwtBtn.click()
            assertTrue(
                openedPaths.any { it.startsWith("/sdjwt#") && it.contains(jwtStatusBytes.decodeToString().trim()) },
                "Expected /sdjwt# path, got: $openedPaths",
            )

            val signerBtn = findButton(container) { it.textContent?.trim() == "Inspect Signer /x509" }
            assertNotNull(signerBtn)
            val prevCount = openedX509Pems.size
            signerBtn.click()
            assertEquals(prevCount + 1, openedX509Pems.size)

            val copyBtn = findButton(container) { it.textContent?.trim() == "Copy" }
            assertNotNull(copyBtn)
            copyBtn.click()
            awaitBrowserTick(50)
            assertNotNull(findButton(container) { it.textContent?.trim() == "Copied!" })
        } finally {
            rt.clearRevocationCache()
            root.unmount()
            container.remove()
        }
    }

    @Test
    fun testRequestWorkbenchPurposeHintsUiAndSummary() = runTest {
        val docTypeRepo = createVerifierDocTypeRepository()
        val initialCfg = DeviceRequestConfig(
            title = "Purpose Hints UI Test",
            versionMode = "1.1",
            docRequests = listOf(
                DocRequestConfig(
                    docType = DrivingLicense.MDL_DOCTYPE,
                    namespaces = listOf(
                        NamespaceConfig(
                            name = DrivingLicense.MDL_NAMESPACE,
                            elements = listOf(DataElementConfig("family_name", false)),
                        )
                    ),
                )
            ),
            deviceRequestInfoEnabled = true,
            useCases = listOf(
                UseCaseConfig(
                    mandatory = true,
                    documentSets = listOf(DocumentSetConfig(listOf(0))),
                    purposeHints = emptyList(),
                )
            ),
            readerAuthAllKeyRefs = emptyList(),
        )
        var latestConfig = initialCfg

        val container = document.createElement("div")
        document.body!!.appendChild(container)
        val root = createRoot(container.unsafeCast<Element>())
        try {
            val harness = FC<Props> {
                var cfg by useState(initialCfg)
                RequestWorkbenchStep {
                    this.config = cfg
                    this.docTypeRepo = docTypeRepo
                    this.longfellowCircuits = emptyList()
                    this.poolStatuses = emptyList()
                    this.importedKeys = emptyList()
                    this.ephemeralKeys = emptyList()
                    this.trustedAuthorityOptions = emptyList()
                    this.previewDeviceRequest = null
                    this.onChangeConfig = { next ->
                        latestConfig = next
                        cfg = next
                    }
                    this.onBackToSelect = {}
                    this.onOpenKeysModal = {}
                    this.onOpenTrustedIssuers = null
                    this.onImportDeviceRequest = null
                }
                RequestPreviewPanel {
                    this.config = cfg
                    this.transport = VerifierTransport.ANNEX_C
                    this.origin = "https://verifier.example"
                    this.nonceHex = "00".repeat(32)
                    this.hpkePrivateKey = null
                    this.annexAScheme = "mdoc://"
                    this.bleMaxWriteSize = 512
                    this.sessionEncryptionCurve = EcCurve.P256
                    this.previewDeviceRequest = null
                    this.previewW3cJson = ""
                    this.previewDevReqHex = ""
                    this.previewReaderEngagement = null
                    this.previewReaderEngagementHex = ""
                    this.previewVersion = "1.1"
                    this.previewSignatures = emptyList()
                    this.previewPlaceholderUsed = false
                    this.buildError = ""
                    this.isInvoking = false
                    this.invokeError = ""
                    this.onChangeTransport = {}
                    this.onChangeOrigin = {}
                    this.onChangeNonceHex = {}
                    this.onRegenerateNonce = {}
                    this.onRegenerateHpkeKey = {}
                    this.onChangeAnnexAScheme = {}
                    this.onChangeBleMaxWriteSize = {}
                    this.onChangeSessionEncryptionCurve = {}
                    this.onInvokeAnnexC = {}
                    this.onInvokeAnnexA = {}
                    this.onInvokeProximityBle = {}
                    this.onInvokeProximityBleDeviceQr = {}
                    this.onManualDecryptAnnexC = {}
                    this.onShareTemplate = {}
                    this.onOpenTrustedIssuers = null
                    this.onOpenInParser = {}
                }
            }

            root.render(harness.create())
            repeat(20) {
                awaitBrowserTick(50)
                if (findButton(container) { it.textContent.orEmpty().contains("Configure UseCases") } != null) {
                    return@repeat
                }
            }
            val ucToggle = findButton(container) { it.textContent.orEmpty().contains("Configure UseCases") }
            assertNotNull(ucToggle, "Expected 'Configure UseCases & otherInfo ▼' button")
            ucToggle.click()
            awaitBrowserTick(50)

            val drivingBtn = findButton(container) { it.textContent?.trim() == "Driving Privileges (2)" }
            assertNotNull(drivingBtn, "Expected 'Driving Privileges (2)' preset button")
            drivingBtn.click()
            awaitBrowserTick(50)
            awaitBrowserTick(50)

            assertEquals(
                listOf(PurposeHintConfig(ISO_18013_PURPOSE_CONTROLLER_ID, 2)),
                latestConfig.useCases.single().purposeHints,
            )
            assertTrue(container.textContent.orEmpty().contains("Driving Privileges (org.iso.jtc1.sc17:2)"))

            // Switch to Summary tab in RequestPreviewPanel and verify Purpose Hints row updates
            val summaryTab = findButton(container) { it.textContent?.trim() == "Summary" }
            assertNotNull(summaryTab)
            summaryTab.click()
            awaitBrowserTick(50)
            assertTrue(
                container.textContent.orEmpty().contains("Purpose Hints") &&
                    container.textContent.orEmpty().contains("Driving Privileges (org.iso.jtc1.sc17:2)"),
            )

            // Add custom purpose hint row and test duplicate controller ID warning
            val addCustomBtn = findButton(container) { it.textContent?.trim() == "+ Add Custom Purpose Hint" }
            assertNotNull(addCustomBtn)
            addCustomBtn.click()
            awaitBrowserTick(50)

            val controllerInputs = mutableListOf<org.w3c.dom.HTMLInputElement>()
            val allInputs = container.querySelectorAll("input")
            for (i in 0 until allInputs.length) {
                val inp = allInputs.item(i) as? org.w3c.dom.HTMLInputElement ?: continue
                if (inp.placeholder == "Controller ID (e.g. org.iso.jtc1.sc17)") controllerInputs += inp
            }
            assertEquals(2, controllerInputs.size)
            setControlledInput(controllerInputs[1], "com.example.custom")
            awaitBrowserTick(50)

            val codeInputs = mutableListOf<org.w3c.dom.HTMLInputElement>()
            val refreshedInputs = container.querySelectorAll("input")
            for (i in 0 until refreshedInputs.length) {
                val inp = refreshedInputs.item(i) as? org.w3c.dom.HTMLInputElement ?: continue
                if (inp.placeholder == "Code") codeInputs += inp
            }
            assertEquals(2, codeInputs.size)
            setControlledInput(codeInputs[1], "7")
            awaitBrowserTick(50)
            assertTrue(
                latestConfig.useCases.single().purposeHints.contains(PurposeHintConfig("com.example.custom", 7)),
                "Got hints: ${latestConfig.useCases.single().purposeHints}",
            )

            // Enter duplicate controller ID -> warning banner must appear
            setControlledInput(controllerInputs[1], "org.iso.jtc1.sc17")
            awaitBrowserTick(50)
            assertTrue(container.textContent.orEmpty().contains("Duplicate controller ID(s): org.iso.jtc1.sc17"))
        } finally {
            root.unmount()
            container.remove()
        }
    }
}
