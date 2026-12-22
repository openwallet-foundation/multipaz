@file:OptIn(kotlin.time.ExperimentalTime::class)

package org.multipaz.tools.frontend.issuer

import kotlinx.browser.document
import kotlinx.browser.window
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.test.runTest
import kotlinx.datetime.LocalDate
import kotlinx.serialization.builtins.ListSerializer
import kotlinx.serialization.json.Json
import org.multipaz.tools.frontend.admin.AdminIdentityDto
import org.multipaz.tools.frontend.admin.AdminIssuedCredentialDto
import org.multipaz.tools.frontend.admin.AdminIssuedCredentialTypeSummaryDto
import org.multipaz.tools.frontend.admin.AdminStatusDto
import org.multipaz.tools.frontend.admin.AdminWalletInstanceDetailDto
import org.multipaz.tools.frontend.admin.AdminWalletInstanceDto
import org.multipaz.tools.frontend.admin.IdentityModalComponent
import org.multipaz.tools.frontend.admin.IdentityProfile
import org.multipaz.tools.frontend.admin.ServerAdminComponent
import org.multipaz.tools.frontend.admin.WalletCertModalComponent
import org.multipaz.tools.frontend.admin.computeClientDefaultProfile
import org.multipaz.tools.frontend.admin.parseClientX509CertToPem
import org.w3c.dom.HTMLElement
import react.create
import react.dom.client.createRoot
import web.dom.Element
import kotlin.coroutines.resume
import kotlin.js.Promise
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

class IssuerAndAdminUiTest {

    private suspend fun awaitBrowserTick(ms: Int = 50) {
        suspendCancellableCoroutine { cont ->
            val id = window.setTimeout({ cont.resume(Unit) }, ms)
            cont.invokeOnCancellation { window.clearTimeout(id) }
        }
    }

    private fun setNativeInputValue(input: web.html.HTMLInputElement, value: String) {
        val setter = js("Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, 'value').set")
        setter.call(input, value)
        input.dispatchEvent(web.events.Event(web.events.EventType("input"), web.events.EventInit(bubbles = true)))
    }

    private fun sampleDraft(): CredentialClaimsDraft = CredentialClaimsDraft(
        configurationId = "mDL",
        format = "mso_mdoc",
        docTypeOrVct = "org.iso.18013.5.1.mDL",
        identityId = "erika_mustermann",
        hasDerivedAgeFields = true,
        derivedAgeAutoSync = true,
        derivedAgeSourceBirthDate = "1986-03-14",
        groups = listOf(
            ClaimNamespaceGroupDto(
                id = "org.iso.18013.5.1",
                label = "Namespace: org.iso.18013.5.1",
                fields = listOf(
                    ClaimFieldDto(id = "family_name", label = "Family name", type = "string", mandatory = true, included = true, value = "Mustermann"),
                    ClaimFieldDto(
                        id = "document_number",
                        label = "Document number",
                        type = "string",
                        mandatory = true,
                        included = true,
                        value = "DL-11112222",
                        randomizer = "mdl_document_number",
                    ),
                    ClaimFieldDto(id = "birth_date", label = "Birth date", type = "date", mandatory = true, included = true, value = "1986-03-14"),
                    ClaimFieldDto(id = "age_in_years", label = "Age in years", type = "number", mandatory = false, included = true, derived = true, value = "40"),
                    ClaimFieldDto(id = "age_birth_year", label = "Birth year", type = "number", mandatory = false, included = true, derived = true, value = "1986"),
                    ClaimFieldDto(id = "age_over_18", label = "Age over 18", type = "boolean", mandatory = false, included = true, derived = true, value = "true"),
                    ClaimFieldDto(id = "age_over_21", label = "Age over 21", type = "boolean", mandatory = false, included = true, derived = true, value = "true"),
                ),
            )
        ),
    )

    @Test
    fun updateDraftFieldAndComputeModifiedCount() {
        val base = sampleDraft()
        assertEquals(0, computeModifiedFieldCount(base, base))

        val edited = updateDraftField(base, "org.iso.18013.5.1", "family_name") {
            it.copy(value = "Updated", modified = true)
        }
        assertEquals("Updated", edited.groups.first().fields.first { it.id == "family_name" }.value)
        assertEquals(1, computeModifiedFieldCount(edited, base))
    }

    @Test
    fun recomputeDraftDerivedAgeRespectsAutoSyncToggle() {
        val today = LocalDate(2026, 6, 15)
        val base = sampleDraft()

        // Auto-sync enabled: DOB in 2010 -> age 16, over 18 false, over 21 false.
        val synced = recomputeDraftDerivedAgeClient(base, "2010-01-01", today)
        val fields = synced.groups.first().fields.associateBy { it.id }
        assertEquals("16", fields["age_in_years"]!!.value)
        assertEquals("2010", fields["age_birth_year"]!!.value)
        assertEquals("false", fields["age_over_18"]!!.value)
        assertEquals("false", fields["age_over_21"]!!.value)

        // Auto-sync disabled: values stay unchanged.
        val manual = base.copy(derivedAgeAutoSync = false)
        val untouched = recomputeDraftDerivedAgeClient(manual, "2010-01-01", today)
        assertEquals("true", untouched.groups.first().fields.first { it.id == "age_over_18" }.value)
    }

    @Test
    fun parseClientX509CertRejectsPrivateKeysBundlesAndGarbage() {
        assertTrue(parseClientX509CertToPem(rawText = "").isFailure)
        assertTrue(
            parseClientX509CertToPem(
                rawText = "-----BEGIN PRIVATE KEY-----\nMIIE\n-----END PRIVATE KEY-----"
            ).isFailure
        )
        assertTrue(
            parseClientX509CertToPem(
                rawText = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n-----BEGIN CERTIFICATE-----\nBBBB\n-----END CERTIFICATE-----"
            ).isFailure
        )
        assertTrue(parseClientX509CertToPem(rawText = "not a certificate").isFailure)
    }

    @Test
    fun dataElementCustomizerOpensByDefaultAndRollsRandomizedField() = runTest {
        val json = testJson()
        val rollValues = listOf("DL-99998888", "DL-77776666")
        var rollCount = 0
        val originalFetch = window.asDynamic().fetch
        window.asDynamic().fetch = { url: String, _: dynamic ->
            val response: dynamic = js("({})")
            if (url.startsWith("/api/issuer/randomize")) {
                val value = rollValues[rollCount.coerceAtMost(rollValues.lastIndex)]
                rollCount++
                val body = json.encodeToString(
                    RandomizeFieldResponseDto.serializer(),
                    RandomizeFieldResponseDto(kind = "mdl_document_number", value = value),
                )
                response.status = 200
                response.text = { Promise.resolve(body) }
            } else {
                response.status = 404
                response.text = { Promise.resolve("""{"error":"not_found"}""") }
            }
            Promise.resolve<dynamic>(response)
        }
        val container = document.createElement("div")
        document.body!!.appendChild(container)
        val root = createRoot(container.unsafeCast<Element>())
        val draftData = sampleDraft()
        var latestDraft: CredentialClaimsDraft = draftData
        try {
            fun renderDraft(d: CredentialClaimsDraft?) {
                root.render(
                    DataElementCustomizerComponent.create {
                        draft = d
                        baselineDraft = draftData
                        onDraftChanged = { updated ->
                            latestDraft = updated
                            renderDraft(updated)
                        }
                    }
                )
            }

            renderDraft(null)
            awaitBrowserTick(60)
            assertEquals("", container.textContent.orEmpty())

            renderDraft(draftData)
            awaitBrowserTick(60)

            // Open by default without needing to click the accordion header.
            val card = container.firstElementChild
            assertTrue(card != null, "Expected customizer card root element")
            val cardText = card.textContent.orEmpty()
            assertTrue("Customize data elements" in cardText)
            assertTrue("Namespace: org.iso.18013.5.1" in cardText, "Expected customizer expanded by default: $cardText")
            assertTrue("Family name" in cardText, "Expected 'Family name' inside expanded card: $cardText")
            assertTrue("Randomize" in cardText, "Expected header Randomize button: $cardText")

            val diceBtn = container.querySelector("button[aria-label=\"Randomize Document number\"]") as? HTMLElement
            assertTrue(diceBtn != null, "Expected inline dice button for document_number")
            diceBtn.click()
            awaitBrowserTick(100)
            assertEquals("DL-99998888", latestDraft.groups.first().fields.first { it.id == "document_number" }.value)
            assertEquals(null, diceBtn.getAttribute("disabled"), "Dice button must re-enable after first roll completes")

            // Clicking the exact same dice button again must roll a second value.
            diceBtn.click()
            awaitBrowserTick(100)
            assertEquals("DL-77776666", latestDraft.groups.first().fields.first { it.id == "document_number" }.value)
            assertEquals(null, diceBtn.getAttribute("disabled"), "Dice button must re-enable after second roll completes")
            assertEquals(2, rollCount)
        } finally {
            root.unmount()
            container.remove()
            window.asDynamic().fetch = originalFetch
        }
    }

    @Test
    fun walletCertModalTransitionsClosedToOpenWithoutHookError() = runTest {
        val container = document.createElement("div")
        document.body!!.appendChild(container)
        val root = createRoot(container.unsafeCast<Element>())
        try {
            root.render(
                WalletCertModalComponent.create {
                    isOpen = false
                    existingWallet = null
                    onClose = {}
                    onSaved = {}
                }
            )
            awaitBrowserTick(60)
            assertEquals("", container.textContent.orEmpty())

            root.render(
                WalletCertModalComponent.create {
                    isOpen = true
                    existingWallet = null
                    onClose = {}
                    onSaved = {}
                }
            )
            awaitBrowserTick(60)
            assertTrue("Add Trusted Wallet" in container.textContent.orEmpty())
        } finally {
            root.unmount()
            container.remove()
        }
    }

    @Test
    fun cameraCaptureModalTransitionsClosedToOpenToClosedWithoutHookError() = runTest {
        val container = document.createElement("div")
        document.body!!.appendChild(container)
        val root = createRoot(container.unsafeCast<Element>())
        try {
            root.render(
                CameraCaptureModal.create {
                    isOpen = false
                    fieldLabel = "Portrait"
                    aspectPortrait = true
                    onClose = {}
                    onCaptured = { _, _, _ -> }
                }
            )
            awaitBrowserTick(60)
            assertEquals("", container.textContent.orEmpty())

            root.render(
                CameraCaptureModal.create {
                    isOpen = true
                    fieldLabel = "Portrait"
                    aspectPortrait = true
                    onClose = {}
                    onCaptured = { _, _, _ -> }
                }
            )
            awaitBrowserTick(80)
            assertTrue("Portrait" in container.textContent.orEmpty())

            root.render(
                CameraCaptureModal.create {
                    isOpen = false
                    fieldLabel = "Portrait"
                    aspectPortrait = true
                    onClose = {}
                    onCaptured = { _, _, _ -> }
                }
            )
            awaitBrowserTick(60)
            assertEquals("", container.textContent.orEmpty())
        } finally {
            root.unmount()
            container.remove()
        }
    }

    private fun testJson(): Json = Json { encodeDefaults = true }

    private fun sampleIssuerInfo(): IssuerInfoDto {
        val cert = IssuerCertSummaryDto(
            subject = "CN=Test Issuer",
            issuer = "CN=Test Issuer",
            algorithm = "EC (P-256)",
            notBeforeEpochSeconds = 1_700_000_000L,
            notAfterEpochSeconds = 2_000_000_000L,
            sha256Fingerprint = "AA:BB",
            certPem = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----",
        )
        return IssuerInfoDto(
            issuerUrl = "https://tools.multipaz.org/issuer",
            credentialIssuerMetadataUrl = "https://tools.multipaz.org/.well-known/openid-credential-issuer/issuer",
            oauthAuthorizationServerMetadataUrl = "https://tools.multipaz.org/.well-known/oauth-authorization-server/issuer",
            iacaPemUrl = "https://tools.multipaz.org/issuer/iaca.pem",
            iacaDerUrl = "https://tools.multipaz.org/issuer/iaca.der",
            iaca = cert,
            ds = cert,
            wallets = emptyList(),
            walletOnboardingIssueUrl = "https://github.com/openwallet-foundation/multipaz/issues/new",
            credentials = listOf(
                CredentialConfigSummaryDto(
                    configurationId = "mDL",
                    scope = "mDL",
                    name = "Driver license",
                    format = "mso_mdoc",
                    docTypeOrVct = "org.iso.18013.5.1.mDL",
                    logoUrl = "",
                    keyless = false,
                    supportsKeyless = false,
                    defaultProofPolicy = ProofPolicyDto.defaultFor(keyless = false),
                    proofTypes = listOf("attestation", "android_keystore_attestation"),
                    proofSigningAlgorithms = ProofPolicyDto.DEFAULT_PROOF_SIGNING_ALGORITHMS,
                    cryptographicBindingMethods = listOf("cose_key"),
                ),
            ),
        )
    }

    private fun sampleIdentities(): List<IdentitySummaryDto> = listOf(
        IdentitySummaryDto(
            id = "erika_mustermann",
            builtIn = true,
            displayName = "Erika Mustermann",
            givenName = "Erika",
            familyName = "Mustermann",
            birthDate = "1986-03-14",
            portraitUrl = null,
            portraitMediaType = "image/jpeg",
            portraitByteSize = 100,
        ),
        IdentitySummaryDto(
            id = "jay_peg_y2k",
            builtIn = true,
            displayName = "Jay Peg Y2K",
            givenName = "Jay Peg",
            familyName = "Y2K",
            birthDate = "2000-01-01",
            portraitUrl = null,
            portraitMediaType = "image/jp2",
            portraitByteSize = 100,
        ),
    )

    private fun installFetchStub(routes: Map<String, String>): dynamic {
        val originalFetch = window.asDynamic().fetch
        window.asDynamic().fetch = { url: String, _: dynamic ->
            val matched = routes.entries.firstOrNull { entry -> url.startsWith(entry.key) }?.value
            val response: dynamic = js("({})")
            if (matched != null) {
                response.status = 200
                response.text = { Promise.resolve(matched) }
            } else {
                response.status = 404
                response.text = { Promise.resolve("""{"error":"not_found"}""") }
            }
            Promise.resolve<dynamic>(response)
        }
        return originalFetch
    }

    private fun findClickableByText(container: org.w3c.dom.Element, tag: String, needle: String): HTMLElement? {
        val nodes = container.querySelectorAll(tag)
        for (i in 0 until nodes.length) {
            val el = nodes.item(i) as? HTMLElement ?: continue
            if (el.textContent?.contains(needle) == true) return el
        }
        return null
    }

    private fun findCheckboxByLabelText(
        container: org.w3c.dom.Element,
        needle: String,
    ): org.w3c.dom.HTMLInputElement? {
        val labels = container.querySelectorAll("label")
        for (i in 0 until labels.length) {
            val lbl = labels.item(i) as? org.w3c.dom.Element ?: continue
            if (lbl.textContent.orEmpty().contains(needle)) {
                val cb = lbl.querySelector("input[type='checkbox']")
                if (cb != null) return cb.unsafeCast<org.w3c.dom.HTMLInputElement>()
            }
        }
        return null
    }

    @Test
    fun sanitizeOfferSchemeRejectsDangerousAndMalformedSchemes() {
        assertEquals("openid-credential-offer" to true, sanitizeOfferScheme(""))
        assertEquals("haip-vci" to true, sanitizeOfferScheme("haip-vci://"))
        assertEquals("my-wallet.v1+test" to true, sanitizeOfferScheme("my-wallet.v1+test:"))
        for (bad in listOf("javascript", "JAVASCRIPT://", "data", "vbscript", "file", "blob", "1bad", "bad scheme", "a")) {
            val (safe, valid) = sanitizeOfferScheme(bad)
            assertEquals("openid-credential-offer", safe, "Expected fallback for '$bad'")
            assertEquals(false, valid, "Expected invalid flag for '$bad'")
        }
    }

    @Test
    fun issuerComponentPreauthTabRendersIdentityPickerAndCustomizerWithoutCrash() = runTest {
        val json = testJson()
        val originalUrl = window.location.pathname + window.location.search
        val previewJson = json.encodeToString(
            CardArtPreviewResponseDto.serializer(),
            CardArtPreviewResponseDto(
                title = "Erika's Driver License",
                dataUrl = "data:image/jpeg;base64,/9j/4AAQSkZJRg==",
            ),
        )
        val originalFetch = installFetchStub(
            mapOf(
                "/api/issuer/info" to json.encodeToString(IssuerInfoDto.serializer(), sampleIssuerInfo()),
                "/api/issuer/identities" to json.encodeToString(ListSerializer(IdentitySummaryDto.serializer()), sampleIdentities()),
                "/api/issuer/draft" to json.encodeToString(CredentialClaimsDraft.serializer(), sampleDraft()),
                "/api/issuer/card-art-preview" to previewJson,
            )
        )
        val container = document.createElement("div")
        document.body!!.appendChild(container)
        window.history.replaceState(null, "", "/issuer")
        val root = createRoot(container.unsafeCast<Element>())
        try {
            root.render(IssuerComponent.create {})
            awaitBrowserTick(120)
            assertTrue("Test Issuer / Mint" in container.textContent.orEmpty(), "Catalog failed to load: ${container.textContent}")

            val mdlCard = findClickableByText(container, "span", "Driver license")
            assertTrue(mdlCard != null, "Expected Driver license card")
            mdlCard.click()
            awaitBrowserTick(80)

            val preauthBtn = findClickableByText(container, "button", "OpenID4VCI Pre-authorized Offer Flow")
            assertTrue(preauthBtn != null, "Expected OpenID4VCI Pre-authorized Offer Flow tab button")
            preauthBtn.click()
            awaitBrowserTick(400)

            val preauthText = container.textContent.orEmpty()
            assertTrue("Identity" in preauthText, "Missing Identity picker: $preauthText")
            assertTrue("Erika Mustermann" in preauthText, "Missing Erika Mustermann option: $preauthText")
            assertTrue("Erika's Driver License" in preauthText, "Missing personalized card art title: $preauthText")
            assertTrue("Customize data elements" in preauthText, "Missing customizer header: $preauthText")
            assertTrue("Cryptographic options" in preauthText, "Missing Cryptographic options section: $preauthText")
            assertTrue("Generate Pre-Authorized Offer" in preauthText, "Missing generate button: $preauthText")
            assertTrue("Namespace: org.iso.18013.5.1" in preauthText, "Expected customizer open by default: $preauthText")
            assertTrue("Family name" in preauthText, "Missing Family name field: $preauthText")
            assertTrue("no saved record" !in preauthText, "Unexpected missing-record warning banner")
            val previewImg = container.querySelector("img[alt=\"Erika's Driver License\"]")
            assertTrue(previewImg?.getAttribute("src")?.startsWith("data:image/jpeg;base64,") == true, "Expected card art data URI img")
        } finally {
            root.unmount()
            container.remove()
            window.asDynamic().fetch = originalFetch
            window.history.replaceState(null, "", originalUrl)
        }
    }

    @Test
    fun issuerAuthorizeComponentRendersIdentityPickerAndCustomizerWithoutCrash() = runTest {
        val json = testJson()
        val originalUrl = window.location.pathname + window.location.search
        val session = AuthorizeSessionInfoDto(
            requestUri = "urn:ietf:params:oauth:request_uri:test123",
            configurationId = "mDL",
            credentialName = "Driver license",
            format = "mso_mdoc",
            docTypeOrVct = "org.iso.18013.5.1.mDL",
            scope = "mDL",
            clientId = "test-wallet",
            walletName = "Multipaz Test Wallet",
            redirectHost = "wallet.example",
            expiresAtEpochSeconds = 2_000_000_000L,
        )
        val previewJson = json.encodeToString(
            CardArtPreviewResponseDto.serializer(),
            CardArtPreviewResponseDto(
                title = "Erika's Driver License",
                dataUrl = "data:image/jpeg;base64,/9j/4AAQSkZJRg==",
            ),
        )
        val originalFetch = installFetchStub(
            mapOf(
                "/api/issuer/authorize-session" to json.encodeToString(AuthorizeSessionInfoDto.serializer(), session),
                "/api/issuer/identities" to json.encodeToString(ListSerializer(IdentitySummaryDto.serializer()), sampleIdentities()),
                "/api/issuer/draft" to json.encodeToString(CredentialClaimsDraft.serializer(), sampleDraft()),
                "/api/issuer/card-art-preview" to previewJson,
            )
        )
        val container = document.createElement("div")
        document.body!!.appendChild(container)
        window.history.replaceState(null, "", "/issuer/authorize?request_uri=urn:ietf:params:oauth:request_uri:test123")
        val root = createRoot(container.unsafeCast<Element>())
        try {
            root.render(IssuerAuthorizeComponent.create {})
            awaitBrowserTick(400)

            val authText = container.textContent.orEmpty()
            assertTrue("Select Identity" in authText, "Missing Select Identity label: $authText")
            assertTrue("Erika Mustermann" in authText, "Missing Erika Mustermann option: $authText")
            assertTrue("Erika's Driver License" in authText, "Missing personalized card art title: $authText")
            assertTrue("Customize data elements" in authText, "Missing customizer header: $authText")
            assertTrue("Cryptographic options" in authText, "Missing Cryptographic options section: $authText")
            assertTrue("Authorize & Continue" in authText, "Missing Authorize & Continue button: $authText")
            assertTrue("Namespace: org.iso.18013.5.1" in authText, "Expected customizer open by default: $authText")
            assertTrue("Family name" in authText, "Missing Family name field: $authText")
            assertTrue("no saved record" !in authText, "Unexpected missing-record warning banner")
        } finally {
            root.unmount()
            container.remove()
            window.asDynamic().fetch = originalFetch
            window.history.replaceState(null, "", originalUrl)
        }
    }

    @Test
    fun computeClientDefaultProfileProducesDeterministicPersonDefaults() {
        val today = LocalDate(2026, 12, 19)
        val p1 = computeClientDefaultProfile("Ada", "Lovelace", "1992-12-10", "2", "US", today)
        val p2 = computeClientDefaultProfile("Ada", "Lovelace", "1992-12-10", "2", "US", today)
        assertEquals(p1, p2)
        assertTrue(p1.personIdentifier.startsWith("1992-"))
        assertEquals("2026-12-19", p1.portraitCaptureDate)
        assertEquals("brown", p1.eyeColour)
    }

    @Test
    fun identityModalTransitionsClosedToAddAndEditWithoutHookError() = runTest {
        val sampleAdminIdentity = AdminIdentityDto(
            id = "ada_lovelace",
            builtIn = false,
            displayName = "Ada Lovelace",
            profile = IdentityProfile(
                givenName = "Ada",
                familyName = "Lovelace",
                birthDate = "1992-12-10",
            ),
            portraitUrl = null,
            signatureUrl = null,
        )
        val container = document.createElement("div")
        document.body!!.appendChild(container)
        val root = createRoot(container.unsafeCast<Element>())
        try {
            root.render(
                IdentityModalComponent.create {
                    isOpen = false
                    existingIdentity = null
                    onClose = {}
                    onSaved = {}
                }
            )
            awaitBrowserTick(60)
            assertEquals("", container.textContent.orEmpty())

            root.render(
                IdentityModalComponent.create {
                    isOpen = true
                    existingIdentity = null
                    onClose = {}
                    onSaved = {}
                }
            )
            awaitBrowserTick(60)
            val addText = container.textContent.orEmpty()
            assertTrue("Add Identity" in addText)
            assertTrue("Generate Cursive" in addText)
            assertTrue("Demographics & Address" in addText)
            assertTrue("Physical Traits" in addText)
            assertTrue("Driver License" !in addText, "Document-specific mDL section should not be in person-only modal")
            assertTrue("Wholesale Membership" !in addText, "Document-specific wholesale section should not be in person-only modal")
            assertTrue("Payment Card" !in addText, "Document-specific payment section should not be in person-only modal")
            assertTrue("Movie Ticket" !in addText, "Document-specific movie section should not be in person-only modal")
            assertTrue("Auto-filled" in addText)

            val demoSectionBtn = findClickableByText(container, "button", "Demographics & Address")
            assertTrue(demoSectionBtn != null, "Expected collapsible Demographics & Address section")
            demoSectionBtn.click()
            awaitBrowserTick(60)
            val expected = computeClientDefaultProfile("", "", "", "", "")
            val idInput = container.querySelector("input[placeholder=\"${expected.personIdentifier}\"]")
            assertTrue(idInput != null, "Expected dimmed auto-populated Person Identifier placeholder '${expected.personIdentifier}'")

            root.render(
                IdentityModalComponent.create {
                    isOpen = true
                    existingIdentity = sampleAdminIdentity
                    onClose = {}
                    onSaved = {}
                }
            )
            awaitBrowserTick(60)
            assertTrue("Edit Identity — Ada Lovelace" in container.textContent.orEmpty())
        } finally {
            root.unmount()
            container.remove()
        }
    }

    @Test
    fun serverAdminSystemOfRecordTabRendersCoreAttributesAndOpensModal() = runTest {
        val json = testJson()
        val sampleAdminIdentities = listOf(
            AdminIdentityDto(
                id = "dorothy_vance",
                builtIn = true,
                displayName = "Dorothy Vance",
                profile = IdentityProfile(
                    givenName = "Dorothy",
                    familyName = "Vance",
                    birthDate = "1954-11-03",
                    birthPlace = "Oldtown, ZZ",
                    personIdentifier = "1954-1103",
                ),
                portraitUrl = null,
                portraitMediaType = "image/jpeg",
                portraitByteSize = 36902,
                signatureUrl = null,
                signatureMediaType = "image/jpeg",
                signatureByteSize = 10421,
            ),
        )
        val originalFetch = installFetchStub(
            mapOf(
                "/api/admin/status" to json.encodeToString(
                    AdminStatusDto.serializer(),
                    AdminStatusDto(enabled = true, authenticated = true, expiresAtEpochSeconds = 2_000_000_000L),
                ),
                "/api/admin/wallets" to "[]",
                "/api/admin/identities" to json.encodeToString(
                    ListSerializer(AdminIdentityDto.serializer()),
                    sampleAdminIdentities,
                ),
                "/api/admin/issued-credentials/types" to "[]",
            )
        )
        val container = document.createElement("div")
        document.body!!.appendChild(container)
        val root = createRoot(container.unsafeCast<Element>())
        try {
            root.render(ServerAdminComponent.create {})
            awaitBrowserTick(120)

            val sorTab = findClickableByText(container, "button", "System of Record (1)")
            assertTrue(sorTab != null, "Expected System of Record tab button, got: ${container.textContent}")
            sorTab.click()
            awaitBrowserTick(80)

            val tabText = container.textContent.orEmpty()
            assertTrue("Dorothy Vance" in tabText, "Missing Dorothy Vance in System of Record: $tabText")
            assertTrue("1954-11-03" in tabText, "Missing birth_date core attribute: $tabText")
            assertTrue("Oldtown, ZZ" in tabText, "Missing birth_place core attribute: $tabText")
            assertTrue("Built-in" in tabText, "Missing Built-in badge: $tabText")

            val addBtn = findClickableByText(container, "button", "+ Add Identity")
            assertTrue(addBtn != null, "Expected + Add Identity button")
            addBtn.click()
            awaitBrowserTick(80)
            assertTrue("Generate Cursive" in container.textContent.orEmpty(), "Expected IdentityModalComponent to open")
        } finally {
            root.unmount()
            container.remove()
            window.asDynamic().fetch = originalFetch
        }
    }

    @Test
    fun portraitMaxSizeSliderRendersAndUpdatesDraftMaxBytes() = runTest {
        val json = testJson()
        var previewCalls = 0
        var lastPreviewBody: String? = null
        val originalFetch = window.asDynamic().fetch
        window.asDynamic().fetch = { url: String, init: dynamic ->
            val response: dynamic = js("({})")
            if (url.startsWith("/api/issuer/preview-image")) {
                previewCalls++
                lastPreviewBody = init?.body as? String
                val body = json.encodeToString(
                    ImagePreviewResponseDto.serializer(),
                    ImagePreviewResponseDto(
                        mediaType = "image/jpeg",
                        byteSize = 4812,
                        previewDataUri = "data:image/jpeg;base64,/9j/4AAQSkZJRg==",
                    ),
                )
                response.status = 200
                response.text = { Promise.resolve(body) }
            } else {
                response.status = 404
                response.text = { Promise.resolve("""{"error":"not_found"}""") }
            }
            Promise.resolve<dynamic>(response)
        }

        val baseDraft = sampleDraft().let { d ->
            d.copy(
                identityId = "dorothy_vance",
                groups = d.groups.map { g ->
                    g.copy(
                        fields = g.fields + listOf(
                            ClaimFieldDto(
                                id = "portrait",
                                label = "Portrait",
                                type = "image",
                                mandatory = true,
                                included = true,
                                imageValue = ImageFieldValueDto(
                                    mediaType = "image/jpeg",
                                    byteSize = 36902,
                                    previewUrl = null,
                                    rawBase64 = null,
                                    unmodifiedRef = "identity_portrait:dorothy_vance",
                                ),
                            ),
                            ClaimFieldDto(
                                id = "signature_usual_mark",
                                label = "Signature",
                                type = "image",
                                mandatory = false,
                                included = true,
                                imageValue = ImageFieldValueDto(
                                    mediaType = "image/jpeg",
                                    byteSize = 10421,
                                    previewUrl = null,
                                    rawBase64 = null,
                                    unmodifiedRef = "identity_signature:dorothy_vance",
                                ),
                            ),
                        )
                    )
                }
            )
        }

        val container = document.createElement("div")
        document.body!!.appendChild(container)
        val root = createRoot(container.unsafeCast<Element>())
        var latestDraft = baseDraft
        try {
            fun renderDraft(d: CredentialClaimsDraft) {
                root.render(
                    DataElementCustomizerComponent.create {
                        draft = d
                        baselineDraft = baseDraft
                        onDraftChanged = { updated ->
                            latestDraft = updated
                            renderDraft(updated)
                        }
                    }
                )
            }
            renderDraft(baseDraft)
            awaitBrowserTick(60)

            val sliders = container.querySelectorAll("""input[aria-label="Max portrait size (kB)"]""")
            assertEquals(1, sliders.length, "Expected slider only on portrait field, not signature")
            val slider = assertNotNull(sliders.item(0)).unsafeCast<web.html.HTMLInputElement>()
            assertEquals("19", slider.value)
            assertTrue("Original" in container.textContent.orEmpty())

            // Simulate user sliding to index 4 (5 kB).
            val setter = js("Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, 'value').set")
            setter.call(slider, "4")
            slider.dispatchEvent(web.events.Event(web.events.EventType("input"), web.events.EventInit(bubbles = true)))
            awaitBrowserTick(260)

            val portraitAfter = latestDraft.groups.first().fields.first { it.id == "portrait" }.imageValue!!
            assertEquals(5120, portraitAfter.maxBytes)
            assertEquals(4812, portraitAfter.byteSize)
            assertEquals("data:image/jpeg;base64,/9j/4AAQSkZJRg==", portraitAfter.previewUrl)
            assertEquals(1, previewCalls)
            assertTrue(lastPreviewBody?.contains("\"max_bytes\":5120") == true, "Unexpected body: $lastPreviewBody")
            assertTrue("≤ 5 kB" in container.textContent.orEmpty())
            assertEquals(1, computeModifiedFieldCount(latestDraft, baseDraft))

            // Sliding back to Original (index 19) restores baseline immediately without another preview call.
            val sliderAgain = assertNotNull(container.querySelector("""input[aria-label="Max portrait size (kB)"]""")).unsafeCast<web.html.HTMLInputElement>()
            setter.call(sliderAgain, "19")
            sliderAgain.dispatchEvent(web.events.Event(web.events.EventType("input"), web.events.EventInit(bubbles = true)))
            awaitBrowserTick(60)

            val portraitRestored = latestDraft.groups.first().fields.first { it.id == "portrait" }.imageValue!!
            assertEquals(null, portraitRestored.maxBytes)
            assertEquals(36902, portraitRestored.byteSize)
            assertEquals(0, computeModifiedFieldCount(latestDraft, baseDraft))
            assertEquals(1, previewCalls)
        } finally {
            root.unmount()
            container.remove()
            window.asDynamic().fetch = originalFetch
        }
    }

    @Test
    fun cryptoOptionsComponentConfiguresIacaSigningDigestAndLegacyCose() = runTest {
        val setter = js("Object.getOwnPropertyDescriptor(window.HTMLSelectElement.prototype, 'value').set")
        val container = document.createElement("div")
        document.body!!.appendChild(container)
        val root = createRoot(container.unsafeCast<Element>())
        try {
            // 1. ISO mdoc mode: defaults to ISO 18013-5 ES256 (-7), 3 IACA roots, NO RSA.
            val mdocBase = sampleDraft()
            var latestMdoc = mdocBase
            fun renderMdoc(d: CredentialClaimsDraft) {
                root.render(
                    CryptoOptionsComponent.create {
                        draft = d
                        onDraftChanged = { updated ->
                            latestMdoc = updated
                            renderMdoc(updated)
                        }
                    }
                )
            }
            renderMdoc(mdocBase)
            awaitBrowserTick(60)

            assertTrue("ISO 18013-5" in container.textContent.orEmpty())
            assertTrue("alg: -7 (ES256)" in container.textContent.orEmpty())
            val rootSel0 = assertNotNull(container.querySelector("""select[aria-label="IACA root certificate"][data-profile-index="0"]""")).unsafeCast<web.html.HTMLSelectElement>()
            assertEquals(3, rootSel0.options.length)
            val algSel0 = assertNotNull(container.querySelector("""select[aria-label="Issuer signing algorithm"][data-profile-index="0"]""")).unsafeCast<web.html.HTMLSelectElement>()
            val mdocAlgValues = (0 until algSel0.options.length).map { algSel0.options.item(it)!!.unsafeCast<web.html.HTMLOptionElement>().value }
            assertTrue("ESP256" in mdocAlgValues && "ESB256" in mdocAlgValues && "ML_DSA_65" in mdocAlgValues && "ML_DSA_65_ES384" in mdocAlgValues)
            assertTrue(mdocAlgValues.none { it.startsWith("RS") || it.startsWith("PS") }, "RSA must not appear for ISO mdoc: $mdocAlgValues")
            assertTrue("does not allow RSA" in container.textContent.orEmpty())

            // Switch row 1 COSE header to fully_specified.
            val coseSel0 = assertNotNull(container.querySelector("""select[aria-label="COSE algorithm header style"][data-profile-index="0"]""")).unsafeCast<web.html.HTMLSelectElement>()
            assertEquals("legacy", coseSel0.value)
            setter.call(coseSel0, "fully_specified")
            coseSel0.dispatchEvent(web.events.Event(web.events.EventType("change"), web.events.EventInit(bubbles = true)))
            awaitBrowserTick(60)
            assertEquals("fully_specified", latestMdoc.cryptoOptions.profiles[0].coseAlgStyle)
            assertTrue("alg: -9 (ESP256)" in container.textContent.orEmpty())

            // Click + Add signing profile -> row 2 defaults to mldsa65 / ML_DSA_65 / SHA256 / fully_specified (disabled COSE style).
            val addBtn1 = findClickableByText(container, "button", "+ Add signing profile")
            assertTrue(addBtn1 != null, "Expected + Add signing profile button")
            addBtn1.click()
            awaitBrowserTick(60)
            assertEquals(2, latestMdoc.cryptoOptions.profiles.size)
            assertEquals("mldsa65", latestMdoc.cryptoOptions.profiles[1].iacaRoot)
            assertEquals("ML_DSA_65", latestMdoc.cryptoOptions.profiles[1].issuerSigningAlgorithm)
            assertEquals("SHA256", latestMdoc.cryptoOptions.profiles[1].digestAlgorithm)
            assertEquals("fully_specified", latestMdoc.cryptoOptions.profiles[1].coseAlgStyle)
            val coseSel1 = assertNotNull(container.querySelector("""select[aria-label="COSE algorithm header style"][data-profile-index="1"]""")).unsafeCast<web.html.HTMLSelectElement>()
            assertTrue(coseSel1.disabled, "COSE style selector must be disabled for ML-DSA-65")
            assertTrue("round-robin" in container.textContent.orEmpty())

            // Change row 2 digest independently to SHA512.
            val digestSel1 = assertNotNull(container.querySelector("""select[aria-label="Digest algorithm"][data-profile-index="1"]""")).unsafeCast<web.html.HTMLSelectElement>()
            setter.call(digestSel1, "SHA512")
            digestSel1.dispatchEvent(web.events.Event(web.events.EventType("change"), web.events.EventInit(bubbles = true)))
            awaitBrowserTick(60)
            assertEquals("SHA256", latestMdoc.cryptoOptions.profiles[0].digestAlgorithm)
            assertEquals("SHA512", latestMdoc.cryptoOptions.profiles[1].digestAlgorithm)

            // Add row 3 -> defaults to pqt / ML_DSA_65_ES384 / SHA384.
            findClickableByText(container, "button", "+ Add signing profile")!!.click()
            awaitBrowserTick(60)
            assertEquals(3, latestMdoc.cryptoOptions.profiles.size)
            assertEquals("pqt", latestMdoc.cryptoOptions.profiles[2].iacaRoot)
            assertEquals("ML_DSA_65_ES384", latestMdoc.cryptoOptions.profiles[2].issuerSigningAlgorithm)
            assertEquals("SHA384", latestMdoc.cryptoOptions.profiles[2].digestAlgorithm)

            // Remove row 2 -> 2 rows remain.
            val removeBtn2 = assertNotNull(container.querySelector("""button[aria-label="Remove signing profile 2"]""")).unsafeCast<web.html.HTMLButtonElement>()
            removeBtn2.click()
            awaitBrowserTick(60)
            assertEquals(2, latestMdoc.cryptoOptions.profiles.size)
            assertEquals("pqt", latestMdoc.cryptoOptions.profiles[1].iacaRoot)

            // Reset restores 1 default row (p384 / ESP256 / SHA256 / legacy).
            val resetBtn = findClickableByText(container, "button", "Reset")
            assertTrue(resetBtn != null, "Expected Reset button when modified")
            resetBtn.click()
            awaitBrowserTick(60)
            assertEquals(CredentialCryptoOptionsDto(), latestMdoc.cryptoOptions)

            // 2. SD-JWT VC mode: normalized fully_specified does not trigger Modified; RSA options present; COSE selector hidden.
            val sdDraft = mdocBase.copy(
                configurationId = "pid_sd_jwt",
                format = "dc+sd-jwt",
                docTypeOrVct = "urn:eudi:pid:1",
                cryptoOptions = CredentialCryptoOptionsDto(
                    profiles = listOf(CredentialSigningProfileDto(coseAlgStyle = "fully_specified"))
                ),
            )
            renderMdoc(sdDraft)
            awaitBrowserTick(60)
            assertTrue("Modified" !in container.textContent.orEmpty(), "Default SD-JWT VC should not show Modified badge")
            val sdAlgSel = assertNotNull(container.querySelector("""select[aria-label="Issuer signing algorithm"][data-profile-index="0"]""")).unsafeCast<web.html.HTMLSelectElement>()
            val sdAlgValues = (0 until sdAlgSel.options.length).map { sdAlgSel.options.item(it)!!.unsafeCast<web.html.HTMLOptionElement>().value }
            assertTrue("RS256_2048" in sdAlgValues && "PS256_2048" in sdAlgValues, "RSA options missing for SD-JWT VC: $sdAlgValues")
            assertEquals(null, container.querySelector("""select[aria-label="COSE algorithm header style"]"""))
        } finally {
            root.unmount()
            container.remove()
        }
    }

    @Test
    fun issuerCatalogDisplaysAllThreeIacaRoots() = runTest {
        val json = testJson()
        val originalUrl = window.location.pathname + window.location.search
        val infoWithRoots = sampleIssuerInfo().copy(iacaRoots = FALLBACK_IACA_ROOTS)
        val originalFetch = installFetchStub(
            mapOf(
                "/api/issuer/info" to json.encodeToString(IssuerInfoDto.serializer(), infoWithRoots),
                "/api/issuer/identities" to json.encodeToString(ListSerializer(IdentitySummaryDto.serializer()), sampleIdentities()),
            )
        )
        val container = document.createElement("div")
        document.body!!.appendChild(container)
        window.history.replaceState(null, "", "/issuer")
        val root = createRoot(container.unsafeCast<Element>())
        try {
            root.render(IssuerComponent.create {})
            awaitBrowserTick(120)
            val text = container.textContent.orEmpty()
            assertTrue("IACA Root Certificates (3)" in text, "Missing 3 IACA roots header: $text")
            assertTrue("Classical EC (P-384)" in text)
            assertTrue("Post-Quantum (ML-DSA-65)" in text)
            assertTrue("Hybrid PQ/T (ML-DSA-65 + ES384)" in text)
        } finally {
            root.unmount()
            container.remove()
            window.asDynamic().fetch = originalFetch
            window.history.replaceState(null, "", originalUrl)
        }
    }

    @Test
    fun serverAdminIssuedCredentialsTabDrilldownAndRevoke() = runTest {
        val json = testJson()
        val recordedPosts = mutableListOf<Pair<String, String?>>()
        var types = listOf(
            AdminIssuedCredentialTypeSummaryDto(
                configurationId = "mDL",
                name = "Driver license",
                format = "mso_mdoc",
                docTypeOrVct = "org.iso.18013.5.1.mDL",
                logoUrl = "/issuer/assets/card-mdl.jpg",
                instanceCount = 1,
                totalCredentials = 2,
                activeCredentials = 2,
                revokedCredentials = 0,
                expiredCredentials = 0,
                lastIssuedAtEpochSeconds = 1_766_000_000L,
            ),
            AdminIssuedCredentialTypeSummaryDto(
                configurationId = "pid_sd_jwt",
                name = "Personal ID",
                format = "dc+sd-jwt",
                docTypeOrVct = "urn:eudi:pid:1",
                logoUrl = "/issuer/assets/card-pid-sd-jwt.jpg",
                instanceCount = 0,
                totalCredentials = 0,
                activeCredentials = 0,
                revokedCredentials = 0,
                expiredCredentials = 0,
                lastIssuedAtEpochSeconds = null,
            ),
        )
        var instance = AdminWalletInstanceDto(
            instanceId = "inst-mdl-1",
            configurationId = "mDL",
            format = "mso_mdoc",
            walletName = "Multipaz Wallet",
            clientId = "client-phone-1",
            clientKeyThumbprint = "abc123def456ghi789",
            flowType = "authorization_code",
            identityId = "erika_mustermann",
            holderName = "Erika Mustermann",
            cardTitle = "Erika Mustermann — Driver license",
            createdAtEpochSeconds = 1_765_999_000L,
            lastIssuedAtEpochSeconds = 1_766_000_000L,
            lastClientIp = "198.51.100.42",
            clientIps = listOf("198.51.100.42", "203.0.113.10"),
            totalCredentials = 2,
            activeCredentials = 2,
            revokedCredentials = 0,
            expiredCredentials = 0,
            revokedAllAtEpochSeconds = null,
        )
        var creds = listOf(
            AdminIssuedCredentialDto(
                id = "cred-ref-2",
                instanceId = "inst-mdl-1",
                configurationId = "mDL",
                format = "mso_mdoc",
                iacaRoot = "mldsa65",
                issuerSigningAlg = "ML_DSA_65",
                useLegacyCoseAlg = false,
                digestAlg = "SHA256",
                clientIp = "198.51.100.42",
                issuedAtEpochSeconds = 1_766_000_000L,
                expiresAtEpochSeconds = 1_768_592_000L,
                isRefresh = true,
                statusListId = "mldsa65-mdoc-0",
                statusListUri = "https://tools.multipaz.org/issuer/status-list/mldsa65-mdoc-0",
                statusListIndex = 17,
                status = "valid",
                revokedAtEpochSeconds = null,
            ),
            AdminIssuedCredentialDto(
                id = "cred-init-1",
                instanceId = "inst-mdl-1",
                configurationId = "mDL",
                format = "mso_mdoc",
                iacaRoot = "p384",
                issuerSigningAlg = "ESP256",
                useLegacyCoseAlg = true,
                digestAlg = "SHA256",
                clientIp = "203.0.113.10",
                issuedAtEpochSeconds = 1_765_999_000L,
                expiresAtEpochSeconds = 1_768_591_000L,
                isRefresh = false,
                statusListId = "p384-mdoc-0",
                statusListUri = "https://tools.multipaz.org/issuer/status-list/p384-mdoc-0",
                statusListIndex = 5,
                status = "valid",
                revokedAtEpochSeconds = null,
            ),
        )

        val originalFetch = window.asDynamic().fetch
        val recordedDeletes = mutableListOf<Pair<String, String?>>()
        val fakeFetch: (String, dynamic) -> Promise<dynamic> = { url, init ->
            val method = (init?.method as? String) ?: "GET"
            val reqHeaders: dynamic = init?.headers
            val csrfHeader = if (reqHeaders != null && reqHeaders != undefined) {
                reqHeaders["X-Requested-With"] as? String
            } else null
            if (method == "POST") {
                recordedPosts.add(url to csrfHeader)
            } else if (method == "DELETE") {
                recordedDeletes.add(url to csrfHeader)
            }
            var respStatus = 200
            val respBody: String = when {
                url == "/api/admin/status" -> json.encodeToString(
                    AdminStatusDto.serializer(),
                    AdminStatusDto(enabled = true, authenticated = true, expiresAtEpochSeconds = 2_000_000_000L),
                )
                url == "/api/admin/wallets" -> "[]"
                url == "/api/admin/identities" -> "[]"
                url == "/api/admin/issued-credentials/types" -> json.encodeToString(
                    ListSerializer(AdminIssuedCredentialTypeSummaryDto.serializer()),
                    types,
                )
                url == "/api/admin/issued-credentials/types/mDL/instances" -> json.encodeToString(
                    ListSerializer(AdminWalletInstanceDto.serializer()),
                    listOf(instance),
                )
                url == "/api/admin/issued-credentials/instances/inst-mdl-1" && method == "GET" -> json.encodeToString(
                    AdminWalletInstanceDetailDto.serializer(),
                    AdminWalletInstanceDetailDto(instance = instance, credentials = creds),
                )
                url == "/api/admin/issued-credentials/instances/inst-mdl-1" && method == "DELETE" -> {
                    respStatus = 204
                    types = types.map {
                        if (it.configurationId == "mDL") {
                            it.copy(instanceCount = 0, totalCredentials = 0, activeCredentials = 0, revokedCredentials = 0)
                        } else it
                    }
                    ""
                }
                url == "/api/admin/issued-credentials/cred-ref-2/revoke" && method == "POST" -> {
                    val revoked = creds.first { it.id == "cred-ref-2" }.copy(
                        status = "revoked",
                        revokedAtEpochSeconds = 1_766_001_000L,
                    )
                    creds = creds.map { if (it.id == "cred-ref-2") revoked else it }
                    instance = instance.copy(activeCredentials = 1, revokedCredentials = 1)
                    types = types.map { if (it.configurationId == "mDL") it.copy(activeCredentials = 1, revokedCredentials = 1) else it }
                    json.encodeToString(AdminIssuedCredentialDto.serializer(), revoked)
                }
                url == "/api/admin/issued-credentials/instances/inst-mdl-1/revoke-all" && method == "POST" -> {
                    creds = creds.map {
                        if (it.status == "revoked") it else it.copy(status = "revoked", revokedAtEpochSeconds = 1_766_002_000L)
                    }
                    instance = instance.copy(activeCredentials = 0, revokedCredentials = 2, revokedAllAtEpochSeconds = 1_766_002_000L)
                    types = types.map { if (it.configurationId == "mDL") it.copy(activeCredentials = 0, revokedCredentials = 2) else it }
                    json.encodeToString(
                        AdminWalletInstanceDetailDto.serializer(),
                        AdminWalletInstanceDetailDto(instance = instance, credentials = creds),
                    )
                }
                else -> """{"error":"unexpected $method $url"}"""
            }
            val response: dynamic = js("({})")
            response.status = if (respBody.contains("unexpected")) 404 else respStatus
            response.text = { Promise.resolve(respBody) }
            Promise.resolve<dynamic>(response)
        }
        window.asDynamic().fetch = fakeFetch

        val container = document.createElement("div")
        document.body!!.appendChild(container)
        val root = createRoot(container.unsafeCast<Element>())
        try {
            root.render(ServerAdminComponent.create {})
            awaitBrowserTick(120)

            val issuedTab = findClickableByText(container, "button", "Issued Credentials (2)")
            assertTrue(issuedTab != null, "Expected Issued Credentials (2) tab, got: ${container.textContent}")
            issuedTab.click()
            awaitBrowserTick(100)

            val typesText = container.textContent.orEmpty()
            assertTrue("Driver license" in typesText, "Missing Driver license row: $typesText")
            assertTrue("1 wallet instance" in typesText, "Missing wallet instance count: $typesText")

            val mdlRow = findClickableByText(container, "button", "Driver license")
            assertTrue(mdlRow != null, "Expected clickable Driver license row")
            mdlRow.click()
            awaitBrowserTick(100)

            val instText = container.textContent.orEmpty()
            assertTrue("Multipaz Wallet" in instText, "Missing wallet name: $instText")
            assertTrue("client-phone-1" in instText, "Missing client_id: $instText")
            assertTrue("Erika Mustermann" in instText, "Missing holder name: $instText")
            assertTrue("198.51.100.42" in instText, "Missing last client IP: $instText")
            assertTrue("203.0.113.10" in instText, "Missing historical client IP: $instText")

            val expandBtn = findClickableByText(container, "button", "Show 2 credentials")
            assertTrue(expandBtn != null, "Expected Show 2 credentials toggle")
            expandBtn.click()
            awaitBrowserTick(100)

            val expandedText = container.textContent.orEmpty()
            assertTrue("mldsa65-mdoc-0 #17" in expandedText, "Missing ML-DSA-65 status list ref: $expandedText")
            assertTrue("p384-mdoc-0 #5" in expandedText, "Missing P-384 status list ref: $expandedText")
            assertTrue("ML_DSA_65" in expandedText, "Missing signing alg: $expandedText")

            // Single credential revoke with confirmation.
            val revokeButtons = container.querySelectorAll("button")
            val singleRevoke = (0 until revokeButtons.length)
                .map { revokeButtons.item(it)!!.unsafeCast<web.html.HTMLButtonElement>() }
                .firstOrNull { it.textContent?.trim() == "Revoke" }
            assertTrue(singleRevoke != null, "Expected individual Revoke button")
            singleRevoke.click()
            awaitBrowserTick(60)
            findClickableByText(container, "button", "Confirm")!!.click()
            awaitBrowserTick(100)

            assertTrue(
                recordedPosts.any { it.first == "/api/admin/issued-credentials/cred-ref-2/revoke" && it.second == "multipaz-tools" },
                "Expected CSRF-protected single revoke POST, got: $recordedPosts",
            )
            assertTrue("1 revoked" in container.textContent.orEmpty(), "Expected updated revoked count")

            // Instance-wide Revoke All with confirmation.
            findClickableByText(container, "button", "Revoke All")!!.click()
            awaitBrowserTick(60)
            findClickableByText(container, "button", "Confirm Revoke All")!!.click()
            awaitBrowserTick(100)

            assertTrue(
                recordedPosts.any { it.first == "/api/admin/issued-credentials/instances/inst-mdl-1/revoke-all" && it.second == "multipaz-tools" },
                "Expected CSRF-protected revoke-all POST, got: $recordedPosts",
            )
            assertTrue("All Revoked" in container.textContent.orEmpty(), "Expected All Revoked button state")
            assertTrue("2 revoked" in container.textContent.orEmpty(), "Expected 2 revoked count")

            // Revoke & Delete removes the instance from the UI with CSRF header.
            findClickableByText(container, "button", "Delete")!!.click()
            awaitBrowserTick(60)
            findClickableByText(container, "button", "Confirm Revoke & Delete")!!.click()
            awaitBrowserTick(100)

            assertTrue(
                recordedDeletes.any { it.first == "/api/admin/issued-credentials/instances/inst-mdl-1" && it.second == "multipaz-tools" },
                "Expected CSRF-protected DELETE for instance, got: $recordedDeletes",
            )
            val afterDeleteText = container.textContent.orEmpty()
            assertTrue("client-phone-1" !in afterDeleteText, "Expected deleted instance client_id to disappear: $afterDeleteText")
            assertTrue("Erika Mustermann" !in afterDeleteText, "Expected deleted instance holder to disappear: $afterDeleteText")
            assertTrue("Revoked and deleted Multipaz Wallet instance" in afterDeleteText, "Expected delete toast: $afterDeleteText")
        } finally {
            root.unmount()
            container.remove()
            window.asDynamic().fetch = originalFetch
        }
    }

    @Test
    fun identityLessCredentialHidesIdentitySelectorInIssuerAndAuthorize() = runTest {
        val json = testJson()
        val originalUrl = window.location.pathname + window.location.search
        val movieDraft = CredentialClaimsDraft(
            configurationId = "utopia_movie_ticket_mdoc",
            format = "mso_mdoc",
            docTypeOrVct = "org.multipaz.example.movie_ticket.1",
            identityId = "",
            groups = listOf(
                ClaimNamespaceGroupDto(
                    id = "org.multipaz.example.movie_ticket.1",
                    label = "Namespace: org.multipaz.example.movie_ticket.1",
                    fields = listOf(
                        ClaimFieldDto(id = "movie", label = "Movie title", type = "string", mandatory = true, included = true, value = "The Quantum Projector"),
                    ),
                )
            ),
        )
        val movieInfo = sampleIssuerInfo().copy(
            credentials = listOf(
                CredentialConfigSummaryDto(
                    configurationId = "utopia_movie_ticket_mdoc",
                    scope = "movie",
                    name = "Movie ticket",
                    format = "mso_mdoc",
                    docTypeOrVct = "org.multipaz.example.movie_ticket.1",
                    logoUrl = "/issuer/assets/card-movie-mdoc.jpg",
                    keyless = true,
                    requiresIdentity = false,
                    supportsKeyless = true,
                    defaultProofPolicy = ProofPolicyDto.defaultFor(keyless = true),
                    proofTypes = emptyList(),
                    proofSigningAlgorithms = emptyList(),
                    cryptographicBindingMethods = emptyList(),
                )
            ),
        )
        val originalFetch = window.asDynamic().fetch
        val seenUrls = mutableListOf<String>()
        val fakeFetch: (String, dynamic) -> Promise<dynamic> = { url, _ ->
            seenUrls.add(url)
            val respBody = when {
                url == "/api/issuer/info" -> json.encodeToString(IssuerInfoDto.serializer(), movieInfo)
                url == "/api/issuer/identities" -> json.encodeToString(ListSerializer(IdentitySummaryDto.serializer()), sampleIdentities())
                url.startsWith("/api/issuer/draft?configuration_id=utopia_movie_ticket_mdoc") ->
                    json.encodeToString(CredentialClaimsDraft.serializer(), movieDraft)
                url.startsWith("/api/issuer/authorize-session") -> json.encodeToString(
                    AuthorizeSessionInfoDto.serializer(),
                    AuthorizeSessionInfoDto(
                        requestUri = "urn:ietf:params:oauth:request_uri:test",
                        configurationId = "utopia_movie_ticket_mdoc",
                        credentialName = "Movie ticket",
                        format = "mso_mdoc",
                        docTypeOrVct = "org.multipaz.example.movie_ticket.1",
                        scope = "movie",
                        clientId = "client-1",
                        walletName = "Multipaz Wallet",
                        redirectHost = "wallet.example",
                        requiresIdentity = false,
                        expiresAtEpochSeconds = 2_000_000_000L,
                    ),
                )
                url == "/api/issuer/card-art-preview" -> json.encodeToString(
                    CardArtPreviewResponseDto.serializer(),
                    CardArtPreviewResponseDto(title = "The Quantum Projector Ticket", dataUrl = "data:image/jpeg;base64,/9j/4AAQ"),
                )
                else -> """{"error":"unexpected $url"}"""
            }
            val response: dynamic = js("({})")
            response.status = if (respBody.contains("unexpected")) 404 else 200
            response.text = { Promise.resolve(respBody) }
            Promise.resolve<dynamic>(response)
        }
        window.asDynamic().fetch = fakeFetch

        val container = document.createElement("div")
        document.body!!.appendChild(container)
        val root = createRoot(container.unsafeCast<Element>())
        try {
            // 1. /issuer pre-authorized flow hides Identity selector and enables offer button.
            window.history.replaceState(null, "", "/issuer?config_id=utopia_movie_ticket_mdoc")
            root.render(IssuerComponent.create {})
            awaitBrowserTick(120)
            findClickableByText(container, "button", "OpenID4VCI Pre-authorized Offer Flow")!!.click()
            awaitBrowserTick(200)

            assertTrue("Select Identity" !in container.textContent.orEmpty())
            assertNotNull(
                container.querySelector("input[value='The Quantum Projector']"),
                "Expected loaded movie title input",
            )
            assertTrue(
                container.textContent.orEmpty().contains("The Quantum Projector Ticket"),
                "Expected rendered card art title in textContent",
            )
            val identityOpts = container.querySelectorAll("option[value='erika_mustermann']")
            assertEquals(0, identityOpts.length, "Identity selector must be hidden on /issuer for movie ticket")
            val genBtn = findClickableByText(container, "button", "Generate Pre-Authorized Offer")!!
            assertTrue(!genBtn.unsafeCast<web.html.HTMLButtonElement>().disabled, "Generate button must be enabled without identity")
            assertTrue(seenUrls.any { it == "/api/issuer/draft?configuration_id=utopia_movie_ticket_mdoc" }, "Expected draft call without identity_id, got: $seenUrls")

            // 2. /issuer/authorize also hides Identity selector and enables Authorize button.
            seenUrls.clear()
            window.history.replaceState(null, "", "/issuer/authorize?request_uri=urn:ietf:params:oauth:request_uri:test")
            root.render(IssuerAuthorizeComponent.create {})
            awaitBrowserTick(150)

            assertTrue("Select Identity" !in container.textContent.orEmpty(), "Select Identity label must be hidden on /issuer/authorize")
            val authIdentityOpts = container.querySelectorAll("option[value='erika_mustermann']")
            assertEquals(0, authIdentityOpts.length, "Identity selector must be hidden on /issuer/authorize for movie ticket")
            val authBtn = findClickableByText(container, "button", "Authorize & Continue")!!
            assertTrue(!authBtn.unsafeCast<web.html.HTMLButtonElement>().disabled, "Authorize button must be enabled without identity")
        } finally {
            root.unmount()
            container.remove()
            window.asDynamic().fetch = originalFetch
            window.history.replaceState(null, "", originalUrl)
        }
    }

    @Test
    fun keyAuthorizationsComponentRendersDefaultsCustomEditsAndSubmits() = runTest {
        val json = testJson()
        val originalUrl = window.location.pathname + window.location.search
        val defaultTxNamespaces = listOf(
            "org.iso.transactiondata",
            "urn:eudi:sca:payment:1",
            "org.multipaz.transaction.ping",
            "org.multipaz.transaction.text_acceptance",
        )
        val knownTxs = listOf(
            KnownMdocTransactionDto("urn:eudi:sca:payment:1", "Payment", "urn:eudi:sca:payment:1"),
            KnownMdocTransactionDto("org.multipaz.transaction.ping", "Ping", "org.multipaz.transaction.ping"),
            KnownMdocTransactionDto("org.multipaz.transaction.text_acceptance", "Text acceptance", "org.multipaz.transaction.text_acceptance"),
        )
        val mdlDraft = CredentialClaimsDraft(
            configurationId = "mDL",
            format = "mso_mdoc",
            docTypeOrVct = "org.iso.18013.5.1.mDL",
            identityId = "erika_mustermann",
            supportsKeyAuthorizations = true,
            supportsPortraitEquivalence = true,
            keyAuthorizations = KeyAuthorizationsDto(
                namespaces = defaultTxNamespaces,
                dataElements = mapOf("org.iso.23220.5.1" to listOf("CHV_1")),
            ),
            groups = listOf(
                ClaimNamespaceGroupDto(
                    id = "org.iso.18013.5.1",
                    label = "Namespace: org.iso.18013.5.1",
                    fields = listOf(
                        ClaimFieldDto(id = "given_name", label = "Given name", type = "string", mandatory = true, included = true, value = "Erika"),
                    ),
                )
            ),
        )
        val avDraft = CredentialClaimsDraft(
            configurationId = "mDoc-AgeVerification",
            format = "mso_mdoc",
            docTypeOrVct = "eu.europa.ec.av.1",
            identityId = "erika_mustermann",
            supportsKeyAuthorizations = true,
            supportsPortraitEquivalence = false,
            keyAuthorizations = KeyAuthorizationsDto(namespaces = defaultTxNamespaces, dataElements = emptyMap()),
            groups = listOf(
                ClaimNamespaceGroupDto(
                    id = "eu.europa.ec.av.1",
                    label = "Namespace: eu.europa.ec.av.1",
                    fields = listOf(
                        ClaimFieldDto(id = "age_over_18", label = "Age over 18", type = "boolean", mandatory = true, included = true, value = "true"),
                    ),
                )
            ),
        )
        val sdJwtDraft = CredentialClaimsDraft(
            configurationId = "pid_sd_jwt",
            format = "dc+sd-jwt",
            docTypeOrVct = "urn:eudi:pid:1",
            identityId = "erika_mustermann",
            supportsKeyAuthorizations = false,
            groups = listOf(
                ClaimNamespaceGroupDto(
                    id = "claims",
                    label = "SD-JWT Claims",
                    fields = listOf(
                        ClaimFieldDto(id = "given_name", label = "Given name", type = "string", mandatory = true, included = true, value = "Erika"),
                    ),
                )
            ),
        )
        val movieDraft = CredentialClaimsDraft(
            configurationId = "utopia_movie_ticket_mdoc",
            format = "mso_mdoc",
            docTypeOrVct = "org.multipaz.example.movie_ticket.1",
            identityId = "",
            supportsKeyAuthorizations = false,
            groups = listOf(
                ClaimNamespaceGroupDto(
                    id = "org.multipaz.example.movie_ticket.1",
                    label = "Namespace: org.multipaz.example.movie_ticket.1",
                    fields = listOf(
                        ClaimFieldDto(id = "movie", label = "Movie title", type = "string", mandatory = true, included = true, value = "The Quantum Projector"),
                    ),
                )
            ),
        )
        val testInfo = sampleIssuerInfo().copy(
            knownMdocTransactions = knownTxs,
            credentials = listOf(
                CredentialConfigSummaryDto("mDL", "mDL", "Driver license", "mso_mdoc", "org.iso.18013.5.1.mDL", "/issuer/assets/card-mdl.jpg", false, true, false, ProofPolicyDto.defaultFor(false), listOf("attestation", "android_keystore_attestation"), ProofPolicyDto.DEFAULT_PROOF_SIGNING_ALGORITHMS, listOf("cose_key")),
                CredentialConfigSummaryDto("mDoc-AgeVerification", "core", "Age verification", "mso_mdoc", "eu.europa.ec.av.1", "/issuer/assets/card-age-verification.jpg", false, true, true, ProofPolicyDto.defaultFor(false), listOf("attestation", "android_keystore_attestation"), ProofPolicyDto.DEFAULT_PROOF_SIGNING_ALGORITHMS, listOf("cose_key")),
                CredentialConfigSummaryDto("pid_sd_jwt", "core", "Personal ID", "dc+sd-jwt", "urn:eudi:pid:1", "/issuer/assets/card-pid-sd-jwt.jpg", false, true, true, ProofPolicyDto.defaultFor(false), listOf("attestation", "android_keystore_attestation"), ProofPolicyDto.DEFAULT_PROOF_SIGNING_ALGORITHMS, listOf("jwk")),
                CredentialConfigSummaryDto("utopia_movie_ticket_mdoc", "movie", "Movie ticket", "mso_mdoc", "org.multipaz.example.movie_ticket.1", "/issuer/assets/card-movie-mdoc.jpg", true, false, true, ProofPolicyDto.defaultFor(true), emptyList(), emptyList(), emptyList()),
            ),
        )
        val originalFetch = window.asDynamic().fetch
        val submittedPreAuthBodies = mutableListOf<String>()
        val submittedAuthBodies = mutableListOf<String>()
        val fakeFetch: (String, dynamic) -> Promise<dynamic> = { url, opts ->
            val bodyStr = opts?.body?.unsafeCast<String?>()
            if (url == "/api/issuer/preauthorized-offer" && bodyStr != null) {
                submittedPreAuthBodies.add(bodyStr)
            }
            if (url == "/api/issuer/authorize-decision" && bodyStr != null) {
                submittedAuthBodies.add(bodyStr)
            }
            val respBody = when {
                url == "/api/issuer/info" -> json.encodeToString(IssuerInfoDto.serializer(), testInfo)
                url == "/api/issuer/identities" -> json.encodeToString(ListSerializer(IdentitySummaryDto.serializer()), sampleIdentities())
                url.startsWith("/api/issuer/draft?configuration_id=mDL") -> json.encodeToString(CredentialClaimsDraft.serializer(), mdlDraft)
                url.startsWith("/api/issuer/draft?configuration_id=mDoc-AgeVerification") -> json.encodeToString(CredentialClaimsDraft.serializer(), avDraft)
                url.startsWith("/api/issuer/draft?configuration_id=pid_sd_jwt") -> json.encodeToString(CredentialClaimsDraft.serializer(), sdJwtDraft)
                url.startsWith("/api/issuer/draft?configuration_id=utopia_movie_ticket_mdoc") -> json.encodeToString(CredentialClaimsDraft.serializer(), movieDraft)
                url == "/api/issuer/card-art-preview" -> json.encodeToString(
                    CardArtPreviewResponseDto.serializer(),
                    CardArtPreviewResponseDto(title = "Test Card", dataUrl = "data:image/jpeg;base64,/9j/4AAQ"),
                )
                url == "/api/issuer/preauthorized-offer" -> json.encodeToString(
                    PreauthorizedOfferResponseDto.serializer(),
                    PreauthorizedOfferResponseDto("mDL", "openid-credential-offer://?x=1", "{}", null, null, 2_000_000_000L),
                )
                url.startsWith("/api/issuer/authorize-session") -> json.encodeToString(
                    AuthorizeSessionInfoDto.serializer(),
                    AuthorizeSessionInfoDto(
                        requestUri = "urn:ietf:params:oauth:request_uri:ka-test",
                        configurationId = "mDL",
                        credentialName = "Driver license",
                        format = "mso_mdoc",
                        docTypeOrVct = "org.iso.18013.5.1.mDL",
                        scope = "mDL",
                        clientId = "client-1",
                        walletName = "Multipaz Wallet",
                        redirectHost = "wallet.example",
                        requiresIdentity = true,
                        expiresAtEpochSeconds = 2_000_000_000L,
                    ),
                )
                // Return 400 after recording the request body so IssuerAuthorizeComponent does not call
                // window.location.assign() and trigger a full page reload inside Karma.
                url == "/api/issuer/authorize-decision" -> """{"error":"captured_for_test"}"""
                else -> """{"error":"unexpected $url"}"""
            }
            val response: dynamic = js("({})")
            response.status = when {
                respBody.contains("captured_for_test") -> 400
                respBody.contains("unexpected") -> 404
                else -> 200
            }
            response.text = { Promise.resolve(respBody) }
            Promise.resolve<dynamic>(response)
        }
        window.asDynamic().fetch = fakeFetch

        val container = document.createElement("div")
        document.body!!.appendChild(container)
        val root = createRoot(container.unsafeCast<Element>())
        try {
            // 1. mDL starts expanded with CHV_1 + 4 tx namespaces.
            window.history.replaceState(null, "", "/issuer?config_id=mDL")
            root.render(IssuerComponent.create {})
            awaitBrowserTick(120)
            findClickableByText(container, "button", "OpenID4VCI Pre-authorized Offer Flow")!!.click()
            awaitBrowserTick(120)

            val initialText = container.textContent.orEmpty()
            assertTrue("Key Authorizations (MSO)" in initialText, "Expected Key Authorizations card on mDL")
            assertTrue("4 namespaces · 1 element" in initialText, "Expected default badge on mDL, got: $initialText")
            assertTrue("Default on" in initialText, "Expected CHV_1 Default on badge")
            assertTrue("Quick Toggles" in initialText, "Expected Key Authorizations card expanded by default")

            // Switch ISO 18013-5 mode to specific transactions.
            findClickableByText(container, "button", "Specific transactions")!!.click()
            awaitBrowserTick(50)
            assertTrue("3 namespaces · 4 elements" in container.textContent.orEmpty())

            // Add custom namespace & reject overlapping namespace in dataElements.
            val customNsInput = assertNotNull(container.querySelector("input[aria-label='Custom authorized namespace']")).unsafeCast<web.html.HTMLInputElement>()
            setNativeInputValue(customNsInput, "org.example.custom.1")
            awaitBrowserTick(20)
            findClickableByText(container, "button", "+ Add namespace")!!.click()
            awaitBrowserTick(50)
            assertTrue("org.example.custom.1" in container.textContent.orEmpty())

            val newDeNs = assertNotNull(container.querySelector("input[aria-label='New data element namespace']")).unsafeCast<web.html.HTMLInputElement>()
            val newDeElem = assertNotNull(container.querySelector("input[aria-label='New data element identifier']")).unsafeCast<web.html.HTMLInputElement>()
            setNativeInputValue(newDeNs, "org.example.custom.1")
            setNativeInputValue(newDeElem, "custom_el")
            awaitBrowserTick(20)
            findClickableByText(container, "button", "+ Add namespace & element")!!.click()
            awaitBrowserTick(50)
            assertTrue("§9.1.2.4 forbids listing a namespace in both" in container.textContent.orEmpty(), "Expected overlap error")

            // Add valid custom (namespace, element).
            setNativeInputValue(newDeNs, "org.example.elemns.1")
            setNativeInputValue(newDeElem, "custom_el")
            awaitBrowserTick(20)
            findClickableByText(container, "button", "+ Add namespace & element")!!.click()
            awaitBrowserTick(50)
            assertTrue("org.example.elemns.1" in container.textContent.orEmpty())

            // Editing a data element and pressing Reset to defaults must preserve keyAuthorizations.
            val givenNameInput = assertNotNull(container.querySelector("input[value='Erika']")).unsafeCast<web.html.HTMLInputElement>()
            setNativeInputValue(givenNameInput, "Erika-Edited")
            awaitBrowserTick(40)
            findClickableByText(container, "button", "Reset to defaults")!!.click()
            awaitBrowserTick(50)
            assertTrue("org.example.custom.1" in container.textContent.orEmpty(), "Data element reset must preserve keyAuthorizations")

            // Submit pre-authorized offer and assert customized key_authorizations in payload.
            findClickableByText(container, "button", "Generate Pre-Authorized Offer")!!.click()
            awaitBrowserTick(100)
            assertTrue(submittedPreAuthBodies.isNotEmpty())
            val reqDto = json.decodeFromString(PreauthorizedOfferRequestDto.serializer(), submittedPreAuthBodies.last())
            val sentAuth = assertNotNull(reqDto.draft?.keyAuthorizations)
            assertTrue("org.example.custom.1" in sentAuth.namespaces)
            assertEquals(listOf("custom_el"), sentAuth.dataElements["org.example.elemns.1"])
            assertEquals(listOf("CHV_1"), sentAuth.dataElements["org.iso.23220.5.1"])
            assertEquals(
                setOf("urn:eudi:sca:payment:1", "org.multipaz.transaction.ping", "org.multipaz.transaction.text_acceptance"),
                sentAuth.dataElements["org.iso.transactiondata"]?.toSet(),
            )

            // Clear all -> Reset defaults round-trip.
            findClickableByText(container, "button", "Clear all")!!.click()
            awaitBrowserTick(50)
            assertTrue("omitted (empty)" in container.textContent.orEmpty())
            findClickableByText(container, "button", "Reset defaults")!!.click()
            awaitBrowserTick(50)
            assertTrue("4 namespaces · 1 element" in container.textContent.orEmpty())

            // 2. Hidden on SD-JWT VC and keyless movie ticket.
            window.history.replaceState(null, "", "/issuer?config_id=pid_sd_jwt")
            root.render(IssuerComponent.create { key = "sdjwt" })
            awaitBrowserTick(120)
            findClickableByText(container, "button", "OpenID4VCI Pre-authorized Offer Flow")!!.click()
            awaitBrowserTick(100)
            assertTrue("Key Authorizations (MSO)" !in container.textContent.orEmpty())

            window.history.replaceState(null, "", "/issuer?config_id=utopia_movie_ticket_mdoc")
            root.render(IssuerComponent.create { key = "movie" })
            awaitBrowserTick(120)
            findClickableByText(container, "button", "OpenID4VCI Pre-authorized Offer Flow")!!.click()
            awaitBrowserTick(100)
            assertTrue("Key Authorizations (MSO)" !in container.textContent.orEmpty())

            // 3. Age verification shows card with 4 namespaces and 0 elements (no portrait equivalence).
            window.history.replaceState(null, "", "/issuer?config_id=mDoc-AgeVerification")
            root.render(IssuerComponent.create { key = "av" })
            awaitBrowserTick(120)
            findClickableByText(container, "button", "OpenID4VCI Pre-authorized Offer Flow")!!.click()
            awaitBrowserTick(100)
            assertTrue("Key Authorizations (MSO)" in container.textContent.orEmpty())
            assertTrue("4 namespaces · 0 elements" in container.textContent.orEmpty())
            assertTrue("No portrait equivalence" in container.textContent.orEmpty())

            // 4. /issuer/authorize also renders expanded card and submits cleared key_authorizations.
            window.history.replaceState(null, "", "/issuer/authorize?request_uri=urn:ietf:params:oauth:request_uri:ka-test")
            root.render(IssuerAuthorizeComponent.create { key = "auth" })
            awaitBrowserTick(150)
            assertTrue("Key Authorizations (MSO)" in container.textContent.orEmpty())
            findClickableByText(container, "button", "Clear all")!!.click()
            awaitBrowserTick(50)
            findClickableByText(container, "button", "Authorize & Continue")!!.click()
            awaitBrowserTick(100)
            assertTrue(submittedAuthBodies.isNotEmpty())
            val authReq = json.decodeFromString(AuthorizeDecisionRequestDto.serializer(), submittedAuthBodies.last())
            val clearedAuth = assertNotNull(authReq.draft?.keyAuthorizations)
            assertTrue(clearedAuth.namespaces.isEmpty() && clearedAuth.dataElements.isEmpty())
        } finally {
            root.unmount()
            container.remove()
            window.asDynamic().fetch = originalFetch
            window.history.replaceState(null, "", originalUrl)
        }
    }

    @Test
    fun proofPolicyComponentAndCatalogBadgesCleanup() = runTest {
        val json = Json { encodeDefaults = true; ignoreUnknownKeys = true }
        val originalUrl = window.location.pathname + window.location.search
        val originalFetch = window.asDynamic().fetch
        val info = sampleIssuerInfo().copy(
            credentials = listOf(
                CredentialConfigSummaryDto(
                    configurationId = "mDL",
                    scope = "mDL",
                    name = "Driver license",
                    format = "mso_mdoc",
                    docTypeOrVct = "org.iso.18013.5.1.mDL",
                    logoUrl = "/issuer/assets/card-mdl.jpg",
                    keyless = false,
                    supportsKeyless = false,
                    defaultProofPolicy = ProofPolicyDto.defaultFor(keyless = false),
                    proofTypes = listOf("attestation", "android_keystore_attestation"),
                    proofSigningAlgorithms = ProofPolicyDto.DEFAULT_PROOF_SIGNING_ALGORITHMS,
                    cryptographicBindingMethods = listOf("cose_key"),
                ),
                CredentialConfigSummaryDto(
                    configurationId = "utopia_movie_ticket_mdoc",
                    scope = "movie",
                    name = "Movie ticket",
                    format = "mso_mdoc",
                    docTypeOrVct = "org.multipaz.example.movie_ticket.1",
                    logoUrl = "/issuer/assets/card-movie-mdoc.jpg",
                    keyless = true,
                    requiresIdentity = false,
                    supportsKeyless = true,
                    defaultProofPolicy = ProofPolicyDto.defaultFor(keyless = true),
                    proofTypes = emptyList(),
                    proofSigningAlgorithms = emptyList(),
                    cryptographicBindingMethods = emptyList(),
                ),
            ),
        )
        val mdlDraft = CredentialClaimsDraft(
            configurationId = "mDL",
            format = "mso_mdoc",
            docTypeOrVct = "org.iso.18013.5.1.mDL",
            identityId = "erika_mustermann",
            groups = listOf(
                ClaimNamespaceGroupDto(
                    id = "org.iso.18013.5.1",
                    label = "Namespace: org.iso.18013.5.1",
                    fields = listOf(
                        ClaimFieldDto(id = "given_name", label = "Given name", type = "string", mandatory = true, included = true, value = "Erika"),
                    ),
                )
            ),
            supportsKeyAuthorizations = true,
            supportsPortraitEquivalence = true,
            keyAuthorizations = KeyAuthorizationsDto(
                namespaces = listOf("org.iso.transactiondata"),
                dataElements = mapOf("org.iso.23220.5.1" to listOf("CHV_1")),
            ),
            supportsKeyless = false,
            proofPolicy = ProofPolicyDto.defaultFor(keyless = false),
        )
        val movieDraft = CredentialClaimsDraft(
            configurationId = "utopia_movie_ticket_mdoc",
            format = "mso_mdoc",
            docTypeOrVct = "org.multipaz.example.movie_ticket.1",
            identityId = "",
            groups = listOf(
                ClaimNamespaceGroupDto(
                    id = "org.multipaz.example.movie_ticket.1",
                    label = "Namespace: org.multipaz.example.movie_ticket.1",
                    fields = listOf(
                        ClaimFieldDto(id = "movie", label = "Movie title", type = "string", mandatory = true, included = true, value = "Starlight"),
                    ),
                )
            ),
            supportsKeyAuthorizations = false,
            supportsKeyless = true,
            proofPolicy = ProofPolicyDto.defaultFor(keyless = true),
        )
        val submittedPreAuthBodies = mutableListOf<String>()
        val requestedDraftUrls = mutableListOf<String>()
        val fakeFetch: (String, dynamic) -> Promise<dynamic> = { url, init ->
            val method = (init?.method as? String) ?: "GET"
            val body = init?.body as? String
            val respBody = when {
                url == "/api/issuer/info" -> json.encodeToString(IssuerInfoDto.serializer(), info)
                url == "/api/issuer/identities" -> json.encodeToString(ListSerializer(IdentitySummaryDto.serializer()), sampleIdentities())
                url.startsWith("/api/issuer/draft") -> {
                    requestedDraftUrls.add(url)
                    if ("configuration_id=mDL" in url) {
                        json.encodeToString(CredentialClaimsDraft.serializer(), mdlDraft)
                    } else {
                        json.encodeToString(CredentialClaimsDraft.serializer(), movieDraft)
                    }
                }
                url == "/api/issuer/card-art-preview" -> json.encodeToString(
                    CardArtPreviewResponseDto.serializer(),
                    CardArtPreviewResponseDto(title = "Card", dataUrl = "data:image/jpeg;base64,/9j/4AAQ"),
                )
                url == "/api/issuer/preauthorized-offer" && method == "POST" -> {
                    if (body != null) submittedPreAuthBodies.add(body)
                    json.encodeToString(
                        PreauthorizedOfferResponseDto.serializer(),
                        PreauthorizedOfferResponseDto(
                            configurationId = "mDL",
                            offerUri = "openid-credential-offer://?credential_offer=%7B%7D",
                            offerJson = """{"credential_issuer":"https://tools.multipaz.org/issuer/p/t-jwt"}""",
                            expiresAtEpochSeconds = 2_000_000_000L,
                        ),
                    )
                }
                url.startsWith("/api/issuer/authorize-session") -> json.encodeToString(
                    AuthorizeSessionInfoDto.serializer(),
                    AuthorizeSessionInfoDto(
                        requestUri = "urn:ietf:params:oauth:request_uri:scoped-auth",
                        configurationId = "mDL",
                        credentialName = "Driver license",
                        format = "mso_mdoc",
                        docTypeOrVct = "org.iso.18013.5.1.mDL",
                        scope = "mDL",
                        clientId = "client-1",
                        walletName = "Multipaz Wallet",
                        redirectHost = "wallet.example",
                        requiresIdentity = true,
                        proofPolicy = ProofPolicyDto(
                            acceptJwt = true,
                            acceptAttestation = false,
                            acceptAndroidKeystoreAttestation = false,
                        ),
                        proofProfileSlug = "t-jwt",
                        expiresAtEpochSeconds = 2_000_000_000L,
                    ),
                )
                else -> """{"error":"unexpected $url"}"""
            }
            val response: dynamic = js("({})")
            response.status = if (respBody.contains("unexpected")) 404 else 200
            response.text = { Promise.resolve(respBody) }
            Promise.resolve<dynamic>(response)
        }
        window.asDynamic().fetch = fakeFetch
        val container = document.createElement("div")
        document.body!!.appendChild(container)
        val root = createRoot(container.unsafeCast<Element>())
        try {
            // 1. Main /issuer catalog shows format tags only (no Key Attestation/JWT/Android Keystore/Keyless badges).
            window.history.replaceState(null, "", "/issuer")
            root.render(IssuerComponent.create { key = "catalog" })
            awaitBrowserTick(120)
            val catalogText = container.textContent.orEmpty()
            assertTrue("ISO mdoc" in catalogText)
            assertTrue("Key Attestation" !in catalogText)
            assertTrue("JWT Proof" !in catalogText)
            assertTrue("Android Keystore" !in catalogText)
            assertTrue("Keyless" !in catalogText)

            // 2. Auth Code tab shows expanded ProofPolicyComponent & updates offer URL dynamically.
            window.history.replaceState(null, "", "/issuer?config_id=mDL")
            root.render(IssuerComponent.create { key = "mdl-auth" })
            awaitBrowserTick(120)
            val mdlText = container.textContent.orEmpty()
            assertTrue("Proof & Key Attestation Policy" in mdlText)
            assertTrue("ISO mDL does not allow keyless issuance" in mdlText)
            assertTrue("https://tools.multipaz.org/issuer" in mdlText)
            // Enable JWT proof, disable attestation & Android Keystore -> slug becomes t-jwt.
            val checkboxes = container.querySelectorAll("input[type='checkbox']")
            val jwtCb = checkboxes.item(0) as org.w3c.dom.HTMLInputElement
            val attCb = checkboxes.item(1) as org.w3c.dom.HTMLInputElement
            val andCb = checkboxes.item(2) as org.w3c.dom.HTMLInputElement
            jwtCb.click()
            awaitBrowserTick(40)
            attCb.click()
            awaitBrowserTick(40)
            andCb.click()
            awaitBrowserTick(60)
            assertTrue("https://tools.multipaz.org/issuer/p/t-jwt" in container.textContent.orEmpty())
            // Last remaining proof type checkbox must be disabled.
            val jwtAfter = container.querySelectorAll("input[type='checkbox']").item(0) as org.w3c.dom.HTMLInputElement
            assertTrue(jwtAfter.disabled, "Last enabled proof type checkbox must be disabled")

            // 3. Pre-authorized Offer Flow submits customized proof_policy.
            findClickableByText(container, "button", "OpenID4VCI Pre-authorized Offer Flow")!!.click()
            awaitBrowserTick(120)
            findClickableByText(container, "button", "Generate Pre-Authorized Offer")!!.click()
            awaitBrowserTick(100)
            assertTrue(submittedPreAuthBodies.isNotEmpty())
            val reqDto = json.decodeFromString(PreauthorizedOfferRequestDto.serializer(), submittedPreAuthBodies.last())
            val sentPolicy = assertNotNull(reqDto.proofPolicy)
            assertTrue(sentPolicy.acceptJwt)
            assertFalse(sentPolicy.acceptAttestation)
            assertFalse(sentPolicy.acceptAndroidKeystoreAttestation)

            // 4. Movie ticket starts keyless (no Key Authorizations card); toggling to key-bound reveals it.
            window.history.replaceState(null, "", "/issuer?config_id=utopia_movie_ticket_mdoc")
            root.render(IssuerComponent.create { key = "movie-toggle" })
            awaitBrowserTick(120)
            findClickableByText(container, "button", "OpenID4VCI Pre-authorized Offer Flow")!!.click()
            awaitBrowserTick(120)
            assertTrue("Key Authorizations (MSO)" !in container.textContent.orEmpty())
            val keyBoundRadio = container.querySelectorAll("input[type='radio']").item(0) as org.w3c.dom.HTMLInputElement
            keyBoundRadio.click()
            awaitBrowserTick(80)
            assertTrue("Key Authorizations (MSO)" in container.textContent.orEmpty())
            val keylessRadio = container.querySelectorAll("input[type='radio']").item(1) as org.w3c.dom.HTMLInputElement
            keylessRadio.click()
            awaitBrowserTick(80)
            assertTrue("Key Authorizations (MSO)" !in container.textContent.orEmpty())

            // 5. /issuer/authorize renders read-only policy summary + /p/t-jwt, and passes proof_profile to getDraft.
            window.history.replaceState(null, "", "/issuer/authorize?request_uri=urn:ietf:params:oauth:request_uri:scoped-auth")
            root.render(IssuerAuthorizeComponent.create { key = "auth-scoped" })
            awaitBrowserTick(150)
            val authText = container.textContent.orEmpty()
            assertTrue("/p/t-jwt" in authText)
            assertTrue("Proofs: JWT" in authText)
            assertTrue("Proof & Key Attestation Policy" !in authText, "Authorize page must be read-only for proof policy")
            assertTrue(requestedDraftUrls.any { "proof_profile=t-jwt" in it })
        } finally {
            root.unmount()
            container.remove()
            window.asDynamic().fetch = originalFetch
            window.history.replaceState(null, "", originalUrl)
        }
    }

    @Test
    fun generateMpzPassTabMetadataTogglesSharedDraftAndDownloadQr() = runTest {
        val json = Json { encodeDefaults = true; ignoreUnknownKeys = true }
        val originalUrl = window.location.pathname + window.location.search
        val originalFetch = window.asDynamic().fetch
        val info = sampleIssuerInfo().copy(
            credentials = listOf(
                CredentialConfigSummaryDto(
                    configurationId = "mDL",
                    scope = "mDL",
                    name = "Driver license",
                    format = "mso_mdoc",
                    docTypeOrVct = "org.iso.18013.5.1.mDL",
                    logoUrl = "/issuer/assets/card-mdl.jpg",
                    keyless = false,
                    supportsKeyless = false,
                    defaultProofPolicy = ProofPolicyDto.defaultFor(keyless = false),
                    proofTypes = listOf("attestation", "android_keystore_attestation"),
                    proofSigningAlgorithms = ProofPolicyDto.DEFAULT_PROOF_SIGNING_ALGORITHMS,
                    cryptographicBindingMethods = listOf("cose_key"),
                ),
                CredentialConfigSummaryDto(
                    configurationId = "utopia_movie_ticket_mdoc",
                    scope = "movie",
                    name = "Movie ticket",
                    format = "mso_mdoc",
                    docTypeOrVct = "org.multipaz.example.movie_ticket.1",
                    logoUrl = "/issuer/assets/card-movie-mdoc.jpg",
                    keyless = true,
                    requiresIdentity = false,
                    supportsKeyless = true,
                    defaultProofPolicy = ProofPolicyDto.defaultFor(keyless = true),
                    proofTypes = emptyList(),
                    proofSigningAlgorithms = emptyList(),
                    cryptographicBindingMethods = emptyList(),
                ),
            ),
        )
        val mdlDraft = CredentialClaimsDraft(
            configurationId = "mDL",
            format = "mso_mdoc",
            docTypeOrVct = "org.iso.18013.5.1.mDL",
            identityId = "erika_mustermann",
            groups = listOf(
                ClaimNamespaceGroupDto(
                    id = "org.iso.18013.5.1",
                    label = "Namespace: org.iso.18013.5.1",
                    fields = listOf(
                        ClaimFieldDto(id = "given_name", label = "Given name", type = "string", mandatory = true, included = true, value = "Erika"),
                    ),
                )
            ),
            supportsKeyAuthorizations = true,
            supportsPortraitEquivalence = true,
            keyAuthorizations = KeyAuthorizationsDto(
                namespaces = listOf("org.iso.transactiondata"),
                dataElements = mapOf("org.iso.23220.5.1" to listOf("CHV_1")),
            ),
            supportsKeyless = false,
            proofPolicy = ProofPolicyDto.defaultFor(keyless = false),
        )
        val movieDraft = CredentialClaimsDraft(
            configurationId = "utopia_movie_ticket_mdoc",
            format = "mso_mdoc",
            docTypeOrVct = "org.multipaz.example.movie_ticket.1",
            identityId = "",
            groups = listOf(
                ClaimNamespaceGroupDto(
                    id = "org.multipaz.example.movie_ticket.1",
                    label = "Namespace: org.multipaz.example.movie_ticket.1",
                    fields = listOf(
                        ClaimFieldDto(id = "movie", label = "Movie title", type = "string", mandatory = true, included = true, value = "Nebula"),
                    ),
                )
            ),
            supportsKeyAuthorizations = false,
            supportsKeyless = true,
            proofPolicy = ProofPolicyDto.defaultFor(keyless = true),
        )
        var draftFetchCount = 0
        val submittedMpzPassBodies = mutableListOf<String>()
        val fakeFetch: (String, dynamic) -> Promise<dynamic> = { url, init ->
            val method = (init?.method as? String) ?: "GET"
            val body = init?.body as? String
            val respBody = when {
                url == "/api/issuer/info" -> json.encodeToString(IssuerInfoDto.serializer(), info)
                url == "/api/issuer/identities" -> json.encodeToString(ListSerializer(IdentitySummaryDto.serializer()), sampleIdentities())
                url.startsWith("/api/issuer/draft") -> {
                    draftFetchCount++
                    if ("configuration_id=mDL" in url) {
                        json.encodeToString(CredentialClaimsDraft.serializer(), mdlDraft)
                    } else {
                        json.encodeToString(CredentialClaimsDraft.serializer(), movieDraft)
                    }
                }
                url == "/api/issuer/card-art-preview" -> json.encodeToString(
                    CardArtPreviewResponseDto.serializer(),
                    CardArtPreviewResponseDto(title = "Card", dataUrl = "data:image/jpeg;base64,/9j/4AAQ"),
                )
                url == "/api/issuer/mpzpass" && method == "POST" -> {
                    if (body != null) submittedMpzPassBodies.add(body)
                    json.encodeToString(
                        MpzPassGenerateResponseDto.serializer(),
                        MpzPassGenerateResponseDto(
                            configurationId = "mDL",
                            token = "AbCdEfGhIjKlMnOpQrStUvWx",
                            filename = "mdl-erika_mustermann.mpzpass",
                            downloadUrl = "https://tools.multipaz.org/issuer/mpzpass/AbCdEfGhIjKlMnOpQrStUvWx.mpzpass",
                            byteSize = 12345,
                            credentialCount = 1,
                            keyless = false,
                            signedEnvelope = true,
                            expiresAtEpochSeconds = 2_000_000_000L,
                        ),
                    )
                }
                else -> """{"error":"unexpected $url"}"""
            }
            val response: dynamic = js("({})")
            response.status = if (respBody.contains("unexpected")) 404 else 200
            response.text = { Promise.resolve(respBody) }
            Promise.resolve<dynamic>(response)
        }
        window.asDynamic().fetch = fakeFetch
        val container = document.createElement("div")
        document.body!!.appendChild(container)
        val root = createRoot(container.unsafeCast<Element>())
        try {
            window.history.replaceState(null, "", "/issuer?config_id=mDL")
            root.render(IssuerComponent.create { key = "mpzpass-mdl" })
            awaitBrowserTick(120)

            // All 3 protocol tabs visible.
            val tabsText = container.textContent.orEmpty()
            assertTrue("OpenID4VCI Authorization Code Flow" in tabsText)
            assertTrue("OpenID4VCI Pre-authorized Offer Flow" in tabsText)
            assertTrue("Generate MpzPass" in tabsText)

            // Edit a claim in Pre-authorized tab, then switch to Generate MpzPass -> draft preserved without refetch.
            findClickableByText(container, "button", "OpenID4VCI Pre-authorized Offer Flow")!!.click()
            awaitBrowserTick(120)
            assertEquals(1, draftFetchCount)
            val givenNameInput = assertNotNull(container.querySelector("input[value='Erika']")).unsafeCast<web.html.HTMLInputElement>()
            setNativeInputValue(givenNameInput, "Erika-Edited")
            awaitBrowserTick(40)

            findClickableByText(container, "button", "Generate MpzPass")!!.click()
            awaitBrowserTick(100)
            assertEquals(1, draftFetchCount, "Switching between Pre-authorized and MpzPass must reuse loaded draft")
            val mpzText = container.textContent.orEmpty()
            assertTrue("MpzPass Options" in mpzText)
            assertTrue("claimGroupsMetadata" in mpzText)
            assertTrue("isoMdocClaimsMetadata" in mpzText)
            assertTrue("sdJwtVcClaimsMetadata" in mpzText)
            assertTrue("ISO mDL does not allow keyless issuance" in mpzText)

            val editedInput = container.querySelector("input[value='Erika-Edited']")
            assertNotNull(editedInput, "Edited draft field must persist when switching to Generate MpzPass")

            // Metadata checkboxes default to true (matched by label text).
            val groupsCb = assertNotNull(findCheckboxByLabelText(container, "claimGroupsMetadata"))
            val mdocCb = assertNotNull(findCheckboxByLabelText(container, "isoMdocClaimsMetadata"))
            val sdJwtCb = assertNotNull(findCheckboxByLabelText(container, "sdJwtVcClaimsMetadata"))
            assertTrue(groupsCb.checked, "claimGroupsMetadata must default to true")
            assertTrue(mdocCb.checked, "isoMdocClaimsMetadata must default to true")
            assertTrue(sdJwtCb.checked, "sdJwtVcClaimsMetadata must default to true")

            // Uncheck claimGroupsMetadata & sdJwtVcClaimsMetadata, then generate .mpzpass.
            groupsCb.click()
            awaitBrowserTick(30)
            sdJwtCb.click()
            awaitBrowserTick(30)
            findClickableByText(container, "button", "Generate .mpzpass")!!.click()
            awaitBrowserTick(120)

            assertTrue(submittedMpzPassBodies.isNotEmpty())
            val req = json.decodeFromString(MpzPassGenerateRequestDto.serializer(), submittedMpzPassBodies.last())
            assertFalse(req.includeClaimGroupsMetadata)
            assertTrue(req.includeIsoMdocClaimsMetadata)
            assertFalse(req.includeSdJwtVcClaimsMetadata)
            assertTrue(req.signPassEnvelope)
            assertEquals("Erika-Edited", req.draft?.groups?.first()?.fields?.first()?.value)

            // Download link + QR code rendered.
            val doneText = container.textContent.orEmpty()
            assertTrue("MpzPass Ready" in doneText)
            assertTrue("Scan on phone to download & import .mpzpass" in doneText)
            val downloadLink = container.querySelector("a[download='mdl-erika_mustermann.mpzpass']")
            assertNotNull(downloadLink, "Expected Download .mpzpass anchor with download attribute")
            assertNotNull(
                container.querySelector("img[src^='data:image/svg+xml;base64,']"),
                "Expected QR code SVG image for mobile download",
            )

            // Movie ticket starts keyless (no Key Authorizations card); toggling to key-bound reveals it.
            window.history.replaceState(null, "", "/issuer?config_id=utopia_movie_ticket_mdoc")
            root.render(IssuerComponent.create { key = "mpzpass-movie" })
            awaitBrowserTick(120)
            findClickableByText(container, "button", "Generate MpzPass")!!.click()
            awaitBrowserTick(120)
            assertTrue("Key Authorizations (MSO)" !in container.textContent.orEmpty())
            val keyBoundRadio = container.querySelectorAll("input[type='radio']").item(0) as org.w3c.dom.HTMLInputElement
            keyBoundRadio.click()
            awaitBrowserTick(80)
            assertTrue("Key Authorizations (MSO)" in container.textContent.orEmpty())
            val keylessRadio = container.querySelectorAll("input[type='radio']").item(1) as org.w3c.dom.HTMLInputElement
            keylessRadio.click()
            awaitBrowserTick(80)
            assertTrue("Key Authorizations (MSO)" !in container.textContent.orEmpty())
        } finally {
            root.unmount()
            container.remove()
            window.asDynamic().fetch = originalFetch
            window.history.replaceState(null, "", originalUrl)
        }
    }

    @Test
    fun issuerComponentSyncsBrowserHistoryBackAndForward() = runTest {
        val json = Json { encodeDefaults = true; ignoreUnknownKeys = true }
        val originalUrl = window.location.pathname + window.location.search
        val originalFetch = window.asDynamic().fetch
        val info = sampleIssuerInfo().copy(
            credentials = listOf(
                CredentialConfigSummaryDto(
                    configurationId = "mDL",
                    scope = "mDL",
                    name = "Driver license",
                    format = "mso_mdoc",
                    docTypeOrVct = "org.iso.18013.5.1.mDL",
                    logoUrl = "/issuer/assets/card-mdl.jpg",
                    keyless = false,
                    supportsKeyless = false,
                    defaultProofPolicy = ProofPolicyDto.defaultFor(keyless = false),
                    proofTypes = listOf("attestation", "android_keystore_attestation"),
                    proofSigningAlgorithms = ProofPolicyDto.DEFAULT_PROOF_SIGNING_ALGORITHMS,
                    cryptographicBindingMethods = listOf("cose_key"),
                ),
            ),
        )
        val mdlDraft = sampleDraft()
        window.asDynamic().fetch = { url: String, _: dynamic ->
            val respBody = when {
                url == "/api/issuer/info" -> json.encodeToString(IssuerInfoDto.serializer(), info)
                url == "/api/issuer/identities" -> json.encodeToString(ListSerializer(IdentitySummaryDto.serializer()), sampleIdentities())
                url.startsWith("/api/issuer/draft") -> json.encodeToString(CredentialClaimsDraft.serializer(), mdlDraft)
                url == "/api/issuer/card-art-preview" -> json.encodeToString(
                    CardArtPreviewResponseDto.serializer(),
                    CardArtPreviewResponseDto(title = "Erika's Driver License", dataUrl = "data:image/jpeg;base64,/9j/4AAQ"),
                )
                else -> """{"error":"unexpected $url"}"""
            }
            val response: dynamic = js("({})")
            response.status = if (respBody.contains("unexpected")) 404 else 200
            response.text = { Promise.resolve(respBody) }
            Promise.resolve<dynamic>(response)
        }
        val container = document.createElement("div")
        document.body!!.appendChild(container)
        window.history.replaceState(null, "", "/issuer")
        val root = createRoot(container.unsafeCast<Element>())
        try {
            root.render(IssuerComponent.create { key = "history-issuer" })
            awaitBrowserTick(120)
            assertEquals("/issuer", window.location.pathname + window.location.search)
            assertTrue("← All Credentials" !in container.textContent.orEmpty())

            // Click mDL card -> /issuer?config_id=mDL
            findClickableByText(container, "span", "Driver license")!!.click()
            awaitBrowserTick(100)
            assertEquals("/issuer?config_id=mDL", window.location.pathname + window.location.search)
            assertTrue("← All Credentials" in container.textContent.orEmpty())
            assertTrue("Proof & Key Attestation Policy" in container.textContent.orEmpty())

            // Switch to Pre-authorized Offer Flow tab -> /issuer?config_id=mDL&tab=preauth
            findClickableByText(container, "button", "OpenID4VCI Pre-authorized Offer Flow")!!.click()
            awaitBrowserTick(150)
            assertEquals("/issuer?config_id=mDL&tab=preauth", window.location.pathname + window.location.search)
            assertTrue("Generate Pre-Authorized Offer" in container.textContent.orEmpty())

            // Back once -> /issuer?config_id=mDL (Auth Code tab)
            window.history.back()
            awaitBrowserTick(150)
            assertEquals("/issuer?config_id=mDL", window.location.pathname + window.location.search)
            assertTrue("Proof & Key Attestation Policy" in container.textContent.orEmpty())
            assertTrue("Generate Pre-Authorized Offer" !in container.textContent.orEmpty())

            // Back twice -> /issuer (All Credentials catalog)
            window.history.back()
            awaitBrowserTick(150)
            assertEquals("/issuer", window.location.pathname + window.location.search)
            assertTrue("← All Credentials" !in container.textContent.orEmpty())
            assertTrue("Driver license" in container.textContent.orEmpty())

            // Forward once -> /issuer?config_id=mDL
            window.history.forward()
            awaitBrowserTick(150)
            assertEquals("/issuer?config_id=mDL", window.location.pathname + window.location.search)
            assertTrue("← All Credentials" in container.textContent.orEmpty())

            // Clean up pushed history position before restoring originalUrl.
            window.history.back()
            awaitBrowserTick(80)
        } finally {
            root.unmount()
            container.remove()
            window.asDynamic().fetch = originalFetch
            window.history.replaceState(null, "", originalUrl)
        }
    }

    @Test
    fun serverAdminComponentSyncsBrowserHistoryBackAndForward() = runTest {
        val json = Json { encodeDefaults = true; ignoreUnknownKeys = true }
        val originalUrl = window.location.pathname + window.location.search
        val originalFetch = window.asDynamic().fetch
        val types = listOf(
            AdminIssuedCredentialTypeSummaryDto(
                configurationId = "mDL",
                name = "Driver license",
                format = "mso_mdoc",
                docTypeOrVct = "org.iso.18013.5.1.mDL",
                logoUrl = "/issuer/assets/card-mdl.jpg",
                instanceCount = 1,
                totalCredentials = 1,
                activeCredentials = 1,
                revokedCredentials = 0,
                expiredCredentials = 0,
                lastIssuedAtEpochSeconds = 1_766_000_000L,
            ),
        )
        val instance = AdminWalletInstanceDto(
            instanceId = "inst-hist-1",
            configurationId = "mDL",
            format = "mso_mdoc",
            walletName = "Multipaz Wallet",
            clientId = "client-hist-1",
            clientKeyThumbprint = "abc123def456",
            flowType = "authorization_code",
            identityId = "erika_mustermann",
            holderName = "Erika Mustermann",
            cardTitle = "Erika's Driver License",
            createdAtEpochSeconds = 1_765_999_000L,
            lastIssuedAtEpochSeconds = 1_766_000_000L,
            lastClientIp = "198.51.100.42",
            clientIps = listOf("198.51.100.42"),
            totalCredentials = 1,
            activeCredentials = 1,
            revokedCredentials = 0,
            expiredCredentials = 0,
            revokedAllAtEpochSeconds = null,
        )
        window.asDynamic().fetch = { url: String, _: dynamic ->
            val respBody = when (url) {
                "/api/admin/status" -> json.encodeToString(
                    AdminStatusDto.serializer(),
                    AdminStatusDto(enabled = true, authenticated = true, expiresAtEpochSeconds = 2_000_000_000L),
                )
                "/api/admin/wallets" -> "[]"
                "/api/admin/identities" -> "[]"
                "/api/admin/issued-credentials/types" -> json.encodeToString(
                    ListSerializer(AdminIssuedCredentialTypeSummaryDto.serializer()),
                    types,
                )
                "/api/admin/issued-credentials/types/mDL/instances" -> json.encodeToString(
                    ListSerializer(AdminWalletInstanceDto.serializer()),
                    listOf(instance),
                )
                else -> """{"error":"unexpected $url"}"""
            }
            val response: dynamic = js("({})")
            response.status = if (respBody.contains("unexpected")) 404 else 200
            response.text = { Promise.resolve(respBody) }
            Promise.resolve<dynamic>(response)
        }
        val container = document.createElement("div")
        document.body!!.appendChild(container)
        window.history.replaceState(null, "", "/admin")
        val root = createRoot(container.unsafeCast<Element>())
        try {
            root.render(ServerAdminComponent.create { key = "history-admin" })
            awaitBrowserTick(120)
            assertEquals("/admin", window.location.pathname + window.location.search)

            // Click Issued Credentials tab -> /admin?tab=issued
            findClickableByText(container, "button", "Issued Credentials (1)")!!.click()
            awaitBrowserTick(120)
            assertEquals("/admin?tab=issued", window.location.pathname + window.location.search)
            assertTrue("Driver license" in container.textContent.orEmpty())

            // Click mDL row -> /admin?tab=issued&type=mDL
            findClickableByText(container, "button", "Driver license")!!.click()
            awaitBrowserTick(120)
            assertEquals("/admin?tab=issued&type=mDL", window.location.pathname + window.location.search)
            assertTrue("← All Credential Types" in container.textContent.orEmpty())

            // Back once -> /admin?tab=issued (Level 1 credential types list)
            window.history.back()
            awaitBrowserTick(150)
            assertEquals("/admin?tab=issued", window.location.pathname + window.location.search)
            assertTrue("← All Credential Types" !in container.textContent.orEmpty())
            assertTrue("Filter credential types" in (container.querySelector("input[type='search']")?.getAttribute("placeholder").orEmpty()))

            // Back twice -> /admin (Wallets tab)
            window.history.back()
            awaitBrowserTick(150)
            assertEquals("/admin", window.location.pathname + window.location.search)
            assertTrue("Filter wallets" in (container.querySelector("input[type='search']")?.getAttribute("placeholder").orEmpty()))

            // Forward twice -> /admin?tab=issued&type=mDL
            window.history.forward()
            awaitBrowserTick(120)
            window.history.forward()
            awaitBrowserTick(150)
            assertEquals("/admin?tab=issued&type=mDL", window.location.pathname + window.location.search)
            assertTrue("← All Credential Types" in container.textContent.orEmpty())

            // Return to base history entry before restoring originalUrl.
            window.history.go(-2)
            awaitBrowserTick(100)
        } finally {
            root.unmount()
            container.remove()
            window.asDynamic().fetch = originalFetch
            window.history.replaceState(null, "", originalUrl)
        }
    }

    @Test
    fun revocationOptionsComponentHandlesDefaultsBadgesAndSdJwtConstraint() = runTest {
        val mdocDraft = sampleDraft()
        var latestMdoc = mdocDraft
        val container = document.createElement("div")
        document.body!!.appendChild(container)
        val root = createRoot(container.unsafeCast<Element>())
        try {
            fun renderMdoc(d: CredentialClaimsDraft) {
                root.render(
                    RevocationOptionsComponent.create {
                        draft = d
                        onDraftChanged = { updated ->
                            latestMdoc = updated
                            renderMdoc(updated)
                        }
                    }
                )
            }
            renderMdoc(mdocDraft)
            awaitBrowserTick(60)
            assertTrue("Identifier List" in container.textContent.orEmpty())
            assertTrue("Status + Identifier List" !in container.textContent.orEmpty())
            assertTrue("Modified" !in container.textContent.orEmpty())

            // Check Token Status List -> Status + Identifier List + Modified badge.
            val slCb = assertNotNull(findCheckboxByLabelText(container, "Token Status List"))
            val idCb = assertNotNull(findCheckboxByLabelText(container, "ISO Identifier List"))
            assertFalse(slCb.checked)
            assertFalse(idCb.disabled)
            assertTrue(idCb.checked)
            slCb.click()
            awaitBrowserTick(60)
            assertEquals(CredentialRevocationOptionsDto(useStatusList = true, useIdentifierList = true), latestMdoc.revocationOptions)
            assertTrue("Status + Identifier List" in container.textContent.orEmpty())
            assertTrue("Modified" in container.textContent.orEmpty())

            // Uncheck Identifier List -> Token Status List badge.
            assertNotNull(findCheckboxByLabelText(container, "ISO Identifier List")).click()
            awaitBrowserTick(60)
            assertEquals(CredentialRevocationOptionsDto(useStatusList = true, useIdentifierList = false), latestMdoc.revocationOptions)
            assertTrue("Token Status List" in container.textContent.orEmpty())

            // Uncheck Status List -> None (Unrevocable) + warning.
            assertNotNull(findCheckboxByLabelText(container, "Token Status List")).click()
            awaitBrowserTick(60)
            assertEquals(CredentialRevocationOptionsDto(useStatusList = false, useIdentifierList = false), latestMdoc.revocationOptions)
            assertTrue("None (Unrevocable)" in container.textContent.orEmpty())
            assertTrue("cannot be revoked individually" in container.textContent.orEmpty())

            // SD-JWT VC forces Identifier List disabled and unchecked.
            val sdDraft = mdocDraft.copy(
                configurationId = "pid_sd_jwt",
                format = "dc+sd-jwt",
                revocationOptions = CredentialRevocationOptionsDto(useStatusList = true, useIdentifierList = true),
            )
            assertEquals(
                CredentialRevocationOptionsDto(useStatusList = true, useIdentifierList = false),
                effectiveRevocationOptions(sdDraft),
            )
            root.render(RevocationOptionsComponent.create { draft = sdDraft; onDraftChanged = {} })
            awaitBrowserTick(60)
            val sdIdCb = assertNotNull(findCheckboxByLabelText(container, "ISO Identifier List"))
            assertTrue(sdIdCb.disabled, "Identifier List checkbox must be disabled for SD-JWT VC")
            assertFalse(sdIdCb.checked, "Identifier List checkbox must be unchecked for SD-JWT VC")
            assertTrue("ISO mdoc only" in container.textContent.orEmpty())
        } finally {
            root.unmount()
            container.remove()
        }
    }

    @Test
    fun issuedCredentialsTabRendersCombinedSingleAndUnrevocableCredentials() = runTest {
        val json = testJson()
        val types = listOf(
            AdminIssuedCredentialTypeSummaryDto(
                configurationId = "mDL",
                name = "Driver license",
                format = "mso_mdoc",
                docTypeOrVct = "org.iso.18013.5.1.mDL",
                logoUrl = "",
                instanceCount = 1,
                totalCredentials = 3,
                activeCredentials = 3,
                revokedCredentials = 0,
                expiredCredentials = 0,
                lastIssuedAtEpochSeconds = 1_766_000_000L,
            ),
        )
        val instance = AdminWalletInstanceDto(
            instanceId = "inst-rev-modes",
            configurationId = "mDL",
            format = "mso_mdoc",
            walletName = "Modes Wallet",
            clientId = "client-modes",
            clientKeyThumbprint = "abc123",
            flowType = "pre_authorized",
            identityId = "erika_mustermann",
            holderName = "Erika Mustermann",
            cardTitle = "Driver license",
            createdAtEpochSeconds = 1_765_999_000L,
            lastIssuedAtEpochSeconds = 1_766_000_000L,
            lastClientIp = "198.51.100.1",
            clientIps = listOf("198.51.100.1"),
            totalCredentials = 3,
            activeCredentials = 3,
            revokedCredentials = 0,
            expiredCredentials = 0,
            revokedAllAtEpochSeconds = null,
        )
        val creds = listOf(
            AdminIssuedCredentialDto(
                id = "cred-both",
                instanceId = "inst-rev-modes",
                configurationId = "mDL",
                format = "mso_mdoc",
                iacaRoot = "p384",
                issuerSigningAlg = "ESP256",
                useLegacyCoseAlg = true,
                digestAlg = "SHA256",
                clientIp = "198.51.100.1",
                issuedAtEpochSeconds = 1_766_000_000L,
                expiresAtEpochSeconds = 1_768_592_000L,
                isRefresh = false,
                statusListId = "p384-mdoc-0",
                statusListUri = "https://tools.multipaz.org/issuer/status-list/p384-mdoc-0",
                statusListIndex = 1,
                identifierListId = "p384-mdoc-0",
                identifierListUri = "https://tools.multipaz.org/issuer/identifier-list/p384-mdoc-0",
                identifierListIdentifierHex = "0102030405060708090a0b0c0d0e0f10",
                status = "valid",
                revokedAtEpochSeconds = null,
            ),
            AdminIssuedCredentialDto(
                id = "cred-id-only",
                instanceId = "inst-rev-modes",
                configurationId = "mDL",
                format = "mso_mdoc",
                iacaRoot = "p384",
                issuerSigningAlg = "ESP256",
                useLegacyCoseAlg = true,
                digestAlg = "SHA256",
                clientIp = "198.51.100.1",
                issuedAtEpochSeconds = 1_766_000_000L,
                expiresAtEpochSeconds = 1_768_592_000L,
                isRefresh = false,
                statusListId = null,
                statusListUri = null,
                statusListIndex = null,
                identifierListId = "p384-mdoc-1",
                identifierListUri = "https://tools.multipaz.org/issuer/identifier-list/p384-mdoc-1",
                identifierListIdentifierHex = "deadbeefcafebabe",
                status = "valid",
                revokedAtEpochSeconds = null,
            ),
            AdminIssuedCredentialDto(
                id = "cred-none",
                instanceId = "inst-rev-modes",
                configurationId = "mDL",
                format = "mso_mdoc",
                iacaRoot = "p384",
                issuerSigningAlg = "ESP256",
                useLegacyCoseAlg = true,
                digestAlg = "SHA256",
                clientIp = "198.51.100.1",
                issuedAtEpochSeconds = 1_766_000_000L,
                expiresAtEpochSeconds = 1_768_592_000L,
                isRefresh = false,
                statusListId = null,
                statusListUri = null,
                statusListIndex = null,
                status = "valid",
                revokedAtEpochSeconds = null,
            ),
        )
        val originalFetch = installFetchStub(
            mapOf(
                "/api/admin/status" to json.encodeToString(
                    AdminStatusDto.serializer(),
                    AdminStatusDto(enabled = true, authenticated = true, expiresAtEpochSeconds = 2_000_000_000L),
                ),
                "/api/admin/wallets" to "[]",
                "/api/admin/identities" to "[]",
                "/api/admin/issued-credentials/types/mDL/instances" to json.encodeToString(
                    ListSerializer(AdminWalletInstanceDto.serializer()),
                    listOf(instance),
                ),
                "/api/admin/issued-credentials/types" to json.encodeToString(
                    ListSerializer(AdminIssuedCredentialTypeSummaryDto.serializer()),
                    types,
                ),
                "/api/admin/issued-credentials/instances/inst-rev-modes" to json.encodeToString(
                    AdminWalletInstanceDetailDto.serializer(),
                    AdminWalletInstanceDetailDto(instance = instance, credentials = creds),
                ),
            )
        )
        val container = document.createElement("div")
        document.body!!.appendChild(container)
        val root = createRoot(container.unsafeCast<Element>())
        try {
            root.render(ServerAdminComponent.create { key = "rev-modes-admin" })
            awaitBrowserTick(120)
            findClickableByText(container, "button", "Issued Credentials (3)")!!.click()
            awaitBrowserTick(100)
            findClickableByText(container, "button", "Driver license")!!.click()
            awaitBrowserTick(100)
            findClickableByText(container, "button", "Show 3 credentials")!!.click()
            awaitBrowserTick(100)

            val text = container.textContent.orEmpty()
            assertTrue("p384-mdoc-0 #1" in text, "Missing status list ref: $text")
            assertTrue("p384-mdoc-0 (010203040506…)" in text, "Missing combined identifier list ref: $text")
            assertTrue("p384-mdoc-1 (deadbeefcafe…)" in text, "Missing identifier-only ref: $text")
            assertTrue("No revocation list" in text, "Missing unrevocable pill: $text")

            // Only the 2 revocable credentials show an individual Revoke button.
            val revokeButtons = container.querySelectorAll("button")
            val singleRevokeCount = (0 until revokeButtons.length)
                .map { revokeButtons.item(it)!!.unsafeCast<web.html.HTMLButtonElement>() }
                .count { it.textContent?.trim() == "Revoke" }
            assertEquals(2, singleRevokeCount, "Expected Revoke buttons only on the 2 revocable credentials")
        } finally {
            root.unmount()
            container.remove()
            window.asDynamic().fetch = originalFetch
        }
    }
}
