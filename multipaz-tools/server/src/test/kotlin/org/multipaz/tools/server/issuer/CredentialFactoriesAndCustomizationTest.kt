@file:OptIn(kotlin.time.ExperimentalTime::class)

package org.multipaz.tools.server.issuer

import org.multipaz.issuer.openid4vci.IssuanceSessionStore
import org.multipaz.issuer.openid4vci.IssuerNonceStore

import io.ktor.client.request.get
import io.ktor.client.request.post
import io.ktor.client.request.setBody
import io.ktor.client.statement.bodyAsBytes
import io.ktor.client.statement.bodyAsText
import io.ktor.http.ContentType
import io.ktor.http.HttpStatusCode
import io.ktor.http.contentType
import io.ktor.server.routing.routing
import io.ktor.server.testing.testApplication
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.CborMap
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.Simple
import org.multipaz.cbor.Tagged
import org.multipaz.cbor.Tstr
import org.multipaz.cbor.Bstr
import org.multipaz.cose.Cose
import org.multipaz.cose.CoseNumberLabel
import org.multipaz.cose.CoseSign1
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.X509Cert
import org.multipaz.documenttype.ISO_18013_TRANSACTION_DATA_NAMESPACE
import org.multipaz.documenttype.ISO_23220_5_CHV_1_DATA_ELEMENT
import org.multipaz.documenttype.ISO_23220_5_CHV_1_NAMESPACE
import org.multipaz.documenttype.knowntypes.PaymentTransaction
import org.multipaz.documenttype.knowntypes.PhotoID
import org.multipaz.mdoc.mso.MobileSecurityObject
import org.multipaz.provisioning.CredentialFormat
import org.multipaz.sdjwt.SdJwt
import org.multipaz.util.fromBase64Url
import org.multipaz.util.toBase64
import org.multipaz.utopia.knowntypes.PingTransaction
import org.multipaz.utopia.knowntypes.TextAcceptanceTransaction
import java.nio.file.Files
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlin.time.Clock
import kotlin.time.Instant

class CredentialFactoriesAndCustomizationTest {

    private val json = Json { ignoreUnknownKeys = true }

    private fun withIssuerEnv(
        block: suspend (
            keyService: IssuerKeyService,
            sor: SystemOfRecordStore,
            registry: ToolsCredentialFactoryRegistry,
            service: OpenId4VciService,
        ) -> Unit,
    ) = runTest {
        val dir = Files.createTempDirectory("multipaz-factory-test")
        val storage = openIssuerDatabase(dir.resolve("issuer.db").toString())
        val keys = IssuerKeyService.create(storage, issuerBaseUrl = "https://tools.multipaz.org/issuer")
        val wallets = TrustedWalletStore.create(storage)
        val sor = SystemOfRecordStore.create(storage)
        val sessions = IssuanceSessionStore.create(storage)
        val nonces = IssuerNonceStore()
        val registry = ToolsCredentialFactoryRegistry()
        val service = OpenId4VciService(
            issuerBaseUrl = "https://tools.multipaz.org/issuer",
            keyService = keys,
            walletStore = wallets,
            systemOfRecordStore = sor,
            sessionStore = sessions,
            nonceStore = nonces,
            registry = registry,
        )
        try {
            block(keys, sor, registry, service)
        } finally {
            keys.close()
            dir.toFile().deleteRecursively()
        }
    }

    @Test
    fun allTenFactoriesMintValidVerifiableCredentials() = withIssuerEnv { keys, sor, registry, _ ->
        assertEquals(10, registry.factories.size)
        val erika = assertNotNull(sor.getIdentity("erika_mustermann"))
        val signingKey = keys.getDsSigningKey()
        val deviceKey = Crypto.createEcPrivateKey(EcCurve.P256).publicKey
        val now = Clock.System.now()

        for (factory in registry.factories) {
            val baseDraft = factory.buildDraft(erika, systemOfRecordStore = sor, now = now)
            val resolved = validateAndResolveDraft(
                baseDraft = baseDraft,
                submittedDraft = baseDraft,
                systemOfRecordStore = sor,
                now = now,
                recomputeDerivedAge = factory::recomputeDerivedAge,
            )
            val minted = factory.mint(
                resolvedDraft = resolved,
                signingKey = signingKey,
                issuerBaseUrl = "https://tools.multipaz.org/issuer",
                authenticationKey = if (factory.isKeyless) null else deviceKey,
                now = now,
            )
            assertTrue(minted.credential.isNotBlank(), "Empty credential for ${factory.configurationId}")

            when (factory.format) {
                is CredentialFormat.Mdoc -> {
                    val issuerSigned = Cbor.decode(minted.credential.fromBase64Url()) as CborMap
                    val issuerAuth = CoseSign1.fromDataItem(issuerSigned["issuerAuth"])
                    // Verify DS signature with DS public key and verify DS cert chains to IACA.
                    val dsChain = issuerAuth.unprotectedHeaders[CoseNumberLabel(Cose.COSE_LABEL_X5CHAIN)]!!.asX509CertChain
                    assertEquals(1, dsChain.certificates.size)
                    val dsCert = dsChain.certificates.first()
                    dsCert.verify(keys.iacaCert.publicKey)
                    val headerAlg = issuerAuth.protectedHeaders[CoseNumberLabel(Cose.COSE_LABEL_ALG)]!!.asNumber.toInt()
                    assertEquals(
                        Algorithm.ES256.coseAlgorithmIdentifier,
                        headerAlg,
                        "Default ISO mdoc COSE alg for ${factory.configurationId} must be ES256 (-7)",
                    )
                    Cose.coseSign1Check(
                        publicKey = dsCert.publicKey,
                        detachedData = null,
                        signature = issuerAuth,
                        signatureAlgorithm = Algorithm.ES256,
                    )
                }
                is CredentialFormat.SdJwt -> {
                    val sdJwt = SdJwt.fromCompactSerialization(minted.credential)
                    val claims = sdJwt.verify(keys.getDsSigningKey().certChain.certificates.first().publicKey)
                    assertEquals(factory.docTypeOrVct, claims["vct"]?.jsonPrimitive?.content)
                }
            }
        }
    }

    @Test
    fun jayPegY2kPreservesRawJp2BytesAndDecodesPngPreview() = withIssuerEnv { keys, sor, registry, service ->
        val jay = assertNotNull(sor.getIdentity("jay_peg_y2k"))
        val (rawPortrait, rawMime) = assertNotNull(sor.getPortraitRaw("jay_peg_y2k"))
        assertEquals("image/jp2", rawMime)
        // JP2 signature box magic: 00 00 00 0c 6a 50 20 20 0d 0a 87 0a
        val jp2Magic = byteArrayOf(0x00, 0x00, 0x00, 0x0c, 0x6a, 0x50, 0x20, 0x20, 0x0d, 0x0a, 0x87.toByte(), 0x0a)
        assertTrue(rawPortrait.toByteArray().take(12).toByteArray().contentEquals(jp2Magic))

        val mdlFactory = assertNotNull(registry.byId["mDL"])
        val now = Clock.System.now()
        val draft = mdlFactory.buildDraft(jay, sor, now)
        val resolved = validateAndResolveDraft(draft, draft, sor, now, mdlFactory::recomputeDerivedAge)
        val deviceKey = Crypto.createEcPrivateKey(EcCurve.P256).publicKey
        val minted = mdlFactory.mint(resolved, keys.getDsSigningKey(), "https://tools.multipaz.org/issuer", deviceKey, now)

        val issuerSigned = Cbor.decode(minted.credential.fromBase64Url()) as CborMap
        val namespaces = issuerSigned["nameSpaces"] as CborMap
        val mdlItems = namespaces["org.iso.18013.5.1"].asArray
        val portraitBytes = mdlItems
            .map { it.asTaggedEncodedCbor as CborMap }
            .first { it["elementIdentifier"].asTstr == "portrait" }["elementValue"].asBstr
        assertTrue(portraitBytes.toByteArray().take(12).toByteArray().contentEquals(jp2Magic), "Minted mDL portrait must stay raw JP2")

        testApplication {
            application {
                routing { configureIssuerEndpoints(service) }
            }
            // Portrait preview route decodes JP2 -> PNG for browser rendering.
            val previewResp = client.get("/api/issuer/identities/jay_peg_y2k/portrait")
            assertEquals(HttpStatusCode.OK, previewResp.status)
            assertEquals(ContentType.Image.PNG, previewResp.contentType()?.withoutParameters())
            val pngBytes = previewResp.bodyAsBytes()
            assertEquals(0x89.toByte(), pngBytes[0])
            assertEquals('P'.code.toByte(), pngBytes[1])
            assertEquals('N'.code.toByte(), pngBytes[2])
            assertEquals('G'.code.toByte(), pngBytes[3])

            // POST /api/issuer/preview-image decodes uploaded JP2.
            val apiPreview = client.post("/api/issuer/preview-image") {
                contentType(ContentType.Application.Json)
                setBody(buildJsonObject { put("raw_base64", rawPortrait.toBase64()) }.toString())
            }
            assertEquals(HttpStatusCode.OK, apiPreview.status)
            val parsed = json.parseToJsonElement(apiPreview.bodyAsText()).jsonObject
            assertEquals("image/jp2", parsed["media_type"]!!.jsonPrimitive.content)
            assertTrue(parsed["preview_data_uri"]!!.jsonPrimitive.content.startsWith("data:image/png;base64,"))

            // Invalid image bytes rejected with 400.
            val badPreview = client.post("/api/issuer/preview-image") {
                contentType(ContentType.Application.Json)
                setBody(buildJsonObject { put("raw_base64", byteArrayOf(1, 2, 3, 4, 5, 6).let { kotlinx.io.bytestring.ByteString(it).toBase64() }) }.toString())
            }
            assertEquals(HttpStatusCode.BadRequest, badPreview.status)
        }
    }

    @Test
    fun missingRecordFallbackDerivedAgeSyncAndValidation() = withIssuerEnv { keys, sor, registry, _ ->
        val jay = assertNotNull(sor.getIdentity("jay_peg_y2k"))
        val now = Clock.System.now()

        // Unified schema: every identity (including Jay Peg Y2K) is complete for all 10 configs.
        val movieFactory = assertNotNull(registry.byId["utopia_movie_ticket_mdoc"])
        val movieDraft = movieFactory.buildDraft(jay, sor, now)
        val movieResolved = validateAndResolveDraft(movieDraft, movieDraft, sor, now, movieFactory::recomputeDerivedAge)
        val movieMinted = movieFactory.mint(movieResolved, keys.getDsSigningKey(), "https://tools.multipaz.org/issuer", null, now)
        assertTrue(movieMinted.credential.isNotBlank())

        // Age Verification: auto-sync recomputes age_over_18=false for minor DOB; manual override preserves explicit value.
        val avFactory = assertNotNull(registry.byId["mDoc-AgeVerification"])
        val erika = assertNotNull(sor.getIdentity("erika_mustermann"))
        val avBase = avFactory.buildDraft(erika, sor, now)

        val autoSyncDraft = avBase.copy(
            derivedAgeAutoSync = true,
            derivedAgeSourceBirthDate = "2018-01-01",
        )
        val autoResolved = validateAndResolveDraft(avBase, autoSyncDraft, sor, now, avFactory::recomputeDerivedAge)
        val autoAge18 = autoResolved.base.groups.first().fields.first { it.id == "age_over_18" }.value
        assertEquals("false", autoAge18)

        val manualDraft = avBase.copy(
            derivedAgeAutoSync = false,
            groups = avBase.groups.map { g ->
                g.copy(fields = g.fields.map { f -> if (f.id == "age_over_18") f.copy(value = "false") else f })
            },
        )
        val manualResolved = validateAndResolveDraft(avBase, manualDraft, sor, now, avFactory::recomputeDerivedAge)
        val manualAge18 = manualResolved.base.groups.first().fields.first { it.id == "age_over_18" }.value
        assertEquals("false", manualAge18)

        // Unknown group/field rejected.
        val unknownGroupDraft = avBase.copy(
            groups = avBase.groups + ClaimNamespaceGroupDto("evil.ns", "Evil", emptyList())
        )
        assertFailsWith<IllegalArgumentException> {
            validateAndResolveDraft(avBase, unknownGroupDraft, sor, now, avFactory::recomputeDerivedAge)
        }

        // Max Mustermann person-only profile has personIdentifier; document fields come from factories.
        val max = assertNotNull(sor.getIdentity("max_mustermann"))
        assertEquals("5930-1128", max.profile.personIdentifier)

        // Synthetic age personas present.
        assertNotNull(sor.getIdentity("maya_chen"))
        assertNotNull(sor.getIdentity("liam_oconnor"))
        assertNotNull(sor.getIdentity("dorothy_vance"))
        assertNotNull(sor.getIdentity("phileas_foggbottom"))
        assertEquals(7, sor.listIdentitySummaries().size)

        // All 7 built-in identities have valid portraits and cursive signatures.
        assertEquals("dorothy_vance.jpg", sor.getIdentity("dorothy_vance")!!.portraitResource)
        assertEquals("liam_oconnor.jpg", sor.getIdentity("liam_oconnor")!!.portraitResource)
        assertEquals("maya_chen.jpg", sor.getIdentity("maya_chen")!!.portraitResource)
        assertEquals("red", sor.getIdentity("liam_oconnor")!!.profile.hairColour)
        for (summary in sor.listIdentitySummaries()) {
            assertNotNull(sor.getPortraitRaw(summary.id), "Missing portrait for ${summary.id}")
            val sigRaw = assertNotNull(sor.getSignatureRaw(summary.id), "Missing signature for ${summary.id}")
            assertEquals("image/jpeg", sigRaw.second)
            assertNotNull(sor.getSignaturePreview(summary.id))
            assertEquals("/api/issuer/identities/${summary.id}/signature", summary.signatureUrl)
        }

        // mDL draft includes signature_usual_mark and mints it as a CBOR Bstr inside org.iso.18013.5.1.
        val mdlFactory = assertNotNull(registry.byId["mDL"])
        val dorothy = assertNotNull(sor.getIdentity("dorothy_vance"))
        val mdlBase = mdlFactory.buildDraft(dorothy, sor, now)
        val sigField = mdlBase.groups.first().fields.first { it.id == "signature_usual_mark" }
        assertTrue(sigField.included)
        assertEquals("identity_signature:dorothy_vance", sigField.imageValue?.unmodifiedRef)
        val mdlResolved = validateAndResolveDraft(mdlBase, mdlBase, sor, now, mdlFactory::recomputeDerivedAge)
        val mdlDeviceKey = Crypto.createEcPrivateKey(EcCurve.P256).publicKey
        val mdlMinted = mdlFactory.mint(mdlResolved, keys.getDsSigningKey(), "https://tools.multipaz.org/issuer", mdlDeviceKey, now)
        val issuerSigned = Cbor.decode(mdlMinted.credential.fromBase64Url()) as CborMap
        val nsItems = (issuerSigned["nameSpaces"] as CborMap)["org.iso.18013.5.1"] as org.multipaz.cbor.CborArray
        val hasSig = nsItems.items.any { item ->
            val decoded = Cbor.decode((item as org.multipaz.cbor.Tagged).taggedItem.asBstr) as CborMap
            decoded["elementIdentifier"].asTstr == "signature_usual_mark" &&
                decoded["elementValue"] is org.multipaz.cbor.Bstr &&
                decoded["elementValue"].asBstr.size > 0
        }
        assertTrue(hasSig, "Expected signature_usual_mark Bstr inside minted mDL")

        // Newly created minimal identity auto-populates person-bound fields, default portrait & signature,
        // matches deterministic FNV-1a defaults, and mints + renders card art for all 10 configs.
        val autoDto = sor.createIdentity(
            UpsertIdentityRequestDto(
                id = "minimal_auto_test",
                givenName = "Minimal",
                familyName = "Tester",
                birthDate = "1995-04-20",
            )
        )
        val expectedDefaults = SystemOfRecordStore.computeDefaultProfile("Minimal", "Tester", "1995-04-20")
        assertEquals(expectedDefaults.personIdentifier, autoDto.profile.personIdentifier)
        assertEquals(expectedDefaults.address.formatted, autoDto.profile.address.formatted)
        assertEquals(expectedDefaults.height, autoDto.profile.height)
        assertNotNull(autoDto.portraitUrl)
        assertNotNull(autoDto.signatureUrl)
        val autoRecord = assertNotNull(sor.getIdentity(autoDto.id))
        for (f in registry.factories) {
            val base = f.buildDraft(autoRecord, sor, now)
            val resolved = validateAndResolveDraft(base, base, sor, now, f::recomputeDerivedAge)
            val minted = f.mint(
                resolved,
                keys.getDsSigningKey(),
                "https://tools.multipaz.org/issuer",
                if (f.isKeyless) null else mdlDeviceKey,
                now,
            )
            assertTrue(minted.credential.isNotBlank(), "Mint failed for minimal auto identity on ${f.configurationId}")
            val rendered = CardArtRenderer.render(f.configurationId, resolved, autoRecord)
            assertTrue(rendered.jpegBytes.size > 5_000, "Card art too small for ${f.configurationId}")
        }

        // Regression test: optional image claims with no base image submitted with included=true
        // and imageValue=null must normalize to included=false and mint cleanly without NPE.
        val noMediaIdentityDto = sor.createIdentity(
            UpsertIdentityRequestDto(
                id = "no_media_test",
                givenName = "No",
                familyName = "Media",
                birthDate = "1990-05-05",
                clearPortrait = true,
                clearSignature = true,
            )
        )
        val noMediaIdentity = assertNotNull(sor.getIdentity(noMediaIdentityDto.id))
        val erikaPortraitB64 = assertNotNull(sor.getPortraitRaw("erika_mustermann")).first.toBase64()
        val portraitOnlyDto = sor.createIdentity(
            UpsertIdentityRequestDto(
                id = "portrait_only_test",
                givenName = "Portrait",
                familyName = "Only",
                birthDate = "1990-05-05",
                portraitBase64 = erikaPortraitB64,
                clearSignature = true,
            )
        )
        val portraitOnlyIdentity = assertNotNull(sor.getIdentity(portraitOnlyDto.id))
        val optionalImgCases = listOf(
            Triple("utopia_movie_ticket_mdoc", "poster", dorothy),
            Triple("pid_sd_jwt", "picture", noMediaIdentity),
            Triple("mDL", "signature_usual_mark", portraitOnlyIdentity),
        )
        for ((cfgId, imgFieldId, targetIdentity) in optionalImgCases) {
            val f = assertNotNull(registry.byId[cfgId])
            val base = f.buildDraft(targetIdentity, sor, now)
            val baseField = base.groups.flatMap { it.fields }.first { it.id == imgFieldId }
            assertEquals(null, baseField.imageValue, "Precondition: $cfgId/$imgFieldId should have no base image")
            val nullIncluded = base.copy(
                groups = base.groups.map { g ->
                    g.copy(fields = g.fields.map { field ->
                        if (field.id == imgFieldId) field.copy(included = true, imageValue = null) else field
                    })
                }
            )
            val res = validateAndResolveDraft(base, nullIncluded, sor, now, f::recomputeDerivedAge)
            val normalizedField = res.base.groups.flatMap { it.fields }.first { it.id == imgFieldId }
            assertEquals(false, normalizedField.included, "$cfgId/$imgFieldId should normalize to included=false")
            val minted = f.mint(
                res,
                keys.getDsSigningKey(),
                "https://tools.multipaz.org/issuer",
                if (f.isKeyless) null else mdlDeviceKey,
                now,
            )
            assertTrue(minted.credential.isNotBlank(), "Mint failed for $cfgId with null optional image")
        }
    }

    @Test
    fun randomizerEndpointFactoryVarianceAndDraftIdentityMismatch() = withIssuerEnv { _, sor, registry, service ->
        val fixedNow = Instant.parse("2026-12-19T12:00:00Z")
        val erika = assertNotNull(sor.getIdentity("erika_mustermann"))
        val jay = assertNotNull(sor.getIdentity("jay_peg_y2k"))
        val mdlFactory = assertNotNull(registry.byId["mDL"])
        val movieFactory = assertNotNull(registry.byId["utopia_movie_ticket_mdoc"])

        // 1. Draft identityId mismatch must be rejected by validateAndResolveDraft.
        val erikaDraft = mdlFactory.buildDraft(erika, sor, fixedNow, Random(1))
        val spoofedDraft = erikaDraft.copy(identityId = jay.id)
        assertFailsWith<IllegalArgumentException> {
            validateAndResolveDraft(erikaDraft, spoofedDraft, sor, fixedNow, mdlFactory::recomputeDerivedAge)
        }

        // 2. Repeated buildDraft calls produce varying random values for document-specific fields.
        val mdl1 = mdlFactory.buildDraft(erika, sor, fixedNow, Random(10))
        val mdl2 = mdlFactory.buildDraft(erika, sor, fixedNow, Random(20))
        val doc1 = mdl1.groups.first().fields.first { it.id == "document_number" }
        val doc2 = mdl2.groups.first().fields.first { it.id == "document_number" }
        assertEquals(CredentialFieldRandomizer.KIND_MDL_DOCUMENT_NUMBER, doc1.randomizer)
        assertNotEquals(doc1.value, doc2.value)

        val mv1 = movieFactory.buildDraft(erika, sor, fixedNow, Random(10))
        val mv2 = movieFactory.buildDraft(erika, sor, fixedNow, Random(20))
        val title1 = mv1.groups.first().fields.first { it.id == "movie" }
        val title2 = mv2.groups.first().fields.first { it.id == "movie" }
        val tkt1 = mv1.groups.first().fields.first { it.id == "ticket_id" }
        val tkt2 = mv2.groups.first().fields.first { it.id == "ticket_id" }
        assertEquals(CredentialFieldRandomizer.KIND_MOVIE_TITLE, title1.randomizer)
        assertNotEquals(title1.value, title2.value)
        assertNotEquals(tkt1.value, tkt2.value)

        // 3. Offline movie title generator yields high diversity.
        val titleRng = Random(42)
        val generatedTitles = (1..50).map { CredentialFieldRandomizer.generateMovieTitle(titleRng) }.toSet()
        assertTrue(generatedTitles.size >= 30, "Expected >= 30 distinct titles in 50 rolls, got ${generatedTitles.size}")

        // 4. Offline loyalty merchant name generator yields high diversity, and loyalty draft includes mandatory merchant_name.
        val merchantRng = Random(7)
        val generatedMerchants = (1..50).map {
            CredentialFieldRandomizer.randomize(
                kind = CredentialFieldRandomizer.KIND_LOYALTY_MERCHANT_NAME,
                now = fixedNow,
                random = merchantRng,
            ).value!!
        }.toSet()
        assertTrue(generatedMerchants.size >= 25, "Expected >= 25 distinct merchant names in 50 rolls, got ${generatedMerchants.size}")
        assertTrue(generatedMerchants.all { it.isNotBlank() })

        val loyaltyFactory = assertNotNull(registry.byId["loyalty"])
        val loyaltyDraft = loyaltyFactory.buildDraft(erika, sor, fixedNow, Random(11))
        val merchantField = loyaltyDraft.groups.first().fields.first { it.id == "merchant_name" }
        assertTrue(merchantField.mandatory)
        assertTrue(merchantField.included)
        assertEquals(CredentialFieldRandomizer.KIND_LOYALTY_MERCHANT_NAME, merchantField.randomizer)
        assertTrue(!merchantField.value.isNullOrBlank())

        // 5. GET /api/issuer/randomize covers all allowlisted kinds, rejects bad input, sets no-store.
        val allKinds = listOf(
            CredentialFieldRandomizer.KIND_MDL_DOCUMENT_NUMBER,
            CredentialFieldRandomizer.KIND_MDL_ADMINISTRATIVE_NUMBER,
            CredentialFieldRandomizer.KIND_MDL_DRIVING_PRIVILEGES,
            CredentialFieldRandomizer.KIND_PID_DOCUMENT_NUMBER,
            CredentialFieldRandomizer.KIND_LOYALTY_MERCHANT_NAME,
            CredentialFieldRandomizer.KIND_LOYALTY_MEMBERSHIP_NUMBER,
            CredentialFieldRandomizer.KIND_LOYALTY_TIER,
            CredentialFieldRandomizer.KIND_PAYMENT_ISSUER_NAME,
            CredentialFieldRandomizer.KIND_PAYMENT_MASKED_ACCOUNT_REFERENCE,
            CredentialFieldRandomizer.KIND_PAYMENT_INSTRUMENT_ID,
            CredentialFieldRandomizer.KIND_PAYMENT_CREDENTIAL_ID,
            CredentialFieldRandomizer.KIND_PAYMENT_NETWORK,
            CredentialFieldRandomizer.KIND_PAYMENT_LAST_FOUR,
            CredentialFieldRandomizer.KIND_MOVIE_TITLE,
            CredentialFieldRandomizer.KIND_MOVIE_CINEMA,
            CredentialFieldRandomizer.KIND_MOVIE_TICKET_ID,
            CredentialFieldRandomizer.KIND_MOVIE_SHOW_DATE_TIME,
            CredentialFieldRandomizer.KIND_MOVIE_RATING,
            CredentialFieldRandomizer.KIND_MOVIE_THEATER_ID,
            CredentialFieldRandomizer.KIND_MOVIE_SEAT_ID,
            CredentialFieldRandomizer.KIND_MOVIE_PARKING_OPTION,
        )
        testApplication {
            application {
                routing { configureIssuerEndpoints(service) }
            }
            for (kind in allKinds) {
                val resp = client.get("/api/issuer/randomize?kind=$kind&birth_date=1992-12-10&given_name=Ada")
                assertEquals(HttpStatusCode.OK, resp.status, "Failed randomize for kind=$kind: ${resp.bodyAsText()}")
                assertEquals("no-store", resp.headers["Cache-Control"])
                val dto = json.decodeFromString(RandomizeFieldResponseDto.serializer(), resp.bodyAsText())
                assertEquals(kind, dto.kind)
                if (kind == CredentialFieldRandomizer.KIND_MDL_DRIVING_PRIVILEGES) {
                    assertTrue(!dto.drivingPrivileges.isNullOrEmpty())
                } else {
                    assertTrue(!dto.value.isNullOrBlank())
                }
            }
            assertEquals(HttpStatusCode.BadRequest, client.get("/api/issuer/randomize?kind=unknown_kind").status)
            assertEquals(
                HttpStatusCode.BadRequest,
                client.get("/api/issuer/randomize?kind=mdl_document_number&birth_date=not-a-date").status,
            )
            val draftResp = client.get("/api/issuer/draft?configuration_id=mDL&identity_id=erika_mustermann")
            assertEquals(HttpStatusCode.OK, draftResp.status)
            assertEquals("no-store", draftResp.headers["Cache-Control"])
        }
    }

    @Test
    fun portraitMaxBytesCompressesJpegAndJp2AndPreviewImageEndpointEnforcesBounds() = withIssuerEnv { keys, sor, registry, service ->
        val now = Instant.parse("2026-12-19T12:00:00Z")
        val dorothy = assertNotNull(sor.getIdentity("dorothy_vance"))
        val jay = assertNotNull(sor.getIdentity("jay_peg_y2k"))
        val mdlFactory = assertNotNull(registry.byId["mDL"])
        val deviceKey = Crypto.createEcPrivateKey(EcCurve.P256).publicKey

        // 1. Dorothy JPEG portrait compresses to <= 5120 B and mints into mDL Bstr <= 5120 B.
        val (dorothyRaw, dorothyMime) = assertNotNull(sor.getPortraitRaw(dorothy.id))
        assertTrue(dorothyRaw.size > 5120, "Expected dorothy_vance portrait > 5120 B, got ${dorothyRaw.size}")
        val compressedDorothy = PortraitEncoder.encodeToMaxBytes(dorothyRaw, dorothyMime, 5120)
        assertEquals("image/jpeg", compressedDorothy.mediaType)
        assertTrue(compressedDorothy.bytes.size in 1..5120, "Compressed size ${compressedDorothy.bytes.size} > 5120")

        val baseDraft = mdlFactory.buildDraft(dorothy, sor, now, Random(1))
        val cappedDraft = baseDraft.copy(
            groups = baseDraft.groups.map { g ->
                g.copy(fields = g.fields.map { f ->
                    if (f.id == "portrait") f.copy(imageValue = f.imageValue!!.copy(maxBytes = 5120)) else f
                })
            }
        )
        val resolved = validateAndResolveDraft(baseDraft, cappedDraft, sor, now, mdlFactory::recomputeDerivedAge)
        val resolvedPortraitField = resolved.base.groups.flatMap { it.fields }.first { it.id == "portrait" }
        assertTrue(resolvedPortraitField.modified, "Portrait with max_bytes should be marked modified")
        val resolvedImg = assertNotNull(resolved.resolvedImages["org.iso.18013.5.1" to "portrait"])
        assertEquals("image/jpeg", resolvedImg.mediaType)
        assertTrue(resolvedImg.bytes.size <= 5120)

        val minted = mdlFactory.mint(resolved, keys.getDsSigningKey(), "https://tools.multipaz.org/issuer", deviceKey, now)
        val issuerSigned = Cbor.decode(minted.credential.fromBase64Url()) as CborMap
        val nameSpaces = issuerSigned["nameSpaces"] as CborMap
        val isoItems = nameSpaces["org.iso.18013.5.1"].asArray
        val portraitBytes = isoItems
            .map { it.asTaggedEncodedCbor as CborMap }
            .first { it["elementIdentifier"].asTstr == "portrait" }["elementValue"].asBstr
        assertTrue(portraitBytes.size <= 5120, "Minted mDL portrait Bstr ${portraitBytes.size} > 5120")

        // 2. Jay Peg JP2 stays verbatim when under cap, compresses to JPEG when over cap.
        val (jayRaw, jayMime) = assertNotNull(sor.getPortraitRaw(jay.id))
        assertEquals("image/jp2", jayMime)
        val jayVerbatim = PortraitEncoder.encodeToMaxBytes(jayRaw, jayMime, 65536)
        assertEquals("image/jp2", jayVerbatim.mediaType)
        assertEquals(jayRaw, jayVerbatim.bytes)

        val jayCompressed = PortraitEncoder.encodeToMaxBytes(jayRaw, jayMime, 8192)
        assertEquals("image/jpeg", jayCompressed.mediaType)
        assertTrue(jayCompressed.bytes.size in 1..8192, "Compressed JP2 size ${jayCompressed.bytes.size} > 8192")

        // 3. Invalid max_bytes is rejected.
        assertFailsWith<IllegalArgumentException> {
            PortraitEncoder.encodeToMaxBytes(dorothyRaw, dorothyMime, 100)
        }
        val badCappedDraft = baseDraft.copy(
            groups = baseDraft.groups.map { g ->
                g.copy(fields = g.fields.map { f ->
                    if (f.id == "portrait") f.copy(imageValue = f.imageValue!!.copy(maxBytes = 100)) else f
                })
            }
        )
        assertFailsWith<IllegalArgumentException> {
            validateAndResolveDraft(baseDraft, badCappedDraft, sor, now, mdlFactory::recomputeDerivedAge)
        }

        // 4. POST /api/issuer/preview-image supports unmodified_ref + max_bytes and rejects invalid inputs.
        testApplication {
            application {
                routing { configureIssuerEndpoints(service) }
            }
            val dorothyResp = client.post("/api/issuer/preview-image") {
                contentType(ContentType.Application.Json)
                setBody("""{"unmodified_ref":"identity_portrait:dorothy_vance","max_bytes":5120}""")
            }
            assertEquals(HttpStatusCode.OK, dorothyResp.status, dorothyResp.bodyAsText())
            assertEquals("no-store", dorothyResp.headers["Cache-Control"])
            val dorothyJson = json.parseToJsonElement(dorothyResp.bodyAsText()).jsonObject
            assertEquals("image/jpeg", dorothyJson["media_type"]!!.jsonPrimitive.content)
            val byteSize = dorothyJson["byte_size"]!!.jsonPrimitive.content.toInt()
            assertTrue(byteSize in 1..5120, "preview-image byte_size $byteSize > 5120")
            assertTrue(dorothyJson["preview_data_uri"]!!.jsonPrimitive.content.startsWith("data:image/jpeg;base64,"))

            val jayResp = client.post("/api/issuer/preview-image") {
                contentType(ContentType.Application.Json)
                setBody("""{"unmodified_ref":"identity_portrait:jay_peg_y2k","max_bytes":65536}""")
            }
            assertEquals(HttpStatusCode.OK, jayResp.status, jayResp.bodyAsText())
            val jayJson = json.parseToJsonElement(jayResp.bodyAsText()).jsonObject
            assertEquals("image/jp2", jayJson["media_type"]!!.jsonPrimitive.content)
            assertTrue(jayJson["preview_data_uri"]!!.jsonPrimitive.content.startsWith("data:image/png;base64,"))

            val badCapResp = client.post("/api/issuer/preview-image") {
                contentType(ContentType.Application.Json)
                setBody("""{"unmodified_ref":"identity_portrait:dorothy_vance","max_bytes":100}""")
            }
            assertEquals(HttpStatusCode.BadRequest, badCapResp.status)

            val badRefResp = client.post("/api/issuer/preview-image") {
                contentType(ContentType.Application.Json)
                setBody("""{"unmodified_ref":"bad_ref:dorothy_vance","max_bytes":5120}""")
            }
            assertEquals(HttpStatusCode.BadRequest, badRefResp.status)

            val emptyResp = client.post("/api/issuer/preview-image") {
                contentType(ContentType.Application.Json)
                setBody("{}")
            }
            assertEquals(HttpStatusCode.BadRequest, emptyResp.status)
        }
    }

    @Test
    fun threeIacaRootsAlgorithmsDigestAndLegacyCoseValidationAndMinting() = withIssuerEnv { keys, sor, registry, service ->
        val now = Clock.System.now()
        val erika = assertNotNull(sor.getIdentity("erika_mustermann"))
        val mdlFactory = assertNotNull(registry.byId["mDL"])
        val pidSdJwtFactory = assertNotNull(registry.byId["pid_sd_jwt"])
        val deviceKey = Crypto.createEcPrivateKey(EcCurve.P256).publicKey

        // 1. All 3 IACA roots exist, self-verify, are returned by toTrustedIssuerEntryDtos(), and serve PEM/DER.
        val trustedEntries = keys.toTrustedIssuerEntryDtos()
        assertEquals(3, trustedEntries.size)
        assertTrue(trustedEntries.all { !it.testOnly })
        for (profile in IacaRootProfile.entries) {
            val cert = keys.getIacaCert(profile)
            cert.verify(cert.publicKey)
        }
        testApplication {
            application { routing { configureIssuerEndpoints(service) } }
            for (profile in IacaRootProfile.entries) {
                val pemResp = client.get("/issuer/iaca/${profile.id}.pem")
                assertEquals(HttpStatusCode.OK, pemResp.status)
                assertEquals(keys.getIacaCert(profile), X509Cert.fromPem(pemResp.bodyAsText()))

                val derResp = client.get("/issuer/iaca/${profile.id}.der")
                assertEquals(HttpStatusCode.OK, derResp.status)
                assertEquals(keys.getIacaCert(profile).encoded.toByteArray().toList(), derResp.bodyAsBytes().toList())

                val queryPem = client.get("/issuer/iaca.pem?root=${profile.id}")
                assertEquals(HttpStatusCode.OK, queryPem.status)
                assertEquals(keys.getIacaCert(profile), X509Cert.fromPem(queryPem.bodyAsText()))
            }
            assertEquals(HttpStatusCode.NotFound, client.get("/issuer/iaca/nonexistent.pem").status)
            assertEquals(HttpStatusCode.NotFound, client.get("/issuer/iaca.pem?root=nonexistent").status)

            // Reject RSA for mdoc signing_certificate, allow RSA for SD-JWT VC.
            assertEquals(
                HttpStatusCode.BadRequest,
                client.get("/issuer/signing_certificate?credential_id=mDL&alg=RS256_2048").status,
            )
            assertEquals(
                HttpStatusCode.OK,
                client.get("/issuer/signing_certificate?credential_id=pid_sd_jwt&alg=RS256_2048").status,
            )
            assertEquals(
                HttpStatusCode.BadRequest,
                client.get("/issuer/signing_certificate?root=invalid").status,
            )
            assertEquals(
                HttpStatusCode.BadRequest,
                client.get("/issuer/signing_certificate?alg=BOGUS_ALG").status,
            )

            // Reject RSA for mdoc on POST /api/issuer/preauthorized-offer.
            val badOfferBase = mdlFactory.buildDraft(erika, sor, now, Random(1)).copy(
                cryptoOptions = CredentialCryptoOptionsDto(
                    profiles = listOf(
                        CredentialSigningProfileDto(
                            iacaRoot = "p384",
                            issuerSigningAlgorithm = "RS256_2048",
                            digestAlgorithm = "SHA256",
                            coseAlgStyle = "fully_specified",
                        )
                    )
                )
            )
            val badOfferResp = client.post("/api/issuer/preauthorized-offer") {
                contentType(ContentType.Application.Json)
                setBody(
                    json.encodeToString(
                        PreauthorizedOfferRequestDto.serializer(),
                        PreauthorizedOfferRequestDto(
                            configurationId = "mDL",
                            identityId = erika.id,
                            draft = badOfferBase,
                        ),
                    )
                )
            }
            assertEquals(HttpStatusCode.BadRequest, badOfferResp.status)
            assertTrue("RSA" in badOfferResp.bodyAsText(), badOfferResp.bodyAsText())
        }

        // 2. ISO mdoc positive matrix (ECDSA NIST, Brainpool, Ed25519, ML-DSA-65, PQ/T Hybrid; legacy + fully-specified + digests).
        data class MdocCase(
            val root: IacaRootProfile,
            val alg: Algorithm,
            val style: String,
            val digest: Algorithm,
            val expectedHeaderAlg: Algorithm,
        )
        val mdocCases = listOf(
            MdocCase(IacaRootProfile.P384, Algorithm.ESP256, "fully_specified", Algorithm.SHA256, Algorithm.ESP256),
            MdocCase(IacaRootProfile.P384, Algorithm.ESP256, "legacy", Algorithm.SHA384, Algorithm.ES256),
            MdocCase(IacaRootProfile.P384, Algorithm.ESB256, "fully_specified", Algorithm.SHA256, Algorithm.ESB256),
            MdocCase(IacaRootProfile.P384, Algorithm.ESB256, "legacy", Algorithm.SHA256, Algorithm.ES256),
            MdocCase(IacaRootProfile.P384, Algorithm.ED25519, "fully_specified", Algorithm.SHA256, Algorithm.ED25519),
            MdocCase(IacaRootProfile.P384, Algorithm.ED25519, "legacy", Algorithm.SHA256, Algorithm.EDDSA),
            MdocCase(IacaRootProfile.ML_DSA_65, Algorithm.ML_DSA_65, "fully_specified", Algorithm.SHA512, Algorithm.ML_DSA_65),
            MdocCase(IacaRootProfile.PQT, Algorithm.ML_DSA_65_ES384, "fully_specified", Algorithm.SHA384, Algorithm.ML_DSA_65_ES384),
        )
        val mdlBase = mdlFactory.buildDraft(erika, sor, now, Random(2))
        // Default profile produces non-fully-specified ISO 18013-5 ES256 (-7).
        assertEquals(COSE_ALG_STYLE_LEGACY, mdlBase.cryptoOptions.profiles.single().coseAlgStyle)
        val defaultResolved = validateAndResolveDraft(mdlBase, mdlBase, sor, now, mdlFactory::recomputeDerivedAge)
        val defaultMinted = mdlFactory.mint(defaultResolved, keys.getDsSigningKey(), "https://tools.multipaz.org/issuer", deviceKey, now)
        val defaultIssuerAuth = CoseSign1.fromDataItem((Cbor.decode(defaultMinted.credential.fromBase64Url()) as CborMap)["issuerAuth"])
        assertEquals(
            Algorithm.ES256.coseAlgorithmIdentifier,
            defaultIssuerAuth.protectedHeaders[CoseNumberLabel(Cose.COSE_LABEL_ALG)]!!.asNumber.toInt(),
        )

        for (c in mdocCases) {
            val submitted = mdlBase.copy(
                cryptoOptions = CredentialCryptoOptionsDto(
                    profiles = listOf(
                        CredentialSigningProfileDto(
                            iacaRoot = c.root.id,
                            issuerSigningAlgorithm = c.alg.name,
                            digestAlgorithm = c.digest.name,
                            coseAlgStyle = c.style,
                        )
                    )
                )
            )
            val resolved = validateAndResolveDraft(mdlBase, submitted, sor, now, mdlFactory::recomputeDerivedAge)
            val dsKey = keys.getDsSigningKey(c.root, c.alg)
            val minted = mdlFactory.mint(resolved, dsKey, "https://tools.multipaz.org/issuer", deviceKey, now)
            val issuerSigned = Cbor.decode(minted.credential.fromBase64Url()) as CborMap
            val issuerAuth = CoseSign1.fromDataItem(issuerSigned["issuerAuth"])
            val headerAlgInt = issuerAuth.protectedHeaders[CoseNumberLabel(Cose.COSE_LABEL_ALG)]!!.asNumber.toInt()
            assertEquals(
                c.expectedHeaderAlg.coseAlgorithmIdentifier,
                headerAlgInt,
                "Unexpected COSE alg for ${c.root}/${c.alg}/${c.style}",
            )
            val dsCert = issuerAuth.unprotectedHeaders[CoseNumberLabel(Cose.COSE_LABEL_X5CHAIN)]!!
                .asX509CertChain.certificates.first()
            dsCert.verify(keys.getIacaCert(c.root).publicKey)
            Cose.coseSign1Check(dsCert.publicKey, null, issuerAuth, c.expectedHeaderAlg)
            val mso = MobileSecurityObject.fromDataItem(
                Cbor.decode(issuerAuth.payload!!).asTaggedEncodedCbor
            )
            assertEquals(c.digest, mso.digestAlgorithm, "Unexpected MSO digest for ${c.alg}")
        }

        // 3. SD-JWT VC positive matrix (RSA PKCS#1, RSA PSS, Brainpool, Ed25519, ML-DSA-65, PQ/T Hybrid).
        data class SdJwtCase(
            val root: IacaRootProfile,
            val alg: Algorithm,
            val digest: Algorithm,
        )
        val sdJwtCases = listOf(
            SdJwtCase(IacaRootProfile.P384, Algorithm.RS256_2048, Algorithm.SHA256),
            SdJwtCase(IacaRootProfile.P384, Algorithm.PS256_2048, Algorithm.SHA384),
            SdJwtCase(IacaRootProfile.P384, Algorithm.ESB256, Algorithm.SHA256),
            SdJwtCase(IacaRootProfile.P384, Algorithm.ED25519, Algorithm.SHA256),
            SdJwtCase(IacaRootProfile.ML_DSA_65, Algorithm.ML_DSA_65, Algorithm.SHA512),
            SdJwtCase(IacaRootProfile.PQT, Algorithm.ML_DSA_65_ES384, Algorithm.SHA384),
        )
        val sdBase = pidSdJwtFactory.buildDraft(erika, sor, now, Random(3))
        for (c in sdJwtCases) {
            val submitted = sdBase.copy(
                cryptoOptions = CredentialCryptoOptionsDto(
                    profiles = listOf(
                        CredentialSigningProfileDto(
                            iacaRoot = c.root.id,
                            issuerSigningAlgorithm = c.alg.name,
                            digestAlgorithm = c.digest.name,
                            coseAlgStyle = "fully_specified",
                        )
                    )
                )
            )
            val resolved = validateAndResolveDraft(sdBase, submitted, sor, now, pidSdJwtFactory::recomputeDerivedAge)
            val dsKey = keys.getDsSigningKey(c.root, c.alg)
            val minted = pidSdJwtFactory.mint(resolved, dsKey, "https://tools.multipaz.org/issuer", deviceKey, now)
            val sdJwt = SdJwt.fromCompactSerialization(minted.credential)
            assertEquals(c.alg.joseAlgorithmIdentifier, sdJwt.jwtHeader["alg"]!!.jsonPrimitive.content)
            assertEquals(c.digest.hashAlgorithmName, sdJwt.jwtBody["_sd_alg"]!!.jsonPrimitive.content)
            val dsCert = sdJwt.x5c!!.certificates.first()
            dsCert.verify(keys.getIacaCert(c.root).publicKey)
            sdJwt.verify(dsCert.publicKey)
            val validation = sdJwt.validate(now)
            assertFalse(validation.hasErrors, "SD-JWT validation errors for ${c.alg}: ${validation.errors}")
        }

        // 4. Negative validation checks in validateAndResolveDraft (including multi-profile edge cases).
        for (bad in listOf(
            CredentialCryptoOptionsDto(profiles = emptyList()),
            CredentialCryptoOptionsDto(profiles = List(MAX_SIGNING_PROFILES + 1) { CredentialSigningProfileDto() }),
            CredentialCryptoOptionsDto(
                profiles = listOf(
                    CredentialSigningProfileDto(),
                    CredentialSigningProfileDto(issuerSigningAlgorithm = "RS256_2048"),
                )
            ),
            CredentialCryptoOptionsDto(
                profiles = listOf(
                    CredentialSigningProfileDto(),
                    CredentialSigningProfileDto(iacaRoot = "mldsa65", issuerSigningAlgorithm = "ML_DSA_65", coseAlgStyle = "legacy"),
                )
            ),
            CredentialCryptoOptionsDto(profiles = listOf(CredentialSigningProfileDto(issuerSigningAlgorithm = "RS256_2048"))),
            CredentialCryptoOptionsDto(profiles = listOf(CredentialSigningProfileDto(issuerSigningAlgorithm = "PS256_2048"))),
            CredentialCryptoOptionsDto(profiles = listOf(CredentialSigningProfileDto(iacaRoot = "mldsa65", issuerSigningAlgorithm = "ML_DSA_65", coseAlgStyle = "legacy"))),
            CredentialCryptoOptionsDto(profiles = listOf(CredentialSigningProfileDto(iacaRoot = "pqt", issuerSigningAlgorithm = "ML_DSA_65_ES384", coseAlgStyle = "legacy"))),
            CredentialCryptoOptionsDto(profiles = listOf(CredentialSigningProfileDto(iacaRoot = "unknown_root"))),
            CredentialCryptoOptionsDto(profiles = listOf(CredentialSigningProfileDto(issuerSigningAlgorithm = "NO_SUCH_ALG"))),
            CredentialCryptoOptionsDto(profiles = listOf(CredentialSigningProfileDto(digestAlgorithm = "MD5"))),
            CredentialCryptoOptionsDto(profiles = listOf(CredentialSigningProfileDto(coseAlgStyle = "bogus_style"))),
        )) {
            assertFailsWith<IllegalArgumentException>("Expected failure for $bad") {
                validateAndResolveDraft(
                    mdlBase,
                    mdlBase.copy(cryptoOptions = bad),
                    sor,
                    now,
                    mdlFactory::recomputeDerivedAge,
                )
            }
        }
    }

    @Test
    fun photoIdDraftMintCborBirthDateAndOmitsDataGroupsTest() = withIssuerEnv { keys, sor, registry, _ ->
        val factory = assertNotNull(registry.byId["photo_id"])
        assertEquals(PhotoID.PHOTO_ID_DOCTYPE, factory.docTypeOrVct)
        assertEquals("photo_id", factory.scope)
        assertEquals("card-photoid.jpg", factory.logoAsset)

        val now = Clock.System.now()
        val signingKey = keys.getDsSigningKey()
        val deviceKey = Crypto.createEcPrivateKey(EcCurve.P256).publicKey

        // Randomizer produces UTO-########.
        val rand = CredentialFieldRandomizer.randomize(
            kind = CredentialFieldRandomizer.KIND_PHOTO_ID_DOCUMENT_NUMBER,
            now = now,
            random = Random(42),
        )
        assertTrue(Regex("^UTO-\\d{8}$").matches(rand.value.orEmpty()), "Unexpected photo_id document number: ${rand.value}")

        val erika = assertNotNull(sor.getIdentity("erika_mustermann"))
        val baseDraft = factory.buildDraft(erika, sor, now, Random(7))
        assertEquals(
            listOf(PhotoID.ISO_23220_2_NAMESPACE, PhotoID.PHOTO_ID_NAMESPACE),
            baseDraft.groups.map { it.id },
        )
        assertFalse(baseDraft.groups.any { it.id == PhotoID.DATAGROUPS_NAMESPACE })

        val isoFields = baseDraft.groups.first { it.id == PhotoID.ISO_23220_2_NAMESPACE }.fields.associateBy { it.id }
        assertEquals("Republic of Utopia", isoFields.getValue("issuing_authority").value)
        assertEquals("ZZ", isoFields.getValue("issuing_country").value)
        assertTrue(isoFields.getValue("issuing_country").options!!.any { it.value == "ZZ" })
        assertTrue(Regex("^UTO-\\d{8}$").matches(isoFields.getValue("document_number").value.orEmpty()))

        // Editing birth_date recomputes all 13 age_over_NN thresholds plus age_in_years & age_birth_year.
        val teenDob = "2010-06-15"
        val teenDraft = baseDraft.copy(
            groups = baseDraft.groups.map { g ->
                if (g.id == PhotoID.ISO_23220_2_NAMESPACE) {
                    g.copy(fields = g.fields.map { f ->
                        if (f.id == "birth_date") f.copy(value = teenDob) else f
                    })
                } else {
                    g
                }
            }
        )
        val teenResolved = validateAndResolveDraft(teenDraft, teenDraft, sor, now, factory::recomputeDerivedAge)
        val teenIso = teenResolved.base.groups.first { it.id == PhotoID.ISO_23220_2_NAMESPACE }.fields.associateBy { it.id }
        assertEquals("2010", teenIso.getValue("age_birth_year").value)
        assertEquals("true", teenIso.getValue("age_over_13").value)
        assertEquals("false", teenIso.getValue("age_over_18").value)
        assertEquals("false", teenIso.getValue("age_over_67").value)

        // Mint for both Erika Mustermann and Maya Chen (who uses country/nationality = "ZZ").
        for ((identityId, expectedDob) in listOf("erika_mustermann" to erika.profile.birthDate, "maya_chen" to "2011-05-15")) {
            val identity = assertNotNull(sor.getIdentity(identityId))
            val draft = factory.buildDraft(identity, sor, now, Random(9))
            val resolved = validateAndResolveDraft(draft, draft, sor, now, factory::recomputeDerivedAge)
            val minted = factory.mint(resolved, signingKey, "https://tools.multipaz.org/issuer", deviceKey, now)

            val issuerSigned = Cbor.decode(minted.credential.fromBase64Url()) as CborMap
            val nsMap = issuerSigned["nameSpaces"] as CborMap
            assertTrue(nsMap.hasKey(PhotoID.ISO_23220_2_NAMESPACE))
            assertTrue(nsMap.hasKey(PhotoID.PHOTO_ID_NAMESPACE))
            assertFalse(nsMap.hasKey(PhotoID.DATAGROUPS_NAMESPACE), "ICAO datagroups namespace must be omitted")

            val isoItems = nsMap[PhotoID.ISO_23220_2_NAMESPACE].asArray
                .map { it.asTaggedEncodedCbor as CborMap }
                .associate { it["elementIdentifier"].asTstr to it["elementValue"] }
            val birthDateValue = isoItems.getValue("birth_date")
            assertTrue(birthDateValue is CborMap, "ISO 23220-2 birth_date must be encoded as CBOR map")
            val innerDate = birthDateValue["birth_date"]
            assertTrue(innerDate is Tagged && innerDate.tagNumber == Tagged.FULL_DATE_STRING)
            assertEquals(expectedDob, innerDate.asTagged.asTstr)
            assertEquals("Republic of Utopia", isoItems.getValue("issuing_authority").asTstr)
            assertEquals("ZZ", isoItems.getValue("issuing_country").asTstr)

            val photoIdItems = nsMap[PhotoID.PHOTO_ID_NAMESPACE].asArray
                .map { it.asTaggedEncodedCbor as CborMap }
                .associate { it["elementIdentifier"].asTstr to it["elementValue"] }
            assertTrue(photoIdItems.containsKey("person_id"))
            assertTrue(photoIdItems.containsKey("administrative_number"))
        }
    }

    private fun decodeMsoFromMinted(mintedBase64Url: String): MobileSecurityObject {
        val issuerSigned = Cbor.decode(mintedBase64Url.fromBase64Url()) as CborMap
        val issuerAuth = CoseSign1.fromDataItem(issuerSigned["issuerAuth"])
        val taggedMso = Cbor.decode(issuerAuth.payload!!)
        val msoDataItem = taggedMso.asTaggedEncodedCbor
        val validation = MobileSecurityObject.validate(msoDataItem)
        assertTrue(validation.errors.isEmpty(), "MSO validation failed: ${validation.errors}")
        return MobileSecurityObject.fromDataItem(msoDataItem)
    }

    @Test
    fun keyAuthorizationsDefaultsMintingAndValidationTest() = withIssuerEnv { keys, sor, registry, service ->
        val now = Clock.System.now()
        val signingKey = keys.getDsSigningKey()
        val deviceKey = Crypto.createEcPrivateKey(EcCurve.P256).publicKey
        val erika = assertNotNull(sor.getIdentity("erika_mustermann"))

        val expectedTxNamespaces = listOf(
            ISO_18013_TRANSACTION_DATA_NAMESPACE,
            PaymentTransaction.openId4VpMdocResponseNamespace,
            PingTransaction.openId4VpMdocResponseNamespace,
            TextAcceptanceTransaction.openId4VpMdocResponseNamespace,
        )
        val portraitEqMdocs = setOf("mDL", "photo_id", "pid_mdoc", "loyalty")
        val nonPortraitKeyBoundMdocs = setOf("mDoc-AgeVerification", "payment_sca_mdoc")
        val unsupportedConfigs = setOf("utopia_movie_ticket_mdoc", "pid_sd_jwt", "utopia_movie_ticket_sd_jwt", "payment_sca_sd_jwt")

        // Verify /api/issuer/info exposes the known non-delegating mdoc transactions.
        val info = service.getIssuerInfo()
        assertEquals(
            setOf(
                PaymentTransaction.identifier,
                PingTransaction.identifier,
                TextAcceptanceTransaction.identifier,
            ),
            info.knownMdocTransactions.map { it.identifier }.toSet(),
        )

        // Verify defaults and minted MSOs for all 10 credential configurations.
        for (factory in registry.factories) {
            val identity = if (factory.requiresIdentity) erika else null
            val draft = factory.buildDraft(identity, sor, now, Random(11))
            val resolved = validateAndResolveDraft(draft, draft, sor, now, factory::recomputeDerivedAge)
            when (factory.configurationId) {
                in portraitEqMdocs -> {
                    assertTrue(draft.supportsKeyAuthorizations, "${factory.configurationId} must support keyAuthorizations")
                    assertTrue(draft.supportsPortraitEquivalence, "${factory.configurationId} must declare portrait equivalence")
                    val auth = assertNotNull(draft.keyAuthorizations)
                    assertEquals(expectedTxNamespaces.toSet(), auth.namespaces.toSet())
                    assertEquals(
                        mapOf(ISO_23220_5_CHV_1_NAMESPACE to listOf(ISO_23220_5_CHV_1_DATA_ELEMENT)),
                        auth.dataElements,
                    )
                    val minted = factory.mint(resolved, signingKey, "https://tools.multipaz.org/issuer", deviceKey, now)
                    val mso = decodeMsoFromMinted(minted.credential)
                    assertEquals(expectedTxNamespaces.toSet(), mso.deviceKeyAuthorizedNamespaces.toSet())
                    assertEquals(
                        mapOf(ISO_23220_5_CHV_1_NAMESPACE to listOf(ISO_23220_5_CHV_1_DATA_ELEMENT)),
                        mso.deviceKeyAuthorizedDataElements,
                    )
                }
                in nonPortraitKeyBoundMdocs -> {
                    assertTrue(draft.supportsKeyAuthorizations, "${factory.configurationId} must support keyAuthorizations")
                    assertFalse(draft.supportsPortraitEquivalence, "${factory.configurationId} must not declare portrait equivalence")
                    val auth = assertNotNull(draft.keyAuthorizations)
                    assertEquals(expectedTxNamespaces.toSet(), auth.namespaces.toSet())
                    assertTrue(auth.dataElements.isEmpty())
                    val minted = factory.mint(resolved, signingKey, "https://tools.multipaz.org/issuer", deviceKey, now)
                    val mso = decodeMsoFromMinted(minted.credential)
                    assertEquals(expectedTxNamespaces.toSet(), mso.deviceKeyAuthorizedNamespaces.toSet())
                    assertTrue(mso.deviceKeyAuthorizedDataElements.isEmpty())
                }
                in unsupportedConfigs -> {
                    assertFalse(draft.supportsKeyAuthorizations, "${factory.configurationId} must not support keyAuthorizations")
                    assertEquals(null, draft.keyAuthorizations)
                    // Reject non-empty keyAuthorizations submitted for keyless mdoc / SD-JWT VC.
                    assertFailsWith<IllegalArgumentException>("Expected rejection for ${factory.configurationId}") {
                        validateAndResolveDraft(
                            draft,
                            draft.copy(keyAuthorizations = KeyAuthorizationsDto(namespaces = listOf(ISO_18013_TRANSACTION_DATA_NAMESPACE))),
                            sor,
                            now,
                            factory::recomputeDerivedAge,
                        )
                    }
                }
                else -> error("Uncovered config ${factory.configurationId}")
            }
        }

        // Keyless movie ticket MSO must remain valid with empty keyAuthorizations.
        val movieFactory = assertNotNull(registry.byId["utopia_movie_ticket_mdoc"])
        val movieDraft = movieFactory.buildDraft(null, sor, now, Random(12))
        val movieResolved = validateAndResolveDraft(movieDraft, movieDraft, sor, now, movieFactory::recomputeDerivedAge)
        val movieMso = decodeMsoFromMinted(
            movieFactory.mint(movieResolved, signingKey, "https://tools.multipaz.org/issuer", null, now).credential
        )
        assertTrue(movieMso.deviceKeyAuthorizedNamespaces.isEmpty())
        assertTrue(movieMso.deviceKeyAuthorizedDataElements.isEmpty())

        // Explicit empty clear omits keyAuthorizations from MSO (even when factory defaults are non-empty).
        val mdlFactory = assertNotNull(registry.byId["mDL"])
        val mdlBase = mdlFactory.buildDraft(erika, sor, now, Random(13))
        val clearedResolved = validateAndResolveDraft(
            mdlBase,
            mdlBase.copy(keyAuthorizations = KeyAuthorizationsDto(emptyList(), emptyMap())),
            sor,
            now,
            mdlFactory::recomputeDerivedAge,
        )
        val clearedMso = decodeMsoFromMinted(
            mdlFactory.mint(clearedResolved, signingKey, "https://tools.multipaz.org/issuer", deviceKey, now).credential
        )
        assertTrue(clearedMso.deviceKeyAuthorizedNamespaces.isEmpty())
        assertTrue(clearedMso.deviceKeyAuthorizedDataElements.isEmpty())

        // Omitted (null) keyAuthorizations inherits factory default.
        val inheritedResolved = validateAndResolveDraft(
            mdlBase,
            mdlBase.copy(keyAuthorizations = null),
            sor,
            now,
            mdlFactory::recomputeDerivedAge,
        )
        assertEquals(expectedTxNamespaces.toSet(), inheritedResolved.keyAuthorizations.namespaces.toSet())
        assertEquals(
            mapOf(ISO_23220_5_CHV_1_NAMESPACE to listOf(ISO_23220_5_CHV_1_DATA_ELEMENT)),
            inheritedResolved.keyAuthorizations.dataElements,
        )

        // Negative validation cases.
        val invalidDtos = listOf(
            // Overlap between namespaces and dataElements (ISO 18013-5 §9.1.2.4)
            KeyAuthorizationsDto(
                namespaces = listOf(ISO_18013_TRANSACTION_DATA_NAMESPACE),
                dataElements = mapOf(ISO_18013_TRANSACTION_DATA_NAMESPACE to listOf(PingTransaction.identifier)),
            ),
            // Empty element list for a namespace key
            KeyAuthorizationsDto(dataElements = mapOf("org.example.ns" to emptyList())),
            // Blank namespace
            KeyAuthorizationsDto(namespaces = listOf("   ")),
            // Blank element identifier
            KeyAuthorizationsDto(dataElements = mapOf("org.example.ns" to listOf(""))),
            // Control character in namespace
            KeyAuthorizationsDto(namespaces = listOf("org.example.\nns")),
            // Control character in element identifier
            KeyAuthorizationsDto(dataElements = mapOf("org.example.ns" to listOf("elem\u0000id"))),
            // Overlong identifier
            KeyAuthorizationsDto(namespaces = listOf("a".repeat(MAX_KEY_AUTH_IDENTIFIER_LENGTH + 1))),
            // Duplicate namespace key after trimming in dataElements
            KeyAuthorizationsDto(dataElements = mapOf("org.example.ns" to listOf("a"), " org.example.ns " to listOf("b"))),
            // Too many namespaces
            KeyAuthorizationsDto(namespaces = (1..(MAX_KEY_AUTH_NAMESPACES + 1)).map { "org.example.ns$it" }),
            // Too many elements per namespace
            KeyAuthorizationsDto(
                dataElements = mapOf("org.example.ns" to (1..(MAX_KEY_AUTH_ELEMENTS_PER_NS + 1)).map { "e$it" })
            ),
            // Too many total elements across namespaces
            KeyAuthorizationsDto(
                dataElements = (1..5).associate { nsIdx ->
                    "org.example.ns$nsIdx" to (1..52).map { "e$it" }
                }
            ),
        )
        for ((idx, invalid) in invalidDtos.withIndex()) {
            assertFailsWith<IllegalArgumentException>("Expected rejection for invalidDto[$idx]: $invalid") {
                validateAndResolveDraft(
                    mdlBase,
                    mdlBase.copy(keyAuthorizations = invalid),
                    sor,
                    now,
                    mdlFactory::recomputeDerivedAge,
                )
            }
        }
    }

    @Test
    fun proofPolicyCodecDefaultsTogglingAndScopedMetadata() = runTest {
        val dir = Files.createTempDirectory("multipaz-proof-policy-test")
        try {
            val storage = openIssuerDatabase(dir.resolve("issuer.db").toString())
            val keys = IssuerKeyService.create(storage, issuerBaseUrl = "https://tools.multipaz.org/issuer")
            val sor = SystemOfRecordStore.create(storage)
            val wallets = TrustedWalletStore.create(storage)
            val sessions = IssuanceSessionStore.create(storage)
            val nonces = IssuerNonceStore()
            val service = OpenId4VciService("https://tools.multipaz.org/issuer", keys, wallets, sor, sessions, nonces)
            val registry = ToolsCredentialFactoryRegistry()
            val erika = assertNotNull(sor.getIdentity("erika_mustermann"))
            val now = Clock.System.now()
            val signingKey = keys.getDsSigningKey(IacaRootProfile.P384, Algorithm.ESP256)
            val deviceKey = Crypto.createEcPrivateKey(EcCurve.P256).publicKey

            // 1. Canonical ProofPolicyCodec round-trips.
            val canonicalCases = listOf(
                "keyless" to ResolvedProofPolicy.keylessPolicy(),
                "t-jwt" to validateAndResolveProofPolicy(
                    supportsKeyless = true,
                    defaultKeyless = false,
                    submitted = ProofPolicyDto(
                        acceptJwt = true,
                        acceptAttestation = false,
                        acceptAndroidKeystoreAttestation = false,
                    ),
                ),
                "t-att_and.l-tee" to ResolvedProofPolicy.defaultKeyBound(),
                "t-and.l-sb.nogms.novb" to validateAndResolveProofPolicy(
                    supportsKeyless = true,
                    defaultKeyless = false,
                    submitted = ProofPolicyDto(
                        acceptJwt = false,
                        acceptAttestation = false,
                        acceptAndroidKeystoreAttestation = true,
                        androidKeyMintSecurityLevel = "StrongBox",
                        androidRequireGmsAttestation = false,
                        androidRequireVerifiedBootGreen = false,
                    ),
                ),
                "t-att.ks-high_mod.ua-high.a-ES256_ES384" to validateAndResolveProofPolicy(
                    supportsKeyless = true,
                    defaultKeyless = false,
                    submitted = ProofPolicyDto(
                        acceptJwt = false,
                        acceptAttestation = true,
                        acceptAndroidKeystoreAttestation = false,
                        keyAttestationKeyStorage = listOf("iso_18045_moderate", "iso_18045_high"),
                        keyAttestationUserAuthentication = listOf("iso_18045_high"),
                        proofSigningAlgorithms = listOf("ES384", "ES256"),
                    ),
                ),
            )
            for ((expectedSlug, policy) in canonicalCases) {
                assertEquals(expectedSlug, ProofPolicyCodec.encode(policy))
                assertEquals(policy, ProofPolicyCodec.decode(expectedSlug))
            }

            // Invalid / non-canonical slugs rejected.
            val badSlugs = listOf(
                "",
                "unknown",
                "t-and_att.l-tee",
                "t-jwt.l-tee",
                "t-att.nogms",
                "t-att.novb",
                "t-jwt.ks-high",
                "t-jwt.ua-high",
                "t-jwt.a-ES384_ES256",
                "t-jwt.a-BAD",
                "t-jwt.t-jwt",
                "t-jwt..a-ES256",
                "t-jwt.l-unknown",
                "t-jwt.foo",
                "a".repeat(201),
                "t-jwt/extra",
                "l-tee",
            )
            for (bad in badSlugs) {
                assertFailsWith<IllegalArgumentException>("Expected rejection for slug '$bad'") {
                    ProofPolicyCodec.decode(bad)
                }
            }

            // 2. Unified defaults across all 10 credential factories.
            assertEquals(10, registry.factories.size)
            for (factory in registry.factories) {
                val p = factory.defaultProofPolicy
                when (factory.configurationId) {
                    "utopia_movie_ticket_mdoc", "utopia_movie_ticket_sd_jwt" -> {
                        assertTrue(p.keyless, "${factory.configurationId} must default to keyless")
                        assertTrue(factory.supportsKeyless)
                    }
                    "mDL" -> {
                        assertFalse(p.keyless)
                        assertFalse(factory.supportsKeyless, "mDL must forbid keyless")
                        assertFalse(p.acceptJwt)
                        assertTrue(p.acceptAttestation)
                        assertTrue(p.acceptAndroidKeystoreAttestation)
                        assertEquals(ALLOWED_PROOF_SIGNING_ALGORITHMS, p.proofSigningAlgorithms)
                    }
                    else -> {
                        assertFalse(p.keyless, "${factory.configurationId} must default to key-bound")
                        assertTrue(factory.supportsKeyless)
                        assertFalse(p.acceptJwt, "${factory.configurationId} must default acceptJwt=false")
                        assertTrue(p.acceptAttestation, "${factory.configurationId} must default acceptAttestation=true")
                        assertTrue(
                            p.acceptAndroidKeystoreAttestation,
                            "${factory.configurationId} must default acceptAndroidKeystoreAttestation=true",
                        )
                        assertEquals(ALLOWED_PROOF_SIGNING_ALGORITHMS, p.proofSigningAlgorithms)
                    }
                }
            }

            // 3. mDL rejects keyless.
            val mdlFactory = assertNotNull(registry.byId["mDL"])
            val mdlDraft = mdlFactory.buildDraft(erika, sor, now, Random(1))
            assertFailsWith<IllegalArgumentException> {
                validateAndResolveDraft(
                    mdlDraft,
                    mdlDraft.copy(proofPolicy = ProofPolicyDto(keyless = true)),
                    sor,
                    now,
                    mdlFactory::recomputeDerivedAge,
                )
            }

            // 4. photo_id toggles key-bound -> keyless and mints with deviceKey == null & empty keyAuth.
            val photoIdFactory = assertNotNull(registry.byId["photo_id"])
            val photoIdBase = photoIdFactory.buildDraft(erika, sor, now, Random(2))
            val photoIdKeylessResolved = validateAndResolveDraft(
                photoIdBase,
                photoIdBase.copy(proofPolicy = ProofPolicyDto(keyless = true)),
                sor,
                now,
                photoIdFactory::recomputeDerivedAge,
            )
            assertTrue(photoIdKeylessResolved.proofPolicy.keyless)
            assertFalse(photoIdKeylessResolved.base.supportsKeyAuthorizations)
            assertTrue(photoIdKeylessResolved.keyAuthorizations.isEmpty)
            val photoIdMso = decodeMsoFromMinted(
                photoIdFactory.mint(photoIdKeylessResolved, signingKey, "https://tools.multipaz.org/issuer", null, now).credential
            )
            assertEquals(null, photoIdMso.deviceKey)
            assertTrue(photoIdMso.deviceKeyAuthorizedNamespaces.isEmpty())

            // 5. utopia_movie_ticket_mdoc toggles keyless -> key-bound and mints with deviceKey & default keyAuth.
            val movieMdocFactory = assertNotNull(registry.byId["utopia_movie_ticket_mdoc"])
            val movieBase = movieMdocFactory.buildDraft(null, sor, now, Random(3))
            assertTrue(movieBase.proofPolicy!!.keyless)
            val movieKeyBoundResolved = validateAndResolveDraft(
                movieBase,
                movieBase.copy(proofPolicy = ProofPolicyDto.defaultFor(keyless = false)),
                sor,
                now,
                movieMdocFactory::recomputeDerivedAge,
            )
            assertFalse(movieKeyBoundResolved.proofPolicy.keyless)
            assertTrue(movieKeyBoundResolved.base.supportsKeyAuthorizations)
            assertTrue(ISO_18013_TRANSACTION_DATA_NAMESPACE in movieKeyBoundResolved.keyAuthorizations.namespaces)
            val movieKeyBoundMso = decodeMsoFromMinted(
                movieMdocFactory.mint(movieKeyBoundResolved, signingKey, "https://tools.multipaz.org/issuer", deviceKey, now).credential
            )
            assertNotNull(movieKeyBoundMso.deviceKey)
            assertTrue(ISO_18013_TRANSACTION_DATA_NAMESPACE in movieKeyBoundMso.deviceKeyAuthorizedNamespaces)

            // 6. utopia_movie_ticket_sd_jwt toggles keyless -> key-bound and mints SD-JWT with cnf.
            val movieSdJwtFactory = assertNotNull(registry.byId["utopia_movie_ticket_sd_jwt"])
            val movieSdBase = movieSdJwtFactory.buildDraft(null, sor, now, Random(4))
            val movieSdKeyBoundResolved = validateAndResolveDraft(
                movieSdBase,
                movieSdBase.copy(proofPolicy = ProofPolicyDto.defaultFor(keyless = false)),
                sor,
                now,
                movieSdJwtFactory::recomputeDerivedAge,
            )
            val movieSdMinted = movieSdJwtFactory.mint(
                movieSdKeyBoundResolved,
                signingKey,
                "https://tools.multipaz.org/issuer",
                deviceKey,
                now,
            ).credential
            val parsedSd = SdJwt.fromCompactSerialization(movieSdMinted)
            assertNotNull(parsedSd.jwtBody["cnf"], "Key-bound SD-JWT must include cnf claim")

            // 7. Scoped metadata routes & Cache-Control behavior.
            testApplication {
                application {
                    routing {
                        configureIssuerEndpoints(service)
                    }
                }
                val keylessMetaResp = client.get("/.well-known/openid-credential-issuer/issuer/p/keyless")
                assertEquals(HttpStatusCode.OK, keylessMetaResp.status)
                val keylessMeta = Json.parseToJsonElement(keylessMetaResp.bodyAsText()).jsonObject
                assertEquals("https://tools.multipaz.org/issuer/p/keyless", keylessMeta["credential_issuer"]!!.jsonPrimitive.content)
                assertEquals("https://tools.multipaz.org/issuer/p/keyless/credential", keylessMeta["credential_endpoint"]!!.jsonPrimitive.content)
                val keylessConfigs = keylessMeta["credential_configurations_supported"]!!.jsonObject
                assertFalse("mDL" in keylessConfigs, "mDL must be omitted from keyless metadata")
                assertTrue("photo_id" in keylessConfigs)
                assertFalse("proof_types_supported" in keylessConfigs["photo_id"]!!.jsonObject)

                val attSlug = "t-att.ks-high_mod.ua-high.a-ES256_ES384"
                val attMetaResp = client.get("/issuer/p/$attSlug/.well-known/openid-credential-issuer")
                assertEquals(HttpStatusCode.OK, attMetaResp.status)
                val attMeta = Json.parseToJsonElement(attMetaResp.bodyAsText()).jsonObject
                val attProof = attMeta["credential_configurations_supported"]!!.jsonObject["mDL"]!!.jsonObject["proof_types_supported"]!!.jsonObject["attestation"]!!.jsonObject
                val reqs = attProof["key_attestations_required"]!!.jsonObject
                assertEquals(listOf("iso_18045_high", "iso_18045_moderate"), reqs["key_storage"]!!.jsonArray.map { it.jsonPrimitive.content })
                assertEquals(listOf("iso_18045_high"), reqs["user_authentication"]!!.jsonArray.map { it.jsonPrimitive.content })
                assertEquals(listOf("ES256", "ES384"), attProof["proof_signing_alg_values_supported"]!!.jsonArray.map { it.jsonPrimitive.content })

                val oauthMetaResp = client.get("/.well-known/oauth-authorization-server/issuer/p/$attSlug")
                assertEquals(HttpStatusCode.OK, oauthMetaResp.status)
                val oauthMeta = Json.parseToJsonElement(oauthMetaResp.bodyAsText()).jsonObject
                assertEquals("https://tools.multipaz.org/issuer/p/$attSlug", oauthMeta["issuer"]!!.jsonPrimitive.content)
                assertEquals("https://tools.multipaz.org/issuer/p/$attSlug/par", oauthMeta["pushed_authorization_request_endpoint"]!!.jsonPrimitive.content)
                assertEquals("https://tools.multipaz.org/issuer/p/$attSlug/token", oauthMeta["token_endpoint"]!!.jsonPrimitive.content)
                assertEquals(
                    listOf("openid_credential"),
                    oauthMeta["authorization_details_types_supported"]!!.jsonArray.map { it.jsonPrimitive.content },
                )

                val badMetaResp = client.get("/.well-known/openid-credential-issuer/issuer/p/t-jwt.a-ES384_ES256")
                assertEquals(HttpStatusCode.BadRequest, badMetaResp.status)

                val badDraftResp = client.get("/api/issuer/draft?configuration_id=mDL&identity_id=erika_mustermann&proof_profile=keyless")
                assertEquals(HttpStatusCode.BadRequest, badDraftResp.status)

                val okDraftResp = client.get("/api/issuer/draft?configuration_id=photo_id&identity_id=erika_mustermann&proof_profile=keyless")
                assertEquals(HttpStatusCode.OK, okDraftResp.status)
                val okDraft = Json.decodeFromString(CredentialClaimsDraft.serializer(), okDraftResp.bodyAsText())
                assertTrue(okDraft.proofPolicy!!.keyless)
                assertFalse(okDraft.supportsKeyAuthorizations)
            }
            keys.close()
        } finally {
            dir.toFile().deleteRecursively()
        }
    }
}
