@file:OptIn(kotlin.time.ExperimentalTime::class)

package org.multipaz.tools.server.issuer

import org.multipaz.issuer.openid4vci.IssuanceSessionStore
import org.multipaz.issuer.openid4vci.IssuerNonceStore

import io.ktor.client.request.post
import io.ktor.client.request.setBody
import io.ktor.client.statement.bodyAsText
import io.ktor.http.ContentType
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpStatusCode
import io.ktor.http.contentType
import io.ktor.server.routing.routing
import io.ktor.server.testing.testApplication
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.Json
import org.multipaz.tools.server.issuer.drawing.CardArtCanvas
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.file.Files
import java.nio.file.Path
import java.util.Base64
import java.util.zip.CRC32
import javax.imageio.ImageIO
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlin.time.Clock

class CardArtRendererTest {

    private val json = Json { ignoreUnknownKeys = true }

    private fun withStore(
        block: suspend (
            sor: SystemOfRecordStore,
            registry: ToolsCredentialFactoryRegistry,
            service: OpenId4VciService,
        ) -> Unit,
    ) = runTest {
        val dir = Files.createTempDirectory("card-art-test")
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
            block(sor, registry, service)
        } finally {
            keys.close()
            dir.toFile().deleteRecursively()
        }
    }

    private fun assertValidJpeg(bytes: ByteArray, expectedWidth: Int, expectedHeight: Int, label: String) {
        assertTrue(bytes.size in 5_000..200_000, "$label JPEG size unexpected: ${bytes.size}")
        assertEquals(0xFF, bytes[0].toInt() and 0xFF, "$label missing JPEG SOI[0]")
        assertEquals(0xD8, bytes[1].toInt() and 0xFF, "$label missing JPEG SOI[1]")
        assertEquals(0xFF, bytes[2].toInt() and 0xFF, "$label missing JPEG SOI[2]")
        val img = assertNotNull(ImageIO.read(ByteArrayInputStream(bytes)), "$label JPEG failed to decode")
        assertEquals(expectedWidth, img.width, "$label width mismatch")
        assertEquals(expectedHeight, img.height, "$label height mismatch")
    }

    @Test
    fun rendersAllElevenConfigurationsAndOptionalVisualSamples() = withStore { sor, registry, _ ->
        val now = Clock.System.now()
        val sampleDir = (System.getProperty("cardArtSampleDir") ?: System.getenv("CARD_ART_SAMPLE_DIR"))
            ?.takeIf { it.isNotBlank() }
            ?.let { Path.of(it) }
        sampleDir?.let { Files.createDirectories(it) }

        val samples = listOf(
            Triple("mDL", "erika_mustermann", "mdl_erika.jpg") to (810 to 510),
            Triple("mDL", "jay_peg_y2k", "mdl_jay_peg_jp2.jpg") to (810 to 510),
            Triple("photo_id", "erika_mustermann", "photoid_erika.jpg") to (810 to 510),
            Triple("photo_id", "jay_peg_y2k", "photoid_jay_peg_jp2.jpg") to (810 to 510),
            Triple("pid_mdoc", "dorothy_vance", "pid_mdoc_dorothy.jpg") to (810 to 510),
            Triple("pid_sd_jwt", "jay_peg_y2k", "pid_sd_jwt_jay_peg_jp2.jpg") to (810 to 510),
            Triple("mDoc-AgeVerification", "liam_oconnor", "age_ver_liam_19.jpg") to (810 to 510),
            Triple("mDoc-AgeVerification", "maya_chen", "age_ver_maya_15.jpg") to (810 to 510),
            Triple("utopia_movie_ticket_mdoc", "erika_mustermann", "movie_mdoc_erika.jpg") to (810 to 510),
            Triple("utopia_movie_ticket_sd_jwt", "erika_mustermann", "movie_sd_jwt_erika.jpg") to (810 to 510),
            Triple("loyalty", "dorothy_vance", "loyalty_dorothy.jpg") to (810 to 510),
            Triple("payment_sca_mdoc", "erika_mustermann", "payment_mdoc_erika.jpg") to (810 to 510),
            Triple("payment_sca_sd_jwt", "max_mustermann", "payment_sd_jwt_max.jpg") to (810 to 510),
        )

        val renderedConfigs = mutableSetOf<String>()
        for ((spec, dims) in samples) {
            val (configId, identityId, fileName) = spec
            val (expW, expH) = dims
            val factory = assertNotNull(registry.byId[configId])
            val identity = assertNotNull(sor.getIdentity(identityId))
            val baseDraft = factory.buildDraft(identity, sor, now)
            val resolved = validateAndResolveDraft(
                baseDraft = baseDraft,
                submittedDraft = baseDraft,
                systemOfRecordStore = sor,
                now = now,
                recomputeDerivedAge = factory::recomputeDerivedAge,
            )
            val rendered = CardArtRenderer.render(configId, resolved, identity)
            assertValidJpeg(rendered.jpegBytes, expW, expH, "$configId/$identityId")
            assertTrue(rendered.dataUrl.startsWith("data:image/jpeg;base64,"))
            assertTrue(rendered.title.isNotBlank())

            val staticAsset = CardArtRendererTest::class.java
                .getResourceAsStream("/issuer/assets/${factory.logoAsset}")!!
                .use { it.readAllBytes() }
            assertFalse(rendered.jpegBytes.contentEquals(staticAsset), "$configId should differ from static asset")

            if (configId == "mDoc-AgeVerification") {
                assertFalse(rendered.title.contains(identity.displayName, ignoreCase = true))
                assertFalse(rendered.title.contains("Liam", ignoreCase = true))
                assertFalse(rendered.title.contains("Maya", ignoreCase = true))
            }
            if (configId == "mDL" && identityId == "erika_mustermann") {
                assertEquals("Erika's Driver License", rendered.title)
            }
            if (configId == "photo_id" && identityId == "erika_mustermann") {
                assertEquals("Erika's Photo ID", rendered.title)
            }
            if (configId == "mDoc-AgeVerification" && identityId == "liam_oconnor") {
                assertTrue(rendered.title.startsWith("Age Verification (Over "))
            }
            if (configId == "mDoc-AgeVerification" && identityId == "maya_chen") {
                assertEquals("Age Verification (Over 15)", rendered.title)
            }
            if (configId == "loyalty" && identityId == "dorothy_vance") {
                val expectedMerchant = resolved.base.groups.first().fields
                    .first { it.id == "merchant_name" }.value!!
                assertTrue(
                    rendered.title.contains("Dorothy") && rendered.title.contains(expectedMerchant),
                    "Expected Dorothy and '$expectedMerchant' in title: ${rendered.title}",
                )
            }
            if (configId == "payment_sca_mdoc" && identityId == "erika_mustermann") {
                val expectedLastFour = resolved.base.groups.first().fields
                    .first { it.id == "masked_account_reference" }.value!!.takeLast(4)
                assertTrue(
                    rendered.title.contains(expectedLastFour),
                    "Expected last 4 '$expectedLastFour' in title: ${rendered.title}",
                )
            }

            sampleDir?.let { Files.write(it.resolve(fileName), rendered.jpegBytes) }
            renderedConfigs.add(configId)
        }
        assertEquals(10, renderedConfigs.size)
    }

    @Test
    fun customizationsAndJpeg2000PortraitAffectRenderedCard() = withStore { sor, registry, _ ->
        val now = Clock.System.now()
        val mdlFactory = registry.byId.getValue("mDL")
        val erika = sor.getIdentity("erika_mustermann")!!
        val jay = sor.getIdentity("jay_peg_y2k")!!

        val erikaDraft = mdlFactory.buildDraft(erika, sor, now)
        val erikaResolved = validateAndResolveDraft(erikaDraft, erikaDraft, sor, now, mdlFactory::recomputeDerivedAge)
        val erikaCard = CardArtRenderer.render("mDL", erikaResolved, erika)

        // Jay Peg Y2K (JP2 portrait) produces distinct rendered card bytes & title.
        val jayDraft = mdlFactory.buildDraft(jay, sor, now)
        val jayResolved = validateAndResolveDraft(jayDraft, jayDraft, sor, now, mdlFactory::recomputeDerivedAge)
        val jayCard = CardArtRenderer.render("mDL", jayResolved, jay)
        assertNotEquals(erikaCard.dataUrl, jayCard.dataUrl)
        assertEquals("Jay Peg's Driver License", jayCard.title)

        // Editing given_name updates both title and card pixels.
        val renamedDraft = erikaDraft.copy(
            groups = erikaDraft.groups.map { g ->
                g.copy(fields = g.fields.map { f ->
                    if (f.id == "given_name") f.copy(value = "Alexia") else f
                })
            }
        )
        val renamedResolved = validateAndResolveDraft(erikaDraft, renamedDraft, sor, now, mdlFactory::recomputeDerivedAge)
        val renamedCard = CardArtRenderer.render("mDL", renamedResolved, erika)
        assertEquals("Alexia's Driver License", renamedCard.title)
        assertNotEquals(erikaCard.dataUrl, renamedCard.dataUrl)

        // Unchecking optional signature changes the mDL card image.
        val noSigDraft = erikaDraft.copy(
            groups = erikaDraft.groups.map { g ->
                g.copy(fields = g.fields.map { f ->
                    if (f.id == "signature_usual_mark") f.copy(included = false) else f
                })
            }
        )
        val noSigResolved = validateAndResolveDraft(erikaDraft, noSigDraft, sor, now, mdlFactory::recomputeDerivedAge)
        val noSigCard = CardArtRenderer.render("mDL", noSigResolved, erika)
        assertNotEquals(erikaCard.dataUrl, noSigCard.dataUrl)

        // Unchecking optional portrait on pid_sd_jwt renders cleanly without crashing and differs from with-portrait.
        val pidSdJwtFactory = registry.byId.getValue("pid_sd_jwt")
        val pidDraft = pidSdJwtFactory.buildDraft(erika, sor, now)
        val withPic = CardArtRenderer.render(
            "pid_sd_jwt",
            validateAndResolveDraft(pidDraft, pidDraft, sor, now, pidSdJwtFactory::recomputeDerivedAge),
            erika,
        )
        val noPicDraft = pidDraft.copy(
            groups = pidDraft.groups.map { g ->
                g.copy(fields = g.fields.map { f ->
                    if (f.id == "picture") f.copy(included = false) else f
                })
            }
        )
        val withoutPic = CardArtRenderer.render(
            "pid_sd_jwt",
            validateAndResolveDraft(pidDraft, noPicDraft, sor, now, pidSdJwtFactory::recomputeDerivedAge),
            erika,
        )
        assertValidJpeg(withoutPic.jpegBytes, 810, 510, "pid_sd_jwt_no_pic")
        assertNotEquals(withPic.dataUrl, withoutPic.dataUrl)

        // PID mdoc (British racing green) and PID SD-JWT VC (myrtle green) produce distinct cards for the same holder.
        val pidMdocFactory = registry.byId.getValue("pid_mdoc")
        val pidMdocDraft = pidMdocFactory.buildDraft(erika, sor, now)
        val pidMdocCard = CardArtRenderer.render(
            "pid_mdoc",
            validateAndResolveDraft(pidMdocDraft, pidMdocDraft, sor, now, pidMdocFactory::recomputeDerivedAge),
            erika,
        )
        assertNotEquals(pidMdocCard.dataUrl, withPic.dataUrl)

        // Payment mdoc (champagne gold) and Payment SD-JWT VC (brushed copper) produce distinct cards for the same holder.
        val payMdocFactory = registry.byId.getValue("payment_sca_mdoc")
        val payMdocDraft = payMdocFactory.buildDraft(erika, sor, now)
        val payMdocCard = CardArtRenderer.render(
            "payment_sca_mdoc",
            validateAndResolveDraft(payMdocDraft, payMdocDraft, sor, now, payMdocFactory::recomputeDerivedAge),
            erika,
        )
        val paySdJwtFactory = registry.byId.getValue("payment_sca_sd_jwt")
        val paySdJwtDraft = paySdJwtFactory.buildDraft(erika, sor, now)
        val paySdJwtCard = CardArtRenderer.render(
            "payment_sca_sd_jwt",
            validateAndResolveDraft(paySdJwtDraft, paySdJwtDraft, sor, now, paySdJwtFactory::recomputeDerivedAge),
            erika,
        )
        assertValidJpeg(payMdocCard.jpegBytes, 810, 510, "pay_mdoc_distinct")
        assertValidJpeg(paySdJwtCard.jpegBytes, 810, 510, "pay_sd_jwt_distinct")
        assertNotEquals(payMdocCard.dataUrl, paySdJwtCard.dataUrl)

        // Movie mdoc (premiere plum) with/without poster and Movie SD-JWT VC (velvet crimson) produce distinct cards.
        val movieMdocFactory = registry.byId.getValue("utopia_movie_ticket_mdoc")
        val movieMdocDraft = movieMdocFactory.buildDraft(erika, sor, now)
        val movieMdocNoPoster = CardArtRenderer.render(
            "utopia_movie_ticket_mdoc",
            validateAndResolveDraft(movieMdocDraft, movieMdocDraft, sor, now, movieMdocFactory::recomputeDerivedAge),
            erika,
        )
        val samplePosterBytes = CardArtRendererTest::class.java
            .getResourceAsStream("/issuer/identities/dorothy_vance.jpg")!!
            .use { it.readAllBytes() }
        val posterB64 = Base64.getEncoder().encodeToString(samplePosterBytes)
        val movieMdocWithPosterDraft = movieMdocDraft.copy(
            groups = movieMdocDraft.groups.map { g ->
                g.copy(fields = g.fields.map { f ->
                    if (f.id == "poster") {
                        f.copy(
                            included = true,
                            imageValue = ImageFieldValueDto(
                                mediaType = "image/jpeg",
                                byteSize = samplePosterBytes.size,
                                rawBase64 = posterB64,
                            ),
                        )
                    } else f
                })
            }
        )
        val movieMdocWithPoster = CardArtRenderer.render(
            "utopia_movie_ticket_mdoc",
            validateAndResolveDraft(movieMdocDraft, movieMdocWithPosterDraft, sor, now, movieMdocFactory::recomputeDerivedAge),
            erika,
        )
        val movieSdJwtFactory = registry.byId.getValue("utopia_movie_ticket_sd_jwt")
        val movieSdJwtDraft = movieSdJwtFactory.buildDraft(erika, sor, now)
        val movieSdJwtCard = CardArtRenderer.render(
            "utopia_movie_ticket_sd_jwt",
            validateAndResolveDraft(movieSdJwtDraft, movieSdJwtDraft, sor, now, movieSdJwtFactory::recomputeDerivedAge),
            erika,
        )
        assertValidJpeg(movieMdocNoPoster.jpegBytes, 810, 510, "movie_mdoc_no_poster")
        assertValidJpeg(movieMdocWithPoster.jpegBytes, 810, 510, "movie_mdoc_with_poster")
        assertValidJpeg(movieSdJwtCard.jpegBytes, 810, 510, "movie_sd_jwt_distinct")
        assertNotEquals(movieMdocNoPoster.dataUrl, movieMdocWithPoster.dataUrl)
        assertNotEquals(movieMdocNoPoster.dataUrl, movieSdJwtCard.dataUrl)

        // Editing merchant_name updates both title and rendered Loyalty card pixels.
        val loyaltyFactory = registry.byId.getValue("loyalty")
        val loyaltyDraft = loyaltyFactory.buildDraft(erika, sor, now)
        val loyaltyCard1 = CardArtRenderer.render(
            "loyalty",
            validateAndResolveDraft(loyaltyDraft, loyaltyDraft, sor, now, loyaltyFactory::recomputeDerivedAge),
            erika,
        )
        val loyaltyRenamedDraft = loyaltyDraft.copy(
            groups = loyaltyDraft.groups.map { g ->
                g.copy(fields = g.fields.map { f ->
                    if (f.id == "merchant_name") f.copy(value = "Aurora Books") else f
                })
            }
        )
        val loyaltyCard2 = CardArtRenderer.render(
            "loyalty",
            validateAndResolveDraft(loyaltyDraft, loyaltyRenamedDraft, sor, now, loyaltyFactory::recomputeDerivedAge),
            erika,
        )
        assertEquals("Erika's Aurora Books Card", loyaltyCard2.title)
        assertNotEquals(loyaltyCard1.dataUrl, loyaltyCard2.dataUrl)
    }

    @Test
    fun resilienceAgainstControlCharsLongTextAndCorruptOrWebpImages() = withStore { sor, registry, _ ->
        val now = Clock.System.now()
        val sanitized = CardArtCanvas.sanitizeText("  Alice\u0000\n\t\rBob\u007F  " + "X".repeat(500))
        assertFalse(sanitized.any { it in '\u0000'..'\u001F' || it == '\u007F' })
        assertTrue(sanitized.length <= 120)
        assertTrue(sanitized.startsWith("Alice Bob "))

        // Corrupt image bytes and minimal WebP header must return false without throwing.
        CardArtCanvas.fromResource("/issuer/card_art/blank_mdl.jpg").use { canvas ->
            assertFalse(canvas.drawImage(byteArrayOf(), 0f, 0f, 100f, 100f))
            assertFalse(canvas.drawImage(byteArrayOf(0xFF.toByte(), 0xD8.toByte(), 0xFF.toByte(), 0x00), 0f, 0f, 100f, 100f))
            val webpHeader = "RIFF\u0010\u0000\u0000\u0000WEBPVP8 ".encodeToByteArray()
            assertFalse(canvas.drawImage(webpHeader, 0f, 0f, 100f, 100f))
            assertValidJpeg(canvas.toJpeg(), 810, 510, "resilient_canvas")
        }

        // Long strings with control characters render cleanly.
        val factory = registry.byId.getValue("utopia_movie_ticket_sd_jwt")
        val erika = sor.getIdentity("erika_mustermann")!!
        val base = factory.buildDraft(erika, sor, now)
        val extreme = base.copy(
            groups = base.groups.map { g ->
                g.copy(fields = g.fields.map { f ->
                    when (f.id) {
                        "movie" -> f.copy(value = "Line1\nLine2\u0000 " + "A".repeat(400))
                        "cinema" -> f.copy(value = "Cinema\t" + "B".repeat(300))
                        else -> f
                    }
                })
            }
        )
        val resolved = validateAndResolveDraft(base, extreme, sor, now, factory::recomputeDerivedAge)
        val rendered = CardArtRenderer.render("utopia_movie_ticket_sd_jwt", resolved, erika)
        assertValidJpeg(rendered.jpegBytes, 810, 510, "extreme_movie")
        assertFalse(rendered.title.contains('\n'))
        assertFalse(rendered.title.contains('\u0000'))
    }

    @Test
    fun previewEndpointSetsNoStoreValidatesContentTypeAndRateLimits() = withStore { _, _, service ->
        testApplication {
            application {
                routing {
                    configureIssuerEndpoints(service = service, cardArtRateLimitPerMinute = 2)
                }
            }

            // Wrong Content-Type rejected.
            val badCt = client.post("/api/issuer/card-art-preview") {
                contentType(ContentType.Text.Plain)
                setBody("{}")
            }
            assertEquals(HttpStatusCode.UnsupportedMediaType, badCt.status)

            // Unknown config rejected.
            val badCfg = client.post("/api/issuer/card-art-preview") {
                contentType(ContentType.Application.Json)
                setBody("""{"configuration_id":"no_such_config","identity_id":"erika_mustermann"}""")
            }
            assertEquals(HttpStatusCode.BadRequest, badCfg.status)

            // Valid request succeeds with Cache-Control: no-store and valid JPEG data URL.
            val okResp = client.post("/api/issuer/card-art-preview") {
                contentType(ContentType.Application.Json)
                setBody("""{"configuration_id":"mDL","identity_id":"erika_mustermann"}""")
            }
            assertEquals(HttpStatusCode.OK, okResp.status)
            assertEquals("no-store", okResp.headers[HttpHeaders.CacheControl])
            val dto = json.decodeFromString(CardArtPreviewResponseDto.serializer(), okResp.bodyAsText())
            assertEquals("Erika's Driver License", dto.title)
            assertTrue(dto.dataUrl.startsWith("data:image/jpeg;base64,"))
            val decoded = Base64.getDecoder().decode(dto.dataUrl.removePrefix("data:image/jpeg;base64,"))
            assertValidJpeg(decoded, 810, 510, "preview_endpoint")

            // 3rd request within window hits rate limit (429).
            val limited = client.post("/api/issuer/card-art-preview") {
                contentType(ContentType.Application.Json)
                setBody("""{"configuration_id":"mDL","identity_id":"erika_mustermann"}""")
            }
            assertEquals(HttpStatusCode.TooManyRequests, limited.status)
        }
    }

    @Test
    fun oversizedPngHeaderBombIsRejectedBeforePixelAllocation() = withStore { sor, registry, service ->
        // Construct a tiny valid-signature PNG declaring 20000x20000 pixels (~1.6 GB RGBA if allocated).
        val pngHeader = ByteArrayOutputStream().apply {
            // PNG signature
            write(byteArrayOf(0x89.toByte(), 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A))
            // IHDR chunk (length=13)
            val ihdr = ByteBuffer.allocate(13).apply {
                putInt(20_000) // width
                putInt(20_000) // height
                put(8.toByte()) // bit depth
                put(2.toByte()) // RGB color type
                put(0.toByte()) // compression
                put(0.toByte()) // filter
                put(0.toByte()) // interlace
            }.array()
            val ihdrType = "IHDR".toByteArray(Charsets.US_ASCII)
            val crc = CRC32().apply {
                update(ihdrType)
                update(ihdr)
            }.value
            write(ByteBuffer.allocate(4).putInt(13).array())
            write(ihdrType)
            write(ihdr)
            write(ByteBuffer.allocate(4).putInt(crc.toInt()).array())
            // Empty IEND chunk
            val iendType = "IEND".toByteArray(Charsets.US_ASCII)
            val iendCrc = CRC32().apply { update(iendType) }.value
            write(byteArrayOf(0, 0, 0, 0))
            write(iendType)
            write(ByteBuffer.allocate(4).putInt(iendCrc.toInt()).array())
        }.toByteArray()

        // 1. Direct canvas draw must cleanly return false without throwing or OOM.
        CardArtCanvas.fromResource("/issuer/card_art/blank_mdl.jpg").use { canvas ->
            assertFalse(canvas.drawImage(pngHeader, 0f, 0f, 250f, 312f))
            assertValidJpeg(canvas.toJpeg(), 810, 510, "after_bomb_rejected")
        }

        // 2. End-to-end via POST /api/issuer/card-art-preview must return 200 without OOM
        //    (ignoring the oversized uploaded portrait while rendering the card cleanly).
        val factory = registry.byId.getValue("mDL")
        val erika = sor.getIdentity("erika_mustermann")!!
        val baseDraft = factory.buildDraft(erika, sor, Clock.System.now())
        val bombB64 = Base64.getEncoder().encodeToString(pngHeader)
        val bombDraft = baseDraft.copy(
            groups = baseDraft.groups.map { g ->
                g.copy(fields = g.fields.map { f ->
                    if (f.id == "portrait") {
                        f.copy(
                            imageValue = ImageFieldValueDto(
                                mediaType = "image/png",
                                byteSize = pngHeader.size,
                                rawBase64 = bombB64,
                            )
                        )
                    } else f
                })
            }
        )
        testApplication {
            application {
                routing { configureIssuerEndpoints(service = service) }
            }
            val resp = client.post("/api/issuer/card-art-preview") {
                contentType(ContentType.Application.Json)
                setBody(
                    json.encodeToString(
                        CardArtPreviewRequestDto.serializer(),
                        CardArtPreviewRequestDto(
                            configurationId = "mDL",
                            identityId = "erika_mustermann",
                            draft = bombDraft,
                        ),
                    )
                )
            }
            assertEquals(HttpStatusCode.OK, resp.status)
            assertEquals("no-store", resp.headers[HttpHeaders.CacheControl])
            val dto = json.decodeFromString(CardArtPreviewResponseDto.serializer(), resp.bodyAsText())
            val decoded = Base64.getDecoder().decode(dto.dataUrl.removePrefix("data:image/jpeg;base64,"))
            assertValidJpeg(decoded, 810, 510, "preview_after_bomb")
        }
    }
}
