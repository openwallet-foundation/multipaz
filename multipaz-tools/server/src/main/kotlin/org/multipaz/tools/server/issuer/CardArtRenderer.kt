package org.multipaz.tools.server.issuer

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.multipaz.documenttype.knowntypes.DrivingLicense
import org.multipaz.documenttype.knowntypes.EUPersonalID
import org.multipaz.documenttype.knowntypes.PhotoID
import org.multipaz.tools.server.issuer.drawing.Blur
import org.multipaz.tools.server.issuer.drawing.CardArtCanvas
import org.multipaz.tools.server.issuer.drawing.Fill
import org.multipaz.tools.server.issuer.drawing.LinearGradientFill
import org.multipaz.tools.server.issuer.drawing.TextAlign
import org.multipaz.utopia.knowntypes.Loyalty
import org.multipaz.utopia.knowntypes.UtopiaMovieTicket
import java.util.Base64

/**
 * Rendered personalized display metadata and JPEG card art for a single issued credential.
 */
data class RenderedCardDisplay(
    val title: String,
    val jpegBytes: ByteArray,
    val dataUrl: String,
    val pngBytes: ByteArray? = null,
)

/**
 * Renders personalized card artwork for all 10 OpenID4VCI credential configurations directly from
 * the validated [ResolvedCredentialDraft] so every customization (text, dates, thresholds, portrait,
 * signature, or unchecked optional claims) is accurately reflected on the card.
 */
object CardArtRenderer {

    private const val BLANK_MDL = "/issuer/card_art/blank_mdl.jpg"
    private const val BLANK_PHOTO_ID = "/issuer/card_art/blank_photoid.jpg"
    private const val BLANK_PID = "/issuer/card_art/blank_pid.jpg"
    private const val BLANK_PID_SD_JWT = "/issuer/card_art/blank_pid_sd_jwt.jpg"
    private const val BLANK_AGE_VERIFICATION = "/issuer/card_art/blank_age_verification.jpg"
    private const val BLANK_MOVIE_MDOC = "/issuer/card_art/blank_movie_mdoc.jpg"
    private const val BLANK_MOVIE_SD_JWT = "/issuer/card_art/blank_movie_sd_jwt.jpg"
    private const val BLANK_LOYALTY = "/issuer/card_art/blank_loyalty.jpg"
    private const val BLANK_PAYMENT_MDOC = "/issuer/card_art/blank_payment_mdoc.jpg"
    private const val BLANK_PAYMENT_SD_JWT = "/issuer/card_art/blank_payment_sd_jwt.jpg"

    private const val UNIFIED_HEADLINE_X = 405f
    private const val UNIFIED_HEADLINE_Y = 91f
    private const val UNIFIED_HEADLINE_FONT_SIZE = 76f
    private const val UNIFIED_HEADLINE_MAX_WIDTH = 740f
    private const val UNIFIED_HEADLINE_STROKE_WIDTH = 2.4f
    private const val UNIFIED_HEADLINE_BLUR_RADIUS = 4.8f

    /**
     * Renders the credential card image on [Dispatchers.Default].
     */
    suspend fun render(
        configurationId: String,
        resolvedDraft: ResolvedCredentialDraft,
        identity: IdentityRecord? = null,
        includePng: Boolean = false,
    ): RenderedCardDisplay = withContext(Dispatchers.Default) {
        when (configurationId) {
            "mDL" -> renderMdl(resolvedDraft, includePng)
            "photo_id" -> renderPhotoId(resolvedDraft, includePng)
            "pid_mdoc" -> renderPid(
                resolvedDraft = resolvedDraft,
                portraitGroupId = EUPersonalID.EUPID_NAMESPACE,
                portraitFieldId = "portrait",
                isSdJwt = false,
                includePng = includePng,
            )
            "pid_sd_jwt" -> renderPid(
                resolvedDraft = resolvedDraft,
                portraitGroupId = "claims",
                portraitFieldId = "picture",
                isSdJwt = true,
                includePng = includePng,
            )
            "mDoc-AgeVerification" -> renderAgeVerification(resolvedDraft, includePng)
            "utopia_movie_ticket_mdoc" -> renderMovieTicket(resolvedDraft, includePoster = true, includePng = includePng)
            "utopia_movie_ticket_sd_jwt" -> renderMovieTicket(resolvedDraft, includePoster = false, includePng = includePng)
            "loyalty" -> renderLoyalty(resolvedDraft, includePng)
            "payment_sca_mdoc" -> renderPayment(resolvedDraft, identity, isSdJwt = false, includePng = includePng)
            "payment_sca_sd_jwt" -> renderPayment(resolvedDraft, identity, isSdJwt = true, includePng = includePng)
            else -> throw IllegalArgumentException("Unsupported credential configuration '$configurationId'")
        }
    }

    private fun renderMdl(resolvedDraft: ResolvedCredentialDraft, includePng: Boolean): RenderedCardDisplay {
        val given = fieldStr(resolvedDraft, "given_name")
        val family = fieldStr(resolvedDraft, "family_name")
        val portrait = fieldImageBytes(resolvedDraft, DrivingLicense.MDL_NAMESPACE, "portrait")
        val signature = fieldImageBytes(resolvedDraft, DrivingLicense.MDL_NAMESPACE, "signature_usual_mark")

        val title = sanitizeTitle(
            if (!given.isNullOrBlank()) "$given's Driver License" else "Driver License"
        )

        return renderUnifiedIdentityCard(
            blankResource = BLANK_MDL,
            headline = "DRIVER LICENSE",
            titleGradient = listOf(0xFFFDA4AFU, 0xFFFFF1F2U, 0xFFFECDD3U, 0xFFFDA4AFU),
            shadowArgb = 0xB83A0A1AU,
            portraitBorderArgb = 0xE6FFF1F2U,
            title = title,
            given = given,
            family = family,
            portrait = portrait,
            signature = signature,
            includePng = includePng,
        )
    }

    private fun renderPhotoId(resolvedDraft: ResolvedCredentialDraft, includePng: Boolean): RenderedCardDisplay {
        val given = fieldStr(resolvedDraft, "given_name")
        val family = fieldStr(resolvedDraft, "family_name")
        val portrait = fieldImageBytes(resolvedDraft, PhotoID.ISO_23220_2_NAMESPACE, "portrait")

        val title = sanitizeTitle(
            if (!given.isNullOrBlank()) "$given's Photo ID" else "Photo ID"
        )

        return renderUnifiedIdentityCard(
            blankResource = BLANK_PHOTO_ID,
            headline = "ID CARD",
            titleGradient = listOf(0xFF7DD3FCU, 0xFFF0F9FFU, 0xFFBAE6FDU, 0xFFC7D2FEU),
            shadowArgb = 0xB80A1E42U,
            portraitBorderArgb = 0xE6F0F9FFU,
            title = title,
            given = given,
            family = family,
            portrait = portrait,
            includePng = includePng,
        )
    }

    private fun renderPid(
        resolvedDraft: ResolvedCredentialDraft,
        portraitGroupId: String,
        portraitFieldId: String,
        isSdJwt: Boolean,
        includePng: Boolean,
    ): RenderedCardDisplay {
        val given = fieldStr(resolvedDraft, "given_name")
        val family = fieldStr(resolvedDraft, "family_name")
        val portrait = fieldImageBytes(resolvedDraft, portraitGroupId, portraitFieldId)

        val title = sanitizeTitle(
            if (!given.isNullOrBlank()) "$given's Personal ID" else "Personal ID"
        )

        return if (isSdJwt) {
            renderUnifiedIdentityCard(
                blankResource = BLANK_PID_SD_JWT,
                headline = "PERSONAL ID",
                titleGradient = listOf(0xFF5EEAD4U, 0xFFF0FDFAU, 0xFF99F6E4U, 0xFFCCFBF1U),
                shadowArgb = 0xB8082826U,
                portraitBorderArgb = 0xE6F0FDFAU,
                title = title,
                given = given,
                family = family,
                portrait = portrait,
                includePng = includePng,
            )
        } else {
            renderUnifiedIdentityCard(
                blankResource = BLANK_PID,
                headline = "PERSONAL ID",
                titleGradient = listOf(0xFF6EE7B7U, 0xFFF0FDF4U, 0xFF86EFACU, 0xFFBBF7D0U),
                shadowArgb = 0xB8082616U,
                portraitBorderArgb = 0xE6F0FDF4U,
                title = title,
                given = given,
                family = family,
                portrait = portrait,
                includePng = includePng,
            )
        }
    }

    private fun renderUnifiedIdentityCard(
        blankResource: String,
        headline: String,
        titleGradient: List<UInt>,
        shadowArgb: UInt,
        portraitBorderArgb: UInt,
        title: String,
        given: String?,
        family: String?,
        portrait: ByteArray?,
        signature: ByteArray? = null,
        includePng: Boolean = false,
    ): RenderedCardDisplay {
        CardArtCanvas.fromResource(blankResource).use { canvas ->
            canvas.drawText(
                text = headline,
                x = UNIFIED_HEADLINE_X,
                y = UNIFIED_HEADLINE_Y,
                fontSize = UNIFIED_HEADLINE_FONT_SIZE,
                maxWidth = UNIFIED_HEADLINE_MAX_WIDTH,
                fontNames = CardArtCanvas.DEFAULT_SEMIBOLD_FONTS,
                effects = listOf(
                    Blur(argb = shadowArgb, radius = UNIFIED_HEADLINE_BLUR_RADIUS),
                    LinearGradientFill(
                        fractions = floatArrayOf(0f, 0.33f, 0.68f, 1f),
                        argbs = titleGradient,
                        strokeWidth = UNIFIED_HEADLINE_STROKE_WIDTH,
                    ),
                ),
                uppercase = true,
                align = TextAlign.CENTER,
                bold = true,
            )

            var hasDrawnPortrait = false
            if (portrait != null) {
                hasDrawnPortrait = canvas.drawImage(
                    bytes = portrait,
                    x = 52f,
                    y = 266f,
                    width = 160f,
                    height = 196f,
                    fill = true,
                    cornerRadius = 12f,
                    verticalFocus = 0.15f,
                    borderArgb = portraitBorderArgb,
                    borderWidth = 2.5f,
                    shadowAlpha = 115,
                )
            }

            val textX = if (hasDrawnPortrait) 240f else 56f
            val maxW = if (hasDrawnPortrait) 275f else 440f
            val nameEffects = listOf(
                Blur(argb = shadowArgb, radius = 3.0f),
                Fill(argb = 0xFFFFFFFFU),
            )
            if (signature != null) {
                if (!given.isNullOrBlank() && !family.isNullOrBlank()) {
                    canvas.drawText(
                        text = given,
                        x = textX,
                        y = 330f,
                        fontSize = 36f,
                        maxWidth = maxW,
                        fontNames = CardArtCanvas.DEFAULT_SEMIBOLD_FONTS,
                        effects = nameEffects,
                    )
                    canvas.drawText(
                        text = family,
                        x = textX,
                        y = 374f,
                        fontSize = 36f,
                        maxWidth = maxW,
                        fontNames = CardArtCanvas.DEFAULT_SEMIBOLD_FONTS,
                        effects = nameEffects,
                    )
                } else if (!given.isNullOrBlank() || !family.isNullOrBlank()) {
                    canvas.drawText(
                        text = (given?.takeIf { it.isNotBlank() } ?: family).orEmpty(),
                        x = textX,
                        y = 356f,
                        fontSize = 36f,
                        maxWidth = maxW,
                        fontNames = CardArtCanvas.DEFAULT_SEMIBOLD_FONTS,
                        effects = nameEffects,
                    )
                }
                canvas.drawRect(
                    x = textX,
                    y = 398f,
                    width = 216f,
                    height = 64f,
                    cornerRadius = 8f,
                    fillArgb = 0xE6FFFFFFU,
                    strokeArgb = portraitBorderArgb,
                    strokeWidth = 1.5f,
                )
                canvas.drawImage(
                    bytes = signature,
                    x = textX + 8f,
                    y = 404f,
                    width = 200f,
                    height = 52f,
                    fill = false,
                    cornerRadius = 4f,
                    verticalFocus = 0.5f,
                )
            } else {
                if (!given.isNullOrBlank() && !family.isNullOrBlank()) {
                    canvas.drawText(
                        text = given,
                        x = textX,
                        y = 406f,
                        fontSize = 36f,
                        maxWidth = maxW,
                        fontNames = CardArtCanvas.DEFAULT_SEMIBOLD_FONTS,
                        effects = nameEffects,
                    )
                    canvas.drawText(
                        text = family,
                        x = textX,
                        y = 450f,
                        fontSize = 36f,
                        maxWidth = maxW,
                        fontNames = CardArtCanvas.DEFAULT_SEMIBOLD_FONTS,
                        effects = nameEffects,
                    )
                } else if (!given.isNullOrBlank() || !family.isNullOrBlank()) {
                    canvas.drawText(
                        text = (given?.takeIf { it.isNotBlank() } ?: family).orEmpty(),
                        x = textX,
                        y = 428f,
                        fontSize = 36f,
                        maxWidth = maxW,
                        fontNames = CardArtCanvas.DEFAULT_SEMIBOLD_FONTS,
                        effects = nameEffects,
                    )
                }
            }

            return canvas.toRenderedDisplay(title, includePng)
        }
    }

    private fun renderAgeVerification(resolvedDraft: ResolvedCredentialDraft, includePng: Boolean): RenderedCardDisplay {
        // Privacy-preserving credential: never draw name or portrait.
        var maxTrueAge: Int? = null
        val ageFlags = mutableMapOf<Int, Boolean>()
        for (group in resolvedDraft.base.groups) {
            for (field in group.fields) {
                if (!field.included) continue
                val ageStr = field.id.removePrefix("age_over_")
                if (ageStr != field.id) {
                    val age = ageStr.toIntOrNull() ?: continue
                    val value = field.value?.trim()?.lowercase() == "true"
                    ageFlags[age] = value
                    if (value && (maxTrueAge == null || age > maxTrueAge)) {
                        maxTrueAge = age
                    }
                }
            }
        }

        val title = sanitizeTitle(
            if (maxTrueAge != null) "Age Verification (Over $maxTrueAge)" else "Age Verification (Under 13)"
        )
        val primaryText = if (maxTrueAge != null) "VERIFIED $maxTrueAge+" else "UNDER 13"
        val secondaryText = listOf(18, 21, 65)
            .mapNotNull { threshold ->
                ageFlags[threshold]?.let { flag ->
                    "$threshold+ ${if (flag) "Yes" else "No"}"
                }
            }
            .joinToString("  \u00B7  ")

        CardArtCanvas.fromResource(BLANK_AGE_VERIFICATION).use { canvas ->
            canvas.drawText(
                text = "AGE VERIFICATION",
                x = UNIFIED_HEADLINE_X,
                y = UNIFIED_HEADLINE_Y,
                fontSize = UNIFIED_HEADLINE_FONT_SIZE,
                maxWidth = UNIFIED_HEADLINE_MAX_WIDTH,
                fontNames = CardArtCanvas.DEFAULT_SEMIBOLD_FONTS,
                effects = listOf(
                    Blur(argb = 0xB81B2430U, radius = UNIFIED_HEADLINE_BLUR_RADIUS),
                    LinearGradientFill(
                        fractions = floatArrayOf(0f, 0.33f, 0.68f, 1f),
                        argbs = listOf(0xFFCBD5E1U, 0xFFFFFFFFU, 0xFFE2E8F0U, 0xFFC2D1E3U),
                        strokeWidth = UNIFIED_HEADLINE_STROKE_WIDTH,
                    ),
                ),
                uppercase = true,
                align = TextAlign.CENTER,
                bold = true,
            )
            canvas.drawRect(
                x = 52f,
                y = 316f,
                width = 436f,
                height = 146f,
                cornerRadius = 14f,
                fillArgb = 0x8A2B3646U,
                strokeArgb = 0xCCE2E8F0U,
                strokeWidth = 2f,
            )
            canvas.drawText(
                text = primaryText,
                x = 270f,
                y = 384f,
                fontSize = 40f,
                maxWidth = 404f,
                fontNames = CardArtCanvas.DEFAULT_SEMIBOLD_FONTS,
                effects = listOf(
                    Blur(argb = 0xB81B2430U, radius = 2.8f),
                    Fill(argb = 0xFFFFFFFFU),
                ),
                align = TextAlign.CENTER,
                bold = true,
            )
            if (secondaryText.isNotEmpty()) {
                canvas.drawText(
                    text = secondaryText,
                    x = 270f,
                    y = 430f,
                    fontSize = 21f,
                    maxWidth = 404f,
                    fontNames = CardArtCanvas.DEFAULT_REGULAR_FONTS,
                    effects = listOf(Fill(argb = 0xFFE2E8F0U)),
                    align = TextAlign.CENTER,
                )
            }
            return canvas.toRenderedDisplay(title, includePng)
        }
    }

    private fun renderMovieTicket(
        resolvedDraft: ResolvedCredentialDraft,
        includePoster: Boolean,
        includePng: Boolean,
    ): RenderedCardDisplay {
        val movie = fieldStr(resolvedDraft, "movie")
        val cinema = fieldStr(resolvedDraft, "cinema")
        val showDateTime = fieldStr(resolvedDraft, "show_date_time")?.replace("T", " \u00B7 ")
        val rating = fieldStr(resolvedDraft, "movie_rating")
        val theater = fieldStr(resolvedDraft, "theater_id")
        val seat = fieldStr(resolvedDraft, "seat_id")
        val ticketId = fieldStr(resolvedDraft, "ticket_id")
        val parking = fieldBool(resolvedDraft, "parking_option") == true
        val poster = if (includePoster) {
            fieldImageBytes(resolvedDraft, UtopiaMovieTicket.MOVIE_TICKET_NAMESPACE, "poster")
        } else null

        val title = sanitizeTitle(
            when {
                !movie.isNullOrBlank() && !seat.isNullOrBlank() -> "$movie ($seat)"
                !movie.isNullOrBlank() -> "$movie Ticket"
                else -> "Movie Ticket"
            }
        )

        val blankResource = if (includePoster) BLANK_MOVIE_MDOC else BLANK_MOVIE_SD_JWT
        val titleGradient = if (includePoster) {
            listOf(0xFFFDE68AU, 0xFFFFFBEBU, 0xFFFEF08AU, 0xFFFFF7EDU)
        } else {
            listOf(0xFFFDE68AU, 0xFFFFFBEBU, 0xFFFEF08AU, 0xFFFDE68AU)
        }
        val shadowArgb = if (includePoster) 0xB82A0E42U else 0xB8450A0EU
        val stubFillArgb = if (includePoster) 0x8A28143DU else 0x8A4A1016U

        CardArtCanvas.fromResource(blankResource).use { canvas ->
            canvas.drawText(
                text = "MOVIE TICKET",
                x = UNIFIED_HEADLINE_X,
                y = UNIFIED_HEADLINE_Y,
                fontSize = UNIFIED_HEADLINE_FONT_SIZE,
                maxWidth = UNIFIED_HEADLINE_MAX_WIDTH,
                fontNames = CardArtCanvas.DEFAULT_SEMIBOLD_FONTS,
                effects = listOf(
                    Blur(argb = shadowArgb, radius = UNIFIED_HEADLINE_BLUR_RADIUS),
                    LinearGradientFill(
                        fractions = floatArrayOf(0f, 0.33f, 0.68f, 1f),
                        argbs = titleGradient,
                        strokeWidth = UNIFIED_HEADLINE_STROKE_WIDTH,
                    ),
                ),
                uppercase = true,
                align = TextAlign.CENTER,
                bold = true,
            )

            // Lower-left frosted glass ticket stub aligned with identity cards' portrait/badge.
            canvas.drawRect(
                x = 52f,
                y = 266f,
                width = 448f,
                height = 196f,
                cornerRadius = 14f,
                fillArgb = stubFillArgb,
                strokeArgb = 0xCCFDE68AU,
                strokeWidth = 1.8f,
            )

            val hasPoster = if (poster != null) {
                canvas.drawImage(
                    bytes = poster,
                    x = 68f,
                    y = 282f,
                    width = 108f,
                    height = 164f,
                    fill = true,
                    cornerRadius = 8f,
                    verticalFocus = 0.5f,
                    borderArgb = 0xCCFDE68AU,
                    borderWidth = 1.5f,
                    shadowAlpha = 95,
                )
            } else {
                false
            }

            val textX = if (hasPoster) 192f else 74f
            val textMaxW = if (hasPoster) 294f else 406f
            val cinemaMaxW = if (!rating.isNullOrBlank()) (textMaxW - 84f) else textMaxW
            val textShadow = Blur(argb = shadowArgb, radius = 2.6f)

            if (!movie.isNullOrBlank()) {
                canvas.drawText(
                    text = movie,
                    x = textX,
                    y = 308f,
                    fontSize = 28f,
                    maxWidth = textMaxW,
                    fontNames = CardArtCanvas.DEFAULT_SEMIBOLD_FONTS,
                    effects = listOf(textShadow, Fill(argb = 0xFFFFFFFFU)),
                    uppercase = true,
                    bold = true,
                )
            }
            if (!cinema.isNullOrBlank()) {
                canvas.drawText(
                    text = cinema,
                    x = textX,
                    y = 344f,
                    fontSize = 20f,
                    maxWidth = cinemaMaxW,
                    fontNames = CardArtCanvas.DEFAULT_REGULAR_FONTS,
                    effects = listOf(textShadow, Fill(argb = 0xFFFDF2D0U)),
                )
            }
            if (!rating.isNullOrBlank()) {
                canvas.drawRect(
                    x = 412f,
                    y = 322f,
                    width = 72f,
                    height = 28f,
                    cornerRadius = 6f,
                    fillArgb = 0x30FDE68AU,
                    strokeArgb = 0xD7FDE68AU,
                    strokeWidth = 1.4f,
                )
                canvas.drawText(
                    text = rating,
                    x = 448f,
                    y = 342f,
                    fontSize = 15f,
                    maxWidth = 60f,
                    fontNames = CardArtCanvas.DEFAULT_SEMIBOLD_FONTS,
                    effects = listOf(textShadow, Fill(argb = 0xFFFEF08AU)),
                    uppercase = true,
                    align = TextAlign.CENTER,
                    bold = true,
                )
            }
            if (!showDateTime.isNullOrBlank()) {
                canvas.drawText(
                    text = showDateTime,
                    x = textX,
                    y = 382f,
                    fontSize = 20f,
                    maxWidth = textMaxW,
                    fontNames = CardArtCanvas.DEFAULT_SEMIBOLD_FONTS,
                    effects = listOf(textShadow, Fill(argb = 0xFFFFFFFFU)),
                )
            }
            val screenSeat = listOfNotNull(
                theater?.takeIf { it.isNotBlank() },
                seat?.takeIf { it.isNotBlank() }?.let { "SEAT $it" },
            ).joinToString(" \u00B7 ")
            if (screenSeat.isNotEmpty()) {
                canvas.drawText(
                    text = screenSeat,
                    x = textX,
                    y = 418f,
                    fontSize = 23f,
                    maxWidth = textMaxW,
                    fontNames = CardArtCanvas.DEFAULT_SEMIBOLD_FONTS,
                    effects = listOf(textShadow, Fill(argb = 0xFFFDE047U)),
                    uppercase = true,
                    bold = true,
                )
            }
            val ticketLine = listOfNotNull(
                ticketId?.takeIf { it.isNotBlank() },
                if (parking) "PARKING" else null,
            ).joinToString(" \u00B7 ")
            if (ticketLine.isNotEmpty()) {
                canvas.drawText(
                    text = ticketLine,
                    x = textX,
                    y = 448f,
                    fontSize = 15f,
                    maxWidth = textMaxW,
                    fontNames = CardArtCanvas.DEFAULT_REGULAR_FONTS,
                    effects = listOf(Fill(argb = 0xD9F1F5F9U)),
                )
            }
            return canvas.toRenderedDisplay(title, includePng)
        }
    }

    private fun renderLoyalty(resolvedDraft: ResolvedCredentialDraft, includePng: Boolean): RenderedCardDisplay {
        val merchant = fieldStr(resolvedDraft, "merchant_name")
        val given = fieldStr(resolvedDraft, "given_name")
        val family = fieldStr(resolvedDraft, "family_name")
        val memberNo = fieldStr(resolvedDraft, "membership_number")
        val expiry = fieldStr(resolvedDraft, "expiry_date")
        val tier = fieldStr(resolvedDraft, "tier")
        val portrait = fieldImageBytes(resolvedDraft, Loyalty.LOYALTY_NAMESPACE, "portrait")
        val title = sanitizeTitle(
            when {
                !given.isNullOrBlank() && !merchant.isNullOrBlank() -> "$given's $merchant Card"
                !merchant.isNullOrBlank() -> "$merchant Loyalty Card"
                !given.isNullOrBlank() -> "$given's Loyalty Card"
                else -> "Loyalty Card"
            }
        )
        val shadowArgb = 0xB8062E3FU
        val textShadow = Blur(argb = shadowArgb, radius = 2.8f)

        CardArtCanvas.fromResource(BLANK_LOYALTY).use { canvas ->
            canvas.drawText(
                text = "LOYALTY CARD",
                x = UNIFIED_HEADLINE_X,
                y = UNIFIED_HEADLINE_Y,
                fontSize = UNIFIED_HEADLINE_FONT_SIZE,
                maxWidth = UNIFIED_HEADLINE_MAX_WIDTH,
                fontNames = CardArtCanvas.DEFAULT_SEMIBOLD_FONTS,
                effects = listOf(
                    Blur(argb = shadowArgb, radius = UNIFIED_HEADLINE_BLUR_RADIUS),
                    LinearGradientFill(
                        fractions = floatArrayOf(0f, 0.33f, 0.68f, 1f),
                        argbs = listOf(0xFF7DD3FCU, 0xFFFFFFFFU, 0xFFA5F3FCU, 0xFFCCFBF1U),
                        strokeWidth = UNIFIED_HEADLINE_STROKE_WIDTH,
                    ),
                ),
                uppercase = true,
                align = TextAlign.CENTER,
                bold = true,
            )

            if (!merchant.isNullOrBlank()) {
                canvas.drawText(
                    text = merchant,
                    x = 52f,
                    y = 232f,
                    fontSize = 30f,
                    maxWidth = if (!tier.isNullOrBlank()) 336f else 460f,
                    fontNames = CardArtCanvas.DEFAULT_SEMIBOLD_FONTS,
                    effects = listOf(textShadow, Fill(argb = 0xFFFFFFFFU)),
                    uppercase = true,
                    bold = true,
                )
            }

            if (!tier.isNullOrBlank()) {
                val (pillBg, pillFg) = when (tier.trim().lowercase()) {
                    "gold" -> 0xFFF5C542U to 0xFF3A2804U
                    "platinum" -> 0xFFE2E8F0U to 0xFF0F172AU
                    "silver" -> 0xFFCBD5E1U to 0xFF0F172AU
                    "elite" -> 0xFF38BDF8U to 0xFF082F49U
                    else -> 0xFFCCFBF1U to 0xFF0F3A4AU
                }
                canvas.drawRect(
                    x = 402f,
                    y = 200f,
                    width = 124f,
                    height = 40f,
                    cornerRadius = 20f,
                    fillArgb = pillBg,
                    strokeArgb = 0x99FFFFFFU,
                    strokeWidth = 1.5f,
                )
                canvas.drawText(
                    text = tier,
                    x = 464f,
                    y = 227f,
                    fontSize = 19f,
                    maxWidth = 104f,
                    fontNames = CardArtCanvas.DEFAULT_SEMIBOLD_FONTS,
                    effects = listOf(Fill(argb = pillFg)),
                    uppercase = true,
                    align = TextAlign.CENTER,
                    bold = true,
                )
            }

            var hasDrawnPortrait = false
            if (portrait != null) {
                hasDrawnPortrait = canvas.drawImage(
                    bytes = portrait,
                    x = 52f,
                    y = 266f,
                    width = 160f,
                    height = 196f,
                    fill = true,
                    cornerRadius = 12f,
                    verticalFocus = 0.15f,
                    borderArgb = 0xE6ECFEFFU,
                    borderWidth = 2.5f,
                    shadowAlpha = 115,
                )
            }

            val textX = if (hasDrawnPortrait) 240f else 56f
            val maxW = if (hasDrawnPortrait) 300f else 460f
            val nameEffects = listOf(textShadow, Fill(argb = 0xFFFFFFFFU))
            if (!given.isNullOrBlank() && !family.isNullOrBlank()) {
                canvas.drawText(
                    text = given,
                    x = textX,
                    y = 332f,
                    fontSize = 36f,
                    maxWidth = maxW,
                    fontNames = CardArtCanvas.DEFAULT_SEMIBOLD_FONTS,
                    effects = nameEffects,
                )
                canvas.drawText(
                    text = family,
                    x = textX,
                    y = 376f,
                    fontSize = 36f,
                    maxWidth = maxW,
                    fontNames = CardArtCanvas.DEFAULT_SEMIBOLD_FONTS,
                    effects = nameEffects,
                )
            } else if (!given.isNullOrBlank() || !family.isNullOrBlank()) {
                canvas.drawText(
                    text = (given?.takeIf { it.isNotBlank() } ?: family).orEmpty(),
                    x = textX,
                    y = 356f,
                    fontSize = 36f,
                    maxWidth = maxW,
                    fontNames = CardArtCanvas.DEFAULT_SEMIBOLD_FONTS,
                    effects = nameEffects,
                )
            }

            if (!memberNo.isNullOrBlank()) {
                val memberDisplay = if (memberNo.startsWith("MEM-", ignoreCase = true)) {
                    memberNo
                } else {
                    "MEMBER #$memberNo"
                }
                canvas.drawText(
                    text = memberDisplay,
                    x = textX,
                    y = 418f,
                    fontSize = 21f,
                    maxWidth = maxW,
                    fontNames = CardArtCanvas.DEFAULT_SEMIBOLD_FONTS,
                    effects = listOf(Blur(argb = shadowArgb, radius = 2.2f), Fill(argb = 0xFFECFEFFU)),
                )
            }
            if (!expiry.isNullOrBlank()) {
                canvas.drawText(
                    text = "EXP $expiry",
                    x = textX,
                    y = 450f,
                    fontSize = 20f,
                    maxWidth = maxW,
                    fontNames = CardArtCanvas.DEFAULT_REGULAR_FONTS,
                    effects = listOf(Blur(argb = shadowArgb, radius = 2.2f), Fill(argb = 0xFFD0F4FFU)),
                )
            }
            return canvas.toRenderedDisplay(title, includePng)
        }
    }

    private fun renderPayment(
        resolvedDraft: ResolvedCredentialDraft,
        identity: IdentityRecord?,
        isSdJwt: Boolean,
        includePng: Boolean,
    ): RenderedCardDisplay {
        val holderName = if (isSdJwt) {
            identity?.displayName.orEmpty()
        } else {
            fieldStr(resolvedDraft, "holder_name")?.takeIf { it.isNotBlank() } ?: identity?.displayName.orEmpty()
        }
        val firstName = holderName.trim().substringBefore(' ').takeIf { it.isNotBlank() }
        val issuerName = if (!isSdJwt) fieldStr(resolvedDraft, "issuer_name") else null
        val network = if (isSdJwt) fieldStr(resolvedDraft, "network") else null
        val expiryShort = if (!isSdJwt) {
            fieldStr(resolvedDraft, "expiry_date")?.let(::formatExpiryMonthYear)
        } else null

        val rawMasked = if (isSdJwt) {
            val lastFour = fieldStr(resolvedDraft, "last_four")?.trim().orEmpty()
            if (lastFour.isNotEmpty()) lastFour.padStart(16, '*') else "************1234"
        } else {
            fieldStr(resolvedDraft, "masked_account_reference") ?: "************1234"
        }
        val groupedPan = formatGroupedMaskedPan(rawMasked)
        val last4 = rawMasked.filterNot { it.isWhitespace() }.takeLast(4)
        val title = sanitizeTitle(
            when {
                !firstName.isNullOrBlank() && last4.isNotEmpty() -> "$firstName's Payment Card (\u2022\u2022\u2022\u2022 $last4)"
                !firstName.isNullOrBlank() -> "$firstName's Payment Card"
                !network.isNullOrBlank() && last4.isNotEmpty() -> "$network Card (\u2022\u2022\u2022\u2022 $last4)"
                last4.isNotEmpty() -> "Payment Card (\u2022\u2022\u2022\u2022 $last4)"
                else -> "Payment Card"
            }
        )

        val blankResource = if (isSdJwt) BLANK_PAYMENT_SD_JWT else BLANK_PAYMENT_MDOC
        val titleGradient = if (isSdJwt) {
            listOf(0xFFFDBA74U, 0xFFFFF7EDU, 0xFFFED7AAU, 0xFFFECACAU)
        } else {
            listOf(0xFFFDE68AU, 0xFFFFFBEBU, 0xFFFCD34DU, 0xFFFEF3C7U)
        }
        val shadowArgb = if (isSdJwt) 0xB8431A0BU else 0xB83D2A08U
        val textShadow = Blur(argb = shadowArgb, radius = 2.8f)

        CardArtCanvas.fromResource(blankResource).use { canvas ->
            canvas.drawText(
                text = "PAYMENT CARD",
                x = UNIFIED_HEADLINE_X,
                y = UNIFIED_HEADLINE_Y,
                fontSize = UNIFIED_HEADLINE_FONT_SIZE,
                maxWidth = UNIFIED_HEADLINE_MAX_WIDTH,
                fontNames = CardArtCanvas.DEFAULT_SEMIBOLD_FONTS,
                effects = listOf(
                    Blur(argb = shadowArgb, radius = UNIFIED_HEADLINE_BLUR_RADIUS),
                    LinearGradientFill(
                        fractions = floatArrayOf(0f, 0.33f, 0.68f, 1f),
                        argbs = titleGradient,
                        strokeWidth = UNIFIED_HEADLINE_STROKE_WIDTH,
                    ),
                ),
                uppercase = true,
                align = TextAlign.CENTER,
                bold = true,
            )

            canvas.drawText(
                text = groupedPan,
                x = 84f,
                y = 336f,
                fontSize = 36f,
                maxWidth = 470f,
                fontNames = CardArtCanvas.DEFAULT_SEMIBOLD_FONTS,
                effects = listOf(textShadow, Fill(argb = 0xFFFFFFFFU)),
                bold = true,
            )
            if (!expiryShort.isNullOrBlank()) {
                canvas.drawText(
                    text = "VALID",
                    x = 84f,
                    y = 380f,
                    fontSize = 13f,
                    fontNames = CardArtCanvas.DEFAULT_SEMIBOLD_FONTS,
                    effects = listOf(Fill(argb = 0xE6FFFFFFU)),
                    bold = true,
                )
                canvas.drawText(
                    text = "THRU",
                    x = 84f,
                    y = 396f,
                    fontSize = 13f,
                    fontNames = CardArtCanvas.DEFAULT_SEMIBOLD_FONTS,
                    effects = listOf(Fill(argb = 0xE6FFFFFFU)),
                    bold = true,
                )
                canvas.drawText(
                    text = expiryShort,
                    x = 142f,
                    y = 396f,
                    fontSize = 28f,
                    maxWidth = 180f,
                    fontNames = CardArtCanvas.DEFAULT_SEMIBOLD_FONTS,
                    effects = listOf(textShadow, Fill(argb = 0xFFFFFFFFU)),
                    bold = true,
                )
            } else if (!network.isNullOrBlank()) {
                canvas.drawText(
                    text = "NETWORK",
                    x = 84f,
                    y = 394f,
                    fontSize = 13f,
                    fontNames = CardArtCanvas.DEFAULT_SEMIBOLD_FONTS,
                    effects = listOf(Fill(argb = 0xE6FFFFFFU)),
                    bold = true,
                )
                canvas.drawText(
                    text = network,
                    x = 166f,
                    y = 396f,
                    fontSize = 24f,
                    maxWidth = 360f,
                    fontNames = CardArtCanvas.DEFAULT_SEMIBOLD_FONTS,
                    effects = listOf(textShadow, Fill(argb = 0xFFFFFFFFU)),
                    uppercase = true,
                    bold = true,
                )
            }

            if (holderName.isNotBlank()) {
                canvas.drawText(
                    text = holderName,
                    x = 84f,
                    y = 452f,
                    fontSize = 28f,
                    maxWidth = 460f,
                    fontNames = CardArtCanvas.DEFAULT_SEMIBOLD_FONTS,
                    effects = listOf(textShadow, Fill(argb = 0xFFFFFFFFU)),
                    uppercase = true,
                    bold = true,
                )
            }
            if (!issuerName.isNullOrBlank() && !issuerName.equals("Bank of Utopia", ignoreCase = true)) {
                canvas.drawText(
                    text = issuerName,
                    x = 84f,
                    y = 482f,
                    fontSize = 17f,
                    maxWidth = 460f,
                    fontNames = CardArtCanvas.DEFAULT_REGULAR_FONTS,
                    effects = listOf(Fill(argb = 0xD9FFFFFFU)),
                )
            }
            return canvas.toRenderedDisplay(title, includePng)
        }
    }

    private fun CardArtCanvas.toRenderedDisplay(title: String, includePng: Boolean = false): RenderedCardDisplay {
        val jpeg = toJpeg(quality = 0.85f)
        val b64 = Base64.getEncoder().encodeToString(jpeg)
        val png = if (includePng) toPng() else null
        return RenderedCardDisplay(
            title = title,
            jpegBytes = jpeg,
            dataUrl = "data:image/jpeg;base64,$b64",
            pngBytes = png,
        )
    }

    private fun fieldStr(draft: ResolvedCredentialDraft, fieldId: String): String? {
        for (group in draft.base.groups) {
            val field = group.fields.firstOrNull { it.id == fieldId && it.included } ?: continue
            return field.value?.takeIf { it.isNotBlank() }
        }
        return null
    }

    private fun fieldBool(draft: ResolvedCredentialDraft, fieldId: String): Boolean? {
        val raw = fieldStr(draft, fieldId)?.trim()?.lowercase() ?: return null
        return when (raw) {
            "true" -> true
            "false" -> false
            else -> null
        }
    }

    private fun fieldList(draft: ResolvedCredentialDraft, fieldId: String): List<String>? {
        for (group in draft.base.groups) {
            val field = group.fields.firstOrNull { it.id == fieldId && it.included } ?: continue
            return field.listValue?.takeIf { it.isNotEmpty() }
        }
        return null
    }

    private fun fieldImageBytes(
        draft: ResolvedCredentialDraft,
        groupId: String,
        fieldId: String,
    ): ByteArray? {
        val group = draft.base.groups.firstOrNull { it.id == groupId } ?: return null
        val field = group.fields.firstOrNull { it.id == fieldId && it.included } ?: return null
        if (field.type != "image") return null
        return draft.resolvedImages[groupId to fieldId]?.bytes?.toByteArray()
    }

    private fun formatExpiryMonthYear(isoDate: String): String {
        val trimmed = isoDate.trim()
        return if (trimmed.length >= 10 && trimmed[4] == '-' && trimmed[7] == '-') {
            "${trimmed.substring(5, 7)}/${trimmed.substring(2, 4)}"
        } else {
            trimmed
        }
    }

    private fun formatGroupedMaskedPan(raw: String): String {
        val compact = raw.filterNot { it.isWhitespace() }.replace('*', '\u2022')
        return if (compact.length in 12..19) {
            compact.chunked(4).joinToString(" ")
        } else {
            compact
        }
    }

    private fun sanitizeTitle(raw: String): String =
        CardArtCanvas.sanitizeText(raw).ifBlank { "Credential" }
}
