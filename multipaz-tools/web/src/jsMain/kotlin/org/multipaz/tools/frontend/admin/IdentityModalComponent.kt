@file:OptIn(kotlin.time.ExperimentalTime::class, kotlin.js.ExperimentalWasmJsInterop::class)

package org.multipaz.tools.frontend.admin

import csstype.PropertiesBuilder
import emotion.react.css
import js.typedarrays.Uint8Array
import kotlinx.browser.document
import kotlinx.coroutines.launch
import kotlinx.datetime.LocalDate
import kotlinx.datetime.TimeZone
import kotlinx.datetime.toLocalDateTime
import kotlinx.io.bytestring.ByteString
import org.multipaz.tools.frontend.COMPACT_PHONE_BREAKPOINT_PX
import org.multipaz.tools.frontend.issuer.CameraCaptureModal
import org.multipaz.tools.frontend.issuer.IssuerApiClient
import org.multipaz.tools.frontend.issuer.isLiveCameraCaptureAvailable
import org.multipaz.tools.frontend.mainScope
import org.multipaz.tools.frontend.onMaxWidth
import org.multipaz.util.toBase64
import react.ChildrenBuilder
import react.FC
import react.Props
import react.dom.html.ReactHTML.button
import react.dom.html.ReactHTML.div
import react.dom.html.ReactHTML.h3
import react.dom.html.ReactHTML.img
import react.dom.html.ReactHTML.input
import react.dom.html.ReactHTML.label
import react.dom.html.ReactHTML.option
import react.dom.html.ReactHTML.select
import react.dom.html.ReactHTML.span
import react.useEffect
import react.useRef
import react.useState
import web.cssom.AlignItems
import web.cssom.Border
import web.cssom.BoxShadow
import web.cssom.BoxSizing
import web.cssom.Color
import web.cssom.Cursor
import web.cssom.Display
import web.cssom.FlexDirection
import web.cssom.FlexWrap
import web.cssom.FontWeight
import web.cssom.GridTemplateColumns
import web.cssom.JustifyContent
import web.cssom.LineStyle
import web.cssom.None
import web.cssom.ObjectFit
import web.cssom.Overflow
import web.cssom.Padding
import web.cssom.Position
import web.cssom.TextAlign
import web.cssom.integer
import web.cssom.number
import web.cssom.pct
import web.cssom.px
import web.cssom.vh
import web.file.File
import web.file.FileReader
import web.html.ButtonType
import web.html.HTMLCanvasElement
import web.html.HTMLInputElement
import web.html.HTMLSelectElement
import web.html.InputType
import kotlin.time.Clock

private const val MAX_IMAGE_UPLOAD_BYTES = 2 * 1024 * 1024

external interface IdentityModalProps : Props {
    var isOpen: Boolean
    var existingIdentity: AdminIdentityDto?
    var onClose: () -> Unit
    var onSaved: (AdminIdentityDto) -> Unit
}

private fun isJp2Mime(mime: String): Boolean =
    mime.lowercase() in setOf("image/jp2", "image/j2k", "image/jpx", "image/jpm")

private fun detectImageMime(bytes: ByteArray, fileName: String): String? {
    if (bytes.size >= 3 && (bytes[0].toInt() and 0xFF) == 0xFF && (bytes[1].toInt() and 0xFF) == 0xD8) {
        return "image/jpeg"
    }
    if (bytes.size >= 8 && (bytes[0].toInt() and 0xFF) == 0x89 && bytes[1] == 'P'.code.toByte()) {
        return "image/png"
    }
    if (bytes.size >= 12 && bytes[0] == 'R'.code.toByte() && bytes[8] == 'W'.code.toByte()) {
        return "image/webp"
    }
    if (bytes.size >= 12 && bytes[4] == 'j'.code.toByte() && bytes[5] == 'P'.code.toByte()) {
        return "image/jp2"
    }
    if (bytes.size >= 4 && (bytes[0].toInt() and 0xFF) == 0xFF && (bytes[1].toInt() and 0xFF) == 0x4F) {
        return "image/j2k"
    }
    val lower = fileName.lowercase()
    return when {
        lower.endsWith(".jp2") -> "image/jp2"
        lower.endsWith(".j2k") -> "image/j2k"
        else -> null
    }
}

/**
 * Pure 32-bit FNV-1a hash matching `SystemOfRecordStore.fnv1a32` on the server identically.
 */
internal fun fnv1a32(input: String): UInt {
    var h = 0x811c9dc5u
    for (b in input.encodeToByteArray()) {
        h = (h xor (b.toInt() and 0xFF).toUInt()) * 0x01000193u
    }
    return h
}

/**
 * Computes deterministic auto-populated defaults matching `SystemOfRecordStore.computeDefaultProfile`
 * on the server so dimmed placeholders in `/admin` reflect the exact values persisted when left blank.
 */
internal fun computeClientDefaultProfile(
    givenName: String,
    familyName: String,
    birthDate: String,
    sexCode: String,
    addressCountry: String,
    today: LocalDate = Clock.System.now().toLocalDateTime(TimeZone.UTC).date,
): IdentityProfile {
    val given = givenName.trim()
    val family = familyName.trim()
    val dob = birthDate.trim()
    val h = fnv1a32("${given.lowercase()}|${family.lowercase()}|$dob")
    val digits4 = (h % 10_000u).toString().padStart(4, '0')
    val year4 = dob.take(4).takeIf { it.length == 4 && it.all(Char::isDigit) } ?: "1990"
    val effectiveCountry = addressCountry.trim().takeIf { it.isNotEmpty() }?.uppercase() ?: "US"
    val todayStr = today.toString()

    return IdentityProfile(
        givenName = given,
        familyName = family,
        birthDate = dob,
        sex = sexCode.toIntOrNull() ?: 0,
        birthPlace = "Sample City, ZZ",
        nationality = listOf(effectiveCountry),
        personIdentifier = "$year4-$digits4",
        portraitCaptureDate = todayStr,
        address = IdentityAddress(
            formatted = "123 Sample Street, Sample City, CA 90210, US",
            street = "Sample Street",
            houseNumber = "123",
            locality = "Sample City",
            region = "CA",
            postalCode = "90210",
            country = "US",
            usCountyCode = "037",
        ),
        height = 172,
        weight = 70,
        eyeColour = "brown",
        hairColour = "brown",
        organDonor = 1,
    )
}

private fun generateCursiveSignatureJpeg(fullName: String): Pair<String, String> {
    val label = fullName.trim().ifEmpty { "Signature" }
    val width = 360
    val height = 130
    val canvas = document.createElement("canvas").unsafeCast<HTMLCanvasElement>()
    canvas.width = width
    canvas.height = height
    val ctx = canvas.asDynamic().getContext("2d")
    ctx.fillStyle = "#ffffff"
    ctx.fillRect(0, 0, width, height)

    ctx.fillStyle = "#16203a"
    ctx.textAlign = "center"
    ctx.textBaseline = "middle"
    ctx.save()
    ctx.translate(width / 2.0, height / 2.0)
    ctx.transform(1.0, -0.04, -0.18, 1.0, 0.0, 0.0)
    val fontSize = when {
        label.length > 24 -> 26
        label.length > 18 -> 32
        else -> 38
    }
    ctx.font = "italic ${fontSize}px 'Brush Script MT', 'Segoe Script', 'Apple Chancery', 'URW Chancery L', Georgia, cursive"
    ctx.fillText(label, 0.0, -2.0, (width - 36).toDouble())
    ctx.restore()

    val dataUrl = canvas.asDynamic().toDataURL("image/jpeg", 0.90) as String
    val commaIdx = dataUrl.indexOf(',')
    val base64 = if (commaIdx >= 0) dataUrl.substring(commaIdx + 1) else ""
    return base64 to dataUrl
}

/**
 * Modal dialog for creating or editing a person-only System of Record identity at `/admin`.
 *
 * Only Given Name, Family Name, and Birth Date are required; Demographics & Address and Physical
 * Traits are collapsible and display deterministic auto-populated defaults as dimmed placeholders.
 */
val IdentityModalComponent: FC<IdentityModalProps> = FC { props ->
    val editing = props.existingIdentity

    // Declare all hooks unconditionally before returning early when props.isOpen is false.
    var customId by useState("")
    var givenName by useState("")
    var familyName by useState("")
    var birthDate by useState("")

    // Demographics & Address
    var sexCode by useState("")
    var birthPlace by useState("")
    var nationalityInput by useState("")
    var personIdentifier by useState("")
    var portraitCaptureDate by useState("")
    var givenNameUnicode by useState("")
    var familyNameUnicode by useState("")
    var addrStreet by useState("")
    var addrHouseNumber by useState("")
    var addrUnit by useState("")
    var addrLocality by useState("")
    var addrRegion by useState("")
    var addrPostalCode by useState("")
    var addrCountry by useState("")
    var addrCountyCode by useState("")
    var addrFormatted by useState("")

    // Physical traits
    var heightCm by useState("")
    var weightKg by useState("")
    var eyeColour by useState("")
    var hairColour by useState("")
    var organDonorCode by useState("")

    // Collapsible sections
    var openDemo by useState(false)
    var openPhysical by useState(false)

    // Media & submission state
    var portraitPreviewUrl by useState<String?>(null)
    var portraitNewBase64 by useState<String?>(null)
    var portraitCleared by useState(false)
    var signaturePreviewUrl by useState<String?>(null)
    var signatureNewBase64 by useState<String?>(null)
    var signatureCleared by useState(false)
    var imageError by useState<String?>(null)
    var submitError by useState<String?>(null)
    var saving by useState(false)
    var cameraOpen by useState(false)

    val portraitFileRef = useRef<HTMLInputElement>(null)
    val portraitCamRef = useRef<HTMLInputElement>(null)
    val signatureFileRef = useRef<HTMLInputElement>(null)

    useEffect(props.isOpen, editing?.id) {
        if (!props.isOpen) return@useEffect
        val p = editing?.profile
        customId = editing?.id.orEmpty()
        givenName = p?.givenName.orEmpty()
        familyName = p?.familyName.orEmpty()
        birthDate = p?.birthDate.orEmpty()

        sexCode = p?.sex?.toString().orEmpty()
        birthPlace = p?.birthPlace.orEmpty()
        nationalityInput = p?.nationality?.joinToString(", ").orEmpty()
        personIdentifier = p?.personIdentifier.orEmpty()
        portraitCaptureDate = p?.portraitCaptureDate.orEmpty()
        givenNameUnicode = p?.givenNameUnicode.orEmpty()
        familyNameUnicode = p?.familyNameUnicode.orEmpty()
        addrStreet = p?.address?.street.orEmpty()
        addrHouseNumber = p?.address?.houseNumber.orEmpty()
        addrUnit = p?.address?.unit.orEmpty()
        addrLocality = p?.address?.locality.orEmpty()
        addrRegion = p?.address?.region.orEmpty()
        addrPostalCode = p?.address?.postalCode.orEmpty()
        addrCountry = p?.address?.country.orEmpty()
        addrCountyCode = p?.address?.usCountyCode.orEmpty()
        addrFormatted = p?.address?.formatted.orEmpty()

        heightCm = p?.height?.toString().orEmpty()
        weightKg = p?.weight?.toString().orEmpty()
        eyeColour = p?.eyeColour.orEmpty()
        hairColour = p?.hairColour.orEmpty()
        organDonorCode = p?.organDonor?.toString().orEmpty()

        openDemo = false
        openPhysical = false

        portraitPreviewUrl = editing?.portraitUrl
        portraitNewBase64 = null
        portraitCleared = false
        signaturePreviewUrl = editing?.signatureUrl
        signatureNewBase64 = null
        signatureCleared = false
        imageError = null
        submitError = null
        saving = false
        cameraOpen = false
    }

    if (!props.isOpen) return@FC

    val autoDefaults = computeClientDefaultProfile(
        givenName = givenName,
        familyName = familyName,
        birthDate = birthDate,
        sexCode = sexCode,
        addressCountry = addrCountry,
    )

    val demoCustomized = listOf(
        sexCode, birthPlace, nationalityInput, personIdentifier, portraitCaptureDate,
        givenNameUnicode, familyNameUnicode, addrStreet, addrHouseNumber, addrUnit,
        addrLocality, addrRegion, addrPostalCode, addrCountry, addrCountyCode, addrFormatted,
    ).any { it.isNotBlank() }
    val physicalCustomized = listOf(
        heightCm, weightKg, eyeColour, hairColour, organDonorCode,
    ).any { it.isNotBlank() }

    fun handleImageUpload(file: File, isPortrait: Boolean) {
        imageError = null
        if (file.size.toDouble() > MAX_IMAGE_UPLOAD_BYTES.toDouble()) {
            imageError = "Image exceeds 2 MiB limit."
            return
        }
        val reader = FileReader()
        reader.asDynamic().onload = {
            try {
                val arrayBuffer = reader.result.unsafeCast<js.buffer.ArrayBuffer>()
                val u8 = Uint8Array(arrayBuffer)
                val bytes = ByteArray(u8.length) { idx -> u8.asDynamic()[idx] as Byte }
                val mime = detectImageMime(bytes, file.name) ?: file.type.lowercase().takeIf { it.isNotBlank() }
                if (mime == null || (!isPortrait && isJp2Mime(mime))) {
                    imageError = if (isPortrait) {
                        "Unsupported portrait format (expected JPEG, PNG, WebP, or JPEG2000 .jp2/.j2k)."
                    } else {
                        "Unsupported signature format (expected JPEG, PNG, or WebP)."
                    }
                } else {
                    val rawBase64 = ByteString(bytes).toBase64()
                    if (isPortrait && isJp2Mime(mime)) {
                        mainScope.launch {
                            try {
                                val preview = IssuerApiClient.previewImage(rawBase64)
                                portraitNewBase64 = rawBase64
                                portraitPreviewUrl = preview.previewDataUri
                                portraitCleared = false
                            } catch (e: Throwable) {
                                imageError = e.message ?: "Failed to decode JPEG2000 preview."
                            }
                        }
                    } else {
                        val dataUri = "data:$mime;base64,$rawBase64"
                        if (isPortrait) {
                            portraitNewBase64 = rawBase64
                            portraitPreviewUrl = dataUri
                            portraitCleared = false
                        } else {
                            signatureNewBase64 = rawBase64
                            signaturePreviewUrl = dataUri
                            signatureCleared = false
                        }
                    }
                }
            } catch (e: Throwable) {
                imageError = e.message ?: "Failed reading image file."
            }
        }
        reader.asDynamic().onerror = { imageError = "Failed to read image file." }
        reader.readAsArrayBuffer(file)
    }

    val canSave = !saving &&
        givenName.trim().isNotEmpty() &&
        familyName.trim().isNotEmpty() &&
        birthDate.trim().isNotEmpty()

    div {
        css {
            position = Position.fixed
            inset = 0.px
            zIndex = integer(1050)
            background = Color("rgba(2, 6, 23, 0.82)")
            display = Display.flex
            alignItems = AlignItems.center
            justifyContent = JustifyContent.center
            padding = 16.px
        }
        onClick = { if (!saving) props.onClose() }

        div {
            css {
                width = 100.pct
                maxWidth = 800.px
                maxHeight = 92.vh
                overflowY = "auto".unsafeCast<Overflow>()
                background = Color("#1e293b")
                border = Border(1.px, LineStyle.solid, Color("#475569"))
                borderRadius = 14.px
                padding = 24.px
                boxSizing = BoxSizing.borderBox
                boxShadow = BoxShadow(0.px, 24.px, 48.px, Color("rgba(0, 0, 0, 0.6)"))
                display = Display.flex
                flexDirection = FlexDirection.column
                gap = 14.px
                onMaxWidth(COMPACT_PHONE_BREAKPOINT_PX) {
                    padding = 16.px
                }
            }
            onClick = { it.stopPropagation() }

            div {
                css { display = Display.flex; justifyContent = JustifyContent.spaceBetween; alignItems = AlignItems.center; gap = 8.px }
                h3 {
                    css { margin = 0.px; fontSize = 19.px; color = Color("#f1f5f9") }
                    +(if (editing == null) "Add Identity" else "Edit Identity — ${editing.displayName}")
                }
                button {
                    type = "button".unsafeCast<ButtonType>()
                    disabled = saving
                    css {
                        background = Color("transparent")
                        border = None.none
                        color = Color("#94a3b8")
                        fontSize = 18.px
                        cursor = Cursor.pointer
                        hover { color = Color("#f1f5f9") }
                    }
                    onClick = { props.onClose() }
                    +"✕"
                }
            }

            if (imageError != null) {
                div {
                    css {
                        background = Color("rgba(220, 38, 38, 0.15)")
                        border = Border(1.px, LineStyle.solid, Color("#dc2626"))
                        borderRadius = 8.px
                        padding = Padding(8.px, 12.px)
                        fontSize = 12.px
                        color = Color("#fca5a5")
                    }
                    +imageError!!
                }
            }

            // Images Section (Portrait + Signature)
            div {
                css {
                    display = Display.grid
                    gridTemplateColumns = "repeat(auto-fit, minmax(260px, 1fr))".unsafeCast<GridTemplateColumns>()
                    gap = 12.px
                }
                // Portrait Card
                div {
                    css { mediaCardStyle() }
                    label { css { fieldLabelStyle() }; +"Portrait Photo" }
                    div {
                        css { display = Display.flex; alignItems = AlignItems.center; gap = 12.px; flexWrap = FlexWrap.wrap }
                        if (portraitPreviewUrl != null) {
                            img {
                                src = portraitPreviewUrl!!
                                alt = "Portrait preview"
                                css {
                                    width = 64.px; height = 80.px; objectFit = ObjectFit.cover
                                    borderRadius = 6.px; border = Border(1.px, LineStyle.solid, Color("#475569"))
                                }
                            }
                        } else {
                            div {
                                css {
                                    width = 64.px; height = 80.px; borderRadius = 6.px
                                    border = Border(1.px, LineStyle.dashed, Color("#475569"))
                                    display = Display.flex; alignItems = AlignItems.center; justifyContent = JustifyContent.center
                                    color = Color("#64748b"); fontSize = 11.px; textAlign = TextAlign.center; padding = 4.px
                                    boxSizing = BoxSizing.borderBox
                                }
                                +(if (editing == null && !portraitCleared) "Auto" else "None")
                            }
                        }
                        div {
                            css { display = Display.flex; flexDirection = FlexDirection.column; gap = 6.px; flexGrow = number(1.0) }
                            input {
                                type = "file".unsafeCast<InputType>()
                                accept = "image/jpeg,image/png,image/webp,.jp2,.j2k,image/jp2,image/j2k"
                                ref = portraitFileRef
                                css { display = "none".unsafeCast<Display>() }
                                onChange = { e ->
                                    val files = e.target.unsafeCast<HTMLInputElement>().files
                                    if (files != null && files.length > 0) handleImageUpload(files[0], isPortrait = true)
                                    e.target.unsafeCast<HTMLInputElement>().value = ""
                                }
                            }
                            input {
                                type = "file".unsafeCast<InputType>()
                                accept = "image/*"
                                asDynamic().capture = "user"
                                ref = portraitCamRef
                                css { display = "none".unsafeCast<Display>() }
                                onChange = { e ->
                                    val files = e.target.unsafeCast<HTMLInputElement>().files
                                    if (files != null && files.length > 0) handleImageUpload(files[0], isPortrait = true)
                                    e.target.unsafeCast<HTMLInputElement>().value = ""
                                }
                            }
                            div {
                                css { display = Display.flex; flexWrap = FlexWrap.wrap; gap = 6.px }
                                button {
                                    type = "button".unsafeCast<ButtonType>()
                                    css { modalOutlineButtonStyle() }
                                    onClick = { portraitFileRef.current?.click() }
                                    +"Choose File"
                                }
                                button {
                                    type = "button".unsafeCast<ButtonType>()
                                    css { modalOutlineButtonStyle(); borderColor = Color("#3b82f6"); color = Color("#93c5fd") }
                                    onClick = {
                                        if (isLiveCameraCaptureAvailable()) cameraOpen = true
                                        else portraitCamRef.current?.click()
                                    }
                                    +"Take Photo"
                                }
                                if (portraitPreviewUrl != null) {
                                    button {
                                        type = "button".unsafeCast<ButtonType>()
                                        css { modalOutlineButtonStyle(); color = Color("#fca5a5") }
                                        onClick = {
                                            portraitPreviewUrl = null
                                            portraitNewBase64 = null
                                            portraitCleared = true
                                        }
                                        +"Clear"
                                    }
                                }
                            }
                            if (editing == null && portraitPreviewUrl == null && !portraitCleared) {
                                span { css { fontSize = 11.px; color = Color("#64748b") }; +"Auto-fills sample portrait if left empty" }
                            } else {
                                span { css { fontSize = 11.px; color = Color("#64748b") }; +"JPEG, PNG, WebP, or JPEG2000 (.jp2)" }
                            }
                        }
                    }
                }

                // Signature Card
                div {
                    css { mediaCardStyle() }
                    label { css { fieldLabelStyle() }; +"Signature / Usual Mark" }
                    if (signaturePreviewUrl != null) {
                        img {
                            src = signaturePreviewUrl!!
                            alt = "Signature preview"
                            css {
                                width = 100.pct; maxWidth = 260.px; height = 64.px
                                objectFit = ObjectFit.contain; background = Color("#ffffff")
                                borderRadius = 6.px; padding = 4.px; boxSizing = BoxSizing.borderBox
                                border = Border(1.px, LineStyle.solid, Color("#475569"))
                            }
                        }
                    } else {
                        div {
                            css {
                                width = 100.pct; maxWidth = 260.px; height = 64.px
                                borderRadius = 6.px; border = Border(1.px, LineStyle.dashed, Color("#475569"))
                                display = Display.flex; alignItems = AlignItems.center; justifyContent = JustifyContent.center
                                color = Color("#64748b"); fontSize = 11.px; textAlign = TextAlign.center; padding = 6.px
                                boxSizing = BoxSizing.borderBox
                            }
                            +(if (editing == null && !signatureCleared) "Auto-generates cursive signature from name if left empty" else "None")
                        }
                    }
                    input {
                        type = "file".unsafeCast<InputType>()
                        accept = "image/jpeg,image/png,image/webp"
                        ref = signatureFileRef
                        css { display = "none".unsafeCast<Display>() }
                        onChange = { e ->
                            val files = e.target.unsafeCast<HTMLInputElement>().files
                            if (files != null && files.length > 0) handleImageUpload(files[0], isPortrait = false)
                            e.target.unsafeCast<HTMLInputElement>().value = ""
                        }
                    }
                    div {
                        css { display = Display.flex; flexWrap = FlexWrap.wrap; gap = 6.px }
                        button {
                            type = "button".unsafeCast<ButtonType>()
                            css { modalOutlineButtonStyle() }
                            onClick = { signatureFileRef.current?.click() }
                            +"Upload"
                        }
                        button {
                            type = "button".unsafeCast<ButtonType>()
                            css { modalOutlineButtonStyle(); borderColor = Color("#10b981"); color = Color("#6ee7b7") }
                            onClick = {
                                val (b64, url) = generateCursiveSignatureJpeg("$givenName $familyName")
                                if (b64.isNotEmpty()) {
                                    signatureNewBase64 = b64
                                    signaturePreviewUrl = url
                                    signatureCleared = false
                                }
                            }
                            +"Generate Cursive"
                        }
                        if (signaturePreviewUrl != null) {
                            button {
                                type = "button".unsafeCast<ButtonType>()
                                css { modalOutlineButtonStyle(); color = Color("#fca5a5") }
                                onClick = {
                                    signaturePreviewUrl = null
                                    signatureNewBase64 = null
                                    signatureCleared = true
                                }
                                +"Clear"
                            }
                        }
                    }
                }
            }

            // Required Core Identity Fields
            div {
                css {
                    display = Display.grid
                    gridTemplateColumns = "repeat(auto-fit, minmax(180px, 1fr))".unsafeCast<GridTemplateColumns>()
                    gap = 10.px
                }
                renderTextField("Given Name *", givenName, "Ada", { givenName = it })
                renderTextField("Family Name *", familyName, "Lovelace", { familyName = it })
                div {
                    css { display = Display.flex; flexDirection = FlexDirection.column; gap = 4.px }
                    label { css { fieldLabelStyle() }; +"Birth Date *" }
                    input {
                        type = "date".unsafeCast<InputType>()
                        value = birthDate
                        css { modalInputStyle() }
                        onChange = { birthDate = it.target.unsafeCast<HTMLInputElement>().value }
                    }
                }
                if (editing == null) {
                    renderTextField("ID (optional)", customId, "auto-generated slug", { customId = it })
                }
            }

            // Collapsible Person-Only Sections
            renderCollapsibleSection(
                title = "Demographics & Address",
                isOpen = openDemo,
                customized = demoCustomized,
                showAutoBadge = editing == null,
                onToggle = { openDemo = !openDemo },
            ) {
                div {
                    css { sectionGridStyle() }
                    renderAutoSelectField(
                        labelText = "Sex (ISO/IEC 5218)",
                        selectedValue = sexCode,
                        autoLabel = "0 (Not known)",
                        options = listOf("0" to "0 (Not known)", "1" to "1 (Male)", "2" to "2 (Female)", "9" to "9 (Not applicable)"),
                        onValueChange = { sexCode = it },
                    )
                    renderTextField("Place of Birth", birthPlace, autoDefaults.birthPlace, { birthPlace = it })
                    renderTextField("Nationalities (comma-sep)", nationalityInput, autoDefaults.nationality.joinToString(", "), { nationalityInput = it })
                    renderTextField("Person Identifier", personIdentifier, autoDefaults.personIdentifier, { personIdentifier = it })
                    renderTextField("Portrait Capture Date", portraitCaptureDate, autoDefaults.portraitCaptureDate, { portraitCaptureDate = it })
                    renderTextField("Given Name (Unicode)", givenNameUnicode, "optional", { givenNameUnicode = it })
                    renderTextField("Family Name (Unicode)", familyNameUnicode, "optional", { familyNameUnicode = it })
                    renderTextField("House Number", addrHouseNumber, autoDefaults.address.houseNumber, { addrHouseNumber = it })
                    renderTextField("Street", addrStreet, autoDefaults.address.street, { addrStreet = it })
                    renderTextField("Unit / Apt", addrUnit, "optional", { addrUnit = it })
                    renderTextField("City / Locality", addrLocality, autoDefaults.address.locality, { addrLocality = it })
                    renderTextField("State / Region", addrRegion, autoDefaults.address.region, { addrRegion = it })
                    renderTextField("Postal Code", addrPostalCode, autoDefaults.address.postalCode, { addrPostalCode = it })
                    renderTextField("Country Code", addrCountry, autoDefaults.address.country, { addrCountry = it })
                    renderTextField("US County Code", addrCountyCode, autoDefaults.address.usCountyCode, { addrCountyCode = it })
                    renderTextField("Formatted Address", addrFormatted, autoDefaults.address.formatted, { addrFormatted = it })
                }
            }

            renderCollapsibleSection(
                title = "Physical Traits",
                isOpen = openPhysical,
                customized = physicalCustomized,
                showAutoBadge = editing == null,
                onToggle = { openPhysical = !openPhysical },
            ) {
                div {
                    css { sectionGridStyle() }
                    renderTextField("Height (cm)", heightCm, autoDefaults.height?.toString().orEmpty(), { heightCm = it })
                    renderTextField("Weight (kg)", weightKg, autoDefaults.weight?.toString().orEmpty(), { weightKg = it })
                    renderTextField("Eye Colour", eyeColour, autoDefaults.eyeColour, { eyeColour = it })
                    renderTextField("Hair Colour", hairColour, autoDefaults.hairColour, { hairColour = it })
                    renderAutoSelectField(
                        labelText = "Organ Donor",
                        selectedValue = organDonorCode,
                        autoLabel = "1 (Yes)",
                        options = listOf("1" to "1 (Yes)", "0" to "0 (No)"),
                        onValueChange = { organDonorCode = it },
                    )
                }
            }

            if (submitError != null) {
                div {
                    css {
                        background = Color("rgba(220, 38, 38, 0.15)")
                        border = Border(1.px, LineStyle.solid, Color("#dc2626"))
                        borderRadius = 8.px
                        padding = Padding(8.px, 12.px)
                        fontSize = 13.px
                        color = Color("#fca5a5")
                    }
                    +submitError!!
                }
            }

            // Footer Actions
            div {
                css { display = Display.flex; justifyContent = JustifyContent.flexEnd; gap = 10.px; flexWrap = FlexWrap.wrap }
                button {
                    type = "button".unsafeCast<ButtonType>()
                    disabled = saving
                    css { modalOutlineButtonStyle(); padding = Padding(9.px, 16.px) }
                    onClick = { props.onClose() }
                    +"Cancel"
                }
                button {
                    type = "button".unsafeCast<ButtonType>()
                    disabled = !canSave
                    css {
                        background = Color(if (canSave) "#2563eb" else "#334155")
                        color = Color(if (canSave) "#ffffff" else "#94a3b8")
                        border = None.none
                        borderRadius = 8.px
                        padding = Padding(9.px, 18.px)
                        fontSize = 13.px
                        fontWeight = FontWeight.bold
                        cursor = if (canSave) Cursor.pointer else Cursor.notAllowed
                    }
                    onClick = {
                        saving = true
                        submitError = null
                        val addrProvided = listOf(
                            addrStreet, addrHouseNumber, addrUnit, addrLocality,
                            addrRegion, addrPostalCode, addrCountry, addrCountyCode, addrFormatted,
                        ).any { it.isNotBlank() }
                        val parsedAddress = if (addrProvided) {
                            IdentityAddress(
                                formatted = addrFormatted.trim(),
                                street = addrStreet.trim(),
                                houseNumber = addrHouseNumber.trim(),
                                unit = addrUnit.trim(),
                                locality = addrLocality.trim(),
                                region = addrRegion.trim(),
                                postalCode = addrPostalCode.trim(),
                                country = addrCountry.trim(),
                                usCountyCode = addrCountyCode.trim(),
                            )
                        } else null
                        val natList = nationalityInput.split(",")
                            .map { it.trim() }
                            .filter { it.isNotEmpty() }
                            .takeIf { it.isNotEmpty() }

                        val req = UpsertIdentityRequestDto(
                            id = if (editing == null) customId.trim().takeIf { it.isNotEmpty() } else null,
                            givenName = givenName.trim(),
                            familyName = familyName.trim(),
                            birthDate = birthDate.trim(),
                            sex = sexCode.trim().toIntOrNull(),
                            birthPlace = birthPlace.trim().takeIf { it.isNotEmpty() },
                            nationality = natList,
                            personIdentifier = personIdentifier.trim().takeIf { it.isNotEmpty() },
                            portraitCaptureDate = portraitCaptureDate.trim().takeIf { it.isNotEmpty() },
                            givenNameUnicode = givenNameUnicode.trim().takeIf { it.isNotEmpty() },
                            familyNameUnicode = familyNameUnicode.trim().takeIf { it.isNotEmpty() },
                            address = parsedAddress,
                            height = heightCm.trim().toIntOrNull(),
                            weight = weightKg.trim().toIntOrNull(),
                            eyeColour = eyeColour.trim().takeIf { it.isNotEmpty() },
                            hairColour = hairColour.trim().takeIf { it.isNotEmpty() },
                            organDonor = organDonorCode.trim().toIntOrNull(),
                            portraitBase64 = portraitNewBase64,
                            clearPortrait = portraitCleared && portraitNewBase64 == null,
                            signatureBase64 = signatureNewBase64,
                            clearSignature = signatureCleared && signatureNewBase64 == null,
                        )
                        mainScope.launch {
                            try {
                                val saved = if (editing == null) {
                                    AdminApiClient.createIdentity(req)
                                } else {
                                    AdminApiClient.updateIdentity(editing.id, req)
                                }
                                props.onSaved(saved)
                            } catch (e: Throwable) {
                                submitError = e.message ?: "Failed to save identity."
                            } finally {
                                saving = false
                            }
                        }
                    }
                    +(when {
                        saving -> "Saving…"
                        editing == null -> "Add Identity"
                        else -> "Save Changes"
                    })
                }
            }
        }
    }

    CameraCaptureModal {
        isOpen = cameraOpen
        fieldLabel = "Portrait"
        aspectPortrait = true
        onClose = { cameraOpen = false }
        onCaptured = { rawBase64, _, previewDataUri ->
            portraitNewBase64 = rawBase64
            portraitPreviewUrl = previewDataUri
            portraitCleared = false
            cameraOpen = false
        }
    }
}

private fun ChildrenBuilder.renderCollapsibleSection(
    title: String,
    isOpen: Boolean,
    customized: Boolean,
    showAutoBadge: Boolean,
    onToggle: () -> Unit,
    content: ChildrenBuilder.() -> Unit,
) {
    div {
        css {
            background = Color("#0f172a")
            border = Border(1.px, LineStyle.solid, Color("#334155"))
            borderRadius = 10.px
            overflow = Overflow.hidden
        }
        button {
            type = "button".unsafeCast<ButtonType>()
            css {
                width = 100.pct
                background = Color("transparent")
                border = None.none
                padding = Padding(10.px, 14.px)
                display = Display.flex
                justifyContent = JustifyContent.spaceBetween
                alignItems = AlignItems.center
                cursor = Cursor.pointer
                color = Color("#e2e8f0")
                fontSize = 13.px
                fontWeight = FontWeight.bold
                hover { background = Color("rgba(51, 65, 85, 0.35)") }
            }
            onClick = { onToggle() }
            span { +(if (isOpen) "▾ $title" else "▸ $title") }
            if (showAutoBadge) {
                span {
                    css {
                        fontSize = 10.px
                        fontWeight = FontWeight.bold
                        padding = Padding(2.px, 8.px)
                        borderRadius = 999.px
                        background = Color(if (customized) "#064e3b" else "#1e293b")
                        color = Color(if (customized) "#6ee7b7" else "#64748b")
                        border = Border(1.px, LineStyle.solid, Color(if (customized) "#059669" else "#334155"))
                    }
                    +(if (customized) "Customized" else "Auto-filled")
                }
            }
        }
        if (isOpen) {
            div {
                css {
                    padding = Padding(12.px, 14.px)
                    borderTop = Border(1.px, LineStyle.solid, Color("#1e293b"))
                }
                content()
            }
        }
    }
}

private fun ChildrenBuilder.renderTextField(
    labelText: String,
    currentValue: String,
    placeholderText: String,
    onValueChange: (String) -> Unit,
) {
    div {
        css { display = Display.flex; flexDirection = FlexDirection.column; gap = 4.px }
        label { css { fieldLabelStyle() }; +labelText }
        input {
            type = "text".unsafeCast<InputType>()
            value = currentValue
            placeholder = placeholderText
            css { modalInputStyle() }
            onChange = { onValueChange(it.target.unsafeCast<HTMLInputElement>().value) }
        }
    }
}

private fun ChildrenBuilder.renderAutoSelectField(
    labelText: String,
    selectedValue: String,
    autoLabel: String,
    options: List<Pair<String, String>>,
    onValueChange: (String) -> Unit,
) {
    div {
        css { display = Display.flex; flexDirection = FlexDirection.column; gap = 4.px }
        label { css { fieldLabelStyle() }; +labelText }
        select {
            value = selectedValue
            css {
                modalInputStyle()
                color = Color(if (selectedValue.isEmpty()) "#64748b" else "#f1f5f9")
            }
            onChange = { onValueChange(it.target.unsafeCast<HTMLSelectElement>().value) }
            option { value = ""; +"Auto ($autoLabel)" }
            options.forEach { (optVal, optLabel) ->
                option { key = optVal; value = optVal; +optLabel }
            }
        }
    }
}

private fun PropertiesBuilder.mediaCardStyle() {
    background = Color("#0f172a")
    border = Border(1.px, LineStyle.solid, Color("#334155"))
    borderRadius = 10.px
    padding = 12.px
    display = Display.flex
    flexDirection = FlexDirection.column
    gap = 10.px
}

private fun PropertiesBuilder.sectionGridStyle() {
    display = Display.grid
    gridTemplateColumns = "repeat(auto-fit, minmax(170px, 1fr))".unsafeCast<GridTemplateColumns>()
    gap = 10.px
}

private fun PropertiesBuilder.fieldLabelStyle() {
    fontSize = 11.px
    fontWeight = FontWeight.bold
    color = Color("#cbd5e1")
}

private fun PropertiesBuilder.modalInputStyle() {
    background = Color("#0f172a")
    color = Color("#f1f5f9")
    border = Border(1.px, LineStyle.solid, Color("#475569"))
    borderRadius = 8.px
    padding = Padding(8.px, 10.px)
    fontSize = 13.px
    boxSizing = BoxSizing.borderBox
    width = 100.pct
    "&::placeholder" {
        color = Color("#64748b")
        opacity = number(1.0)
    }
}

private fun PropertiesBuilder.modalOutlineButtonStyle() {
    background = Color("#0f172a")
    color = Color("#e2e8f0")
    border = Border(1.px, LineStyle.solid, Color("#475569"))
    borderRadius = 6.px
    padding = Padding(6.px, 10.px)
    fontSize = 12.px
    fontWeight = FontWeight.bold
    cursor = Cursor.pointer
    hover { borderColor = Color("#3b82f6") }
}
