package org.multipaz.compose.viewers

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.KeyboardArrowDown
import androidx.compose.material.icons.filled.KeyboardArrowUp
import androidx.compose.material.icons.outlined.ContentCopy
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.io.bytestring.decodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import org.jetbrains.compose.resources.pluralStringResource
import org.jetbrains.compose.resources.stringResource
import org.multipaz.compose.items.SegmentedItemContainer
import org.multipaz.compose.items.SegmentedItemList
import org.multipaz.multipaz_compose.generated.resources.Res
import org.multipaz.multipaz_compose.generated.resources.jwt_viewer_copy
import org.multipaz.multipaz_compose.generated.resources.jwt_viewer_disclosure_item
import org.multipaz.multipaz_compose.generated.resources.jwt_viewer_disclosure_item_with_name
import org.multipaz.multipaz_compose.generated.resources.jwt_viewer_disclosures
import org.multipaz.multipaz_compose.generated.resources.jwt_viewer_header
import org.multipaz.multipaz_compose.generated.resources.jwt_viewer_issuer_signed_jwt
import org.multipaz.multipaz_compose.generated.resources.jwt_viewer_jwt_size
import org.multipaz.multipaz_compose.generated.resources.jwt_viewer_key_binding_jwt
import org.multipaz.multipaz_compose.generated.resources.jwt_viewer_multisigned_jwt_size
import org.multipaz.multipaz_compose.generated.resources.jwt_viewer_parse_error
import org.multipaz.multipaz_compose.generated.resources.jwt_viewer_payload
import org.multipaz.multipaz_compose.generated.resources.jwt_viewer_protected_header
import org.multipaz.multipaz_compose.generated.resources.jwt_viewer_raw_token
import org.multipaz.multipaz_compose.generated.resources.jwt_viewer_sd_jwt_kb_size
import org.multipaz.multipaz_compose.generated.resources.jwt_viewer_sd_jwt_size
import org.multipaz.multipaz_compose.generated.resources.jwt_viewer_signature
import org.multipaz.multipaz_compose.generated.resources.jwt_viewer_signature_item
import org.multipaz.multipaz_compose.generated.resources.jwt_viewer_signature_item_with_client_id
import org.multipaz.multipaz_compose.generated.resources.jwt_viewer_signatures
import org.multipaz.multipaz_compose.generated.resources.jwt_viewer_unprotected_header
import org.multipaz.multipaz_compose.generated.resources.jwt_viewer_unsigned
import org.multipaz.util.DEFAULT_MAX_JSON_DEPTH
import org.multipaz.util.fromBase64Url
import org.multipaz.util.parseToJsonElementBounded

internal data class JwtParts(
    val headerPrettyJson: String,
    val payloadPrettyJson: String,
    val signature: String?,
)

internal data class DisclosurePart(
    val index: Int,
    val claimName: String?,
    val prettyJson: String,
    val rawBase64Url: String,
)

internal data class JwsSignaturePart(
    val index: Int,
    val clientId: String?,
    val protectedHeaderPrettyJson: String?,
    val unprotectedHeaderPrettyJson: String?,
    val signature: String?,
)

internal sealed interface ParsedJwtToken {
    data class StandardJwt(
        val jwt: JwtParts,
        val rawToken: String,
    ) : ParsedJwtToken

    data class JwsJson(
        val payloadPrettyJson: String,
        val signatures: List<JwsSignaturePart>,
        val rawTokenPrettyJson: String,
    ) : ParsedJwtToken

    data class SdJwtToken(
        val issuerJwt: JwtParts,
        val disclosures: List<DisclosurePart>,
        val keyBindingJwt: JwtParts?,
        val rawToken: String,
    ) : ParsedJwtToken

    data class ParseError(
        val message: String,
        val rawToken: String,
    ) : ParsedJwtToken
}

private fun parseJwtParts(jwtString: String): JwtParts {
    val parts = jwtString.split(".")
    require(parts.size in 2..3) { "JWT must have 2 or 3 dot-separated parts (found ${parts.size})" }
    val headerJson = parts[0].fromBase64Url().decodeToString()
    val payloadJson = parts[1].fromBase64Url().decodeToString()
    val signature = parts.getOrNull(2)?.ifEmpty { null }
    return JwtParts(
        headerPrettyJson = prettyPrintJson(headerJson),
        payloadPrettyJson = prettyPrintJson(payloadJson),
        signature = signature,
    )
}

private fun parseJwsSignatureEntry(
    index: Int,
    entry: JsonObject,
): JwsSignaturePart {
    val sigPrimitive = entry["signature"] as? JsonPrimitive
    require(sigPrimitive != null && sigPrimitive.isString) {
        "Signature entry #$index missing string 'signature'"
    }
    val signature = sigPrimitive.content.ifEmpty { null }

    val protectedHeaderPrettyJson: String?
    val clientId: String?
    val protectedElem = entry["protected"]
    if (protectedElem != null) {
        val protectedPrimitive = protectedElem as? JsonPrimitive
        require(protectedPrimitive != null && protectedPrimitive.isString) {
            "Signature entry #$index 'protected' must be a base64url string"
        }
        val headerJson = protectedPrimitive.content.fromBase64Url().decodeToString()
        protectedHeaderPrettyJson = prettyPrintJson(headerJson)
        clientId = try {
            val headerObj = Json.parseToJsonElementBounded(
                headerJson,
                maxDepth = DEFAULT_MAX_JSON_DEPTH,
            ) as? JsonObject
            val clientIdPrim = headerObj?.get("client_id") as? JsonPrimitive
            if (clientIdPrim != null && clientIdPrim.isString && clientIdPrim.content.isNotEmpty()) {
                clientIdPrim.content
            } else {
                null
            }
        } catch (_: Exception) {
            null
        }
    } else {
        protectedHeaderPrettyJson = null
        clientId = null
    }

    val unprotectedElem = entry["header"]
    val unprotectedHeaderPrettyJson = if (unprotectedElem != null) {
        val unprotectedObj = unprotectedElem as? JsonObject
            ?: throw IllegalArgumentException("Signature entry #$index 'header' must be a JSON object")
        prettyPrintJson(unprotectedObj)
    } else {
        null
    }

    return JwsSignaturePart(
        index = index,
        clientId = clientId,
        protectedHeaderPrettyJson = protectedHeaderPrettyJson,
        unprotectedHeaderPrettyJson = unprotectedHeaderPrettyJson,
        signature = signature,
    )
}

private fun parseJwsJson(jwsObj: JsonObject): ParsedJwtToken.JwsJson {
    val payloadPrimitive = jwsObj["payload"] as? JsonPrimitive
    require(payloadPrimitive != null && payloadPrimitive.isString) {
        "JWS JSON object missing base64url 'payload'"
    }
    val payloadJson = payloadPrimitive.content.fromBase64Url().decodeToString()
    val payloadPrettyJson = prettyPrintJson(payloadJson)

    val signatures = if (jwsObj.containsKey("signatures")) {
        val sigArray = jwsObj["signatures"] as? JsonArray
            ?: throw IllegalArgumentException("'signatures' must be a JSON array")
        require(sigArray.isNotEmpty()) { "'signatures' must not be empty" }
        sigArray.mapIndexed { index, element ->
            val entry = element as? JsonObject
                ?: throw IllegalArgumentException("Signature entry #$index must be a JSON object")
            parseJwsSignatureEntry(index, entry)
        }
    } else {
        listOf(parseJwsSignatureEntry(0, jwsObj))
    }

    return ParsedJwtToken.JwsJson(
        payloadPrettyJson = payloadPrettyJson,
        signatures = signatures,
        rawTokenPrettyJson = prettyPrintJson(jwsObj),
    )
}

internal fun parseJwtToken(rawTokenString: String): ParsedJwtToken {
    val trimmed = rawTokenString.trim()
    return try {
        when {
            trimmed.startsWith("{") -> {
                val jwsObj = Json.parseToJsonElementBounded(
                    trimmed,
                    maxDepth = DEFAULT_MAX_JSON_DEPTH,
                ) as? JsonObject ?: throw IllegalArgumentException("JWS JSON must be a JSON object")
                parseJwsJson(jwsObj)
            }
            !trimmed.contains("~") -> {
                val jwtParts = parseJwtParts(trimmed)
                ParsedJwtToken.StandardJwt(jwt = jwtParts, rawToken = trimmed)
            }
            else -> {
                val tildeParts = trimmed.split("~")
                val issuerJwtParts = parseJwtParts(tildeParts[0])

                val endsWithTilde = trimmed.endsWith("~")
                val disclosureStrings = if (endsWithTilde) {
                    tildeParts.drop(1).dropLast(1).filter { it.isNotEmpty() }
                } else {
                    tildeParts.subList(1, tildeParts.lastIndex).filter { it.isNotEmpty() }
                }

                val disclosures = disclosureStrings.mapIndexed { index, discB64 ->
                    val decodedText = try {
                        discB64.fromBase64Url().decodeToString()
                    } catch (_: Exception) {
                        discB64
                    }
                    val prettyJson = prettyPrintJson(decodedText)
                    val claimName = try {
                        val element = Json.parseToJsonElementBounded(
                            decodedText,
                            maxDepth = DEFAULT_MAX_JSON_DEPTH,
                        )
                        if (element is JsonArray && element.size >= 3) {
                            val secondElem = element[1]
                            if (secondElem is JsonPrimitive && secondElem.isString) {
                                secondElem.content
                            } else {
                                null
                            }
                        } else {
                            null
                        }
                    } catch (_: Exception) {
                        null
                    }
                    DisclosurePart(
                        index = index,
                        claimName = claimName,
                        prettyJson = prettyJson,
                        rawBase64Url = discB64,
                    )
                }

                val kbJwtParts = if (!endsWithTilde && tildeParts.last().isNotEmpty()) {
                    parseJwtParts(tildeParts.last())
                } else {
                    null
                }

                ParsedJwtToken.SdJwtToken(
                    issuerJwt = issuerJwtParts,
                    disclosures = disclosures,
                    keyBindingJwt = kbJwtParts,
                    rawToken = trimmed,
                )
            }
        }
    } catch (e: Exception) {
        ParsedJwtToken.ParseError(
            message = e.message ?: "Failed to parse token",
            rawToken = trimmed,
        )
    }
}

@Composable
private fun PlainCodeBox(
    text: String,
    modifier: Modifier = Modifier,
) {
    val horizontalScrollState = rememberScrollState()

    SegmentedItemList(modifier = modifier) {
        SegmentedItemContainer {
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(horizontalScrollState)
            ) {
                SelectionContainer {
                    Text(
                        text = text,
                        fontFamily = FontFamily.Monospace,
                        fontSize = 13.sp,
                        lineHeight = 18.sp,
                        color = MaterialTheme.colorScheme.onSurface,
                    )
                }
            }
        }
    }
}

@Composable
private fun SectionHeading(
    title: String,
    modifier: Modifier = Modifier,
) {
    Text(
        text = title,
        style = MaterialTheme.typography.titleMedium,
        color = MaterialTheme.colorScheme.onSurface,
        modifier = modifier.padding(top = 8.dp, bottom = 4.dp),
    )
}

@Composable
private fun SubSectionHeading(
    title: String,
    modifier: Modifier = Modifier,
    textToCopy: String? = null,
) {
    @Suppress("DEPRECATION")
    val clipboardManager = LocalClipboardManager.current

    Row(
        modifier = modifier
            .fillMaxWidth()
            .padding(bottom = 4.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text(
            text = title,
            style = MaterialTheme.typography.titleSmall,
            color = MaterialTheme.colorScheme.onSurface,
            modifier = Modifier.weight(1f),
        )
        if (textToCopy != null) {
            IconButton(
                onClick = {
                    clipboardManager.setText(AnnotatedString(textToCopy))
                },
                modifier = Modifier.size(28.dp),
            ) {
                Icon(
                    imageVector = Icons.Outlined.ContentCopy,
                    contentDescription = stringResource(Res.string.jwt_viewer_copy),
                    modifier = Modifier.size(14.dp),
                    tint = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
    }
}

@Composable
private fun JwtPartsView(jwt: JwtParts) {
    SubSectionHeading(
        title = stringResource(Res.string.jwt_viewer_header),
        textToCopy = jwt.headerPrettyJson,
    )
    JsonCodeBox(jwt.headerPrettyJson)
    Spacer(modifier = Modifier.height(12.dp))

    SubSectionHeading(
        title = stringResource(Res.string.jwt_viewer_payload),
        textToCopy = jwt.payloadPrettyJson,
    )
    JsonCodeBox(jwt.payloadPrettyJson)
    Spacer(modifier = Modifier.height(12.dp))

    SubSectionHeading(
        title = stringResource(Res.string.jwt_viewer_signature),
        textToCopy = jwt.signature,
    )
    PlainCodeBox(jwt.signature ?: stringResource(Res.string.jwt_viewer_unsigned))
}

/**
 * Embedded viewer that parses and displays a JWT, SD-JWT / SD-JWT+KB, or RFC 7515 JWS JSON
 * Serialization token (compact, General, or Flattened) with syntax-highlighted sections and
 * per-section copy buttons.
 *
 * The caller owns vertical scrolling; this composable does not attach a vertical scroll modifier.
 *
 * @param jwtString the compact JWS/JWT, SD-JWT, or JWS JSON Serialization string.
 * @param modifier a [Modifier].
 * @param showSize whether to show the UTF-8 byte size header above the parsed sections.
 * @param showRawToken whether to show the collapsible raw token section at the bottom.
 */
@Composable
fun JwtViewer(
    jwtString: String,
    modifier: Modifier = Modifier,
    showSize: Boolean = true,
    showRawToken: Boolean = true,
) {
    val parsedToken = remember(jwtString) {
        parseJwtToken(jwtString)
    }
    val byteCount = remember(jwtString, showSize) {
        if (showSize) jwtString.encodeToByteArray().size else 0
    }
    JwtViewerContent(
        parsedToken = parsedToken,
        rawCopyString = jwtString,
        byteCount = byteCount,
        modifier = modifier,
        showSize = showSize,
        showRawToken = showRawToken,
    )
}

/**
 * Embedded viewer that parses and displays an RFC 7515 JWS JSON Serialization [JsonObject] with
 * decoded payload, per-signature headers and signatures, and syntax highlighting.
 *
 * The caller owns vertical scrolling; this composable does not attach a vertical scroll modifier.
 *
 * @param jwsJson the [JsonObject] in General or Flattened JWS JSON Serialization form.
 * @param modifier a [Modifier].
 * @param showSize whether to show the compact UTF-8 byte size header above the parsed sections.
 * @param showRawToken whether to show the collapsible raw token section at the bottom.
 */
@Composable
fun JwtViewer(
    jwsJson: JsonObject,
    modifier: Modifier = Modifier,
    showSize: Boolean = true,
    showRawToken: Boolean = true,
) {
    val compactJson = remember(jwsJson) {
        Json.encodeToString(JsonObject.serializer(), jwsJson)
    }
    val parsedToken = remember(jwsJson) {
        try {
            parseJwsJson(jwsJson)
        } catch (e: Exception) {
            ParsedJwtToken.ParseError(
                message = e.message ?: "Failed to parse JWS JSON",
                rawToken = prettyPrintJson(jwsJson),
            )
        }
    }
    val byteCount = remember(compactJson, showSize) {
        if (showSize) compactJson.encodeToByteArray().size else 0
    }
    JwtViewerContent(
        parsedToken = parsedToken,
        rawCopyString = compactJson,
        byteCount = byteCount,
        modifier = modifier,
        showSize = showSize,
        showRawToken = showRawToken,
    )
}

@Composable
private fun JwtViewerContent(
    parsedToken: ParsedJwtToken,
    rawCopyString: String,
    byteCount: Int,
    modifier: Modifier,
    showSize: Boolean,
    showRawToken: Boolean,
) {
    @Suppress("DEPRECATION")
    val clipboardManager = LocalClipboardManager.current

    Column(
        modifier = modifier.fillMaxWidth()
    ) {
        if (showSize) {
            val formattedSize = remember(byteCount) { formatNumberWithCommas(byteCount) }
            val sizeText = when (parsedToken) {
                is ParsedJwtToken.SdJwtToken -> {
                    if (parsedToken.keyBindingJwt != null) {
                        pluralStringResource(Res.plurals.jwt_viewer_sd_jwt_kb_size, byteCount, formattedSize)
                    } else {
                        pluralStringResource(Res.plurals.jwt_viewer_sd_jwt_size, byteCount, formattedSize)
                    }
                }
                is ParsedJwtToken.JwsJson -> {
                    if (parsedToken.signatures.size > 1) {
                        pluralStringResource(Res.plurals.jwt_viewer_multisigned_jwt_size, byteCount, formattedSize)
                    } else {
                        pluralStringResource(Res.plurals.jwt_viewer_jwt_size, byteCount, formattedSize)
                    }
                }
                else -> pluralStringResource(Res.plurals.jwt_viewer_jwt_size, byteCount, formattedSize)
            }
            Text(
                text = sizeText,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(bottom = 8.dp),
            )
        }

        when (parsedToken) {
            is ParsedJwtToken.StandardJwt -> {
                JwtPartsView(parsedToken.jwt)
            }

            is ParsedJwtToken.JwsJson -> {
                SubSectionHeading(
                    title = stringResource(Res.string.jwt_viewer_payload),
                    textToCopy = parsedToken.payloadPrettyJson,
                )
                JsonCodeBox(parsedToken.payloadPrettyJson)

                Spacer(modifier = Modifier.height(20.dp))
                SectionHeading(
                    stringResource(Res.string.jwt_viewer_signatures, parsedToken.signatures.size)
                )
                Spacer(modifier = Modifier.height(4.dp))

                for (sig in parsedToken.signatures) {
                    val sigTitle = if (sig.clientId != null) {
                        stringResource(
                            Res.string.jwt_viewer_signature_item_with_client_id,
                            sig.index + 1,
                            sig.clientId,
                        )
                    } else {
                        stringResource(
                            Res.string.jwt_viewer_signature_item,
                            sig.index + 1,
                        )
                    }
                    if (parsedToken.signatures.size > 1 || sig.clientId != null) {
                        SectionHeading(sigTitle)
                        Spacer(modifier = Modifier.height(4.dp))
                    }
                    if (sig.protectedHeaderPrettyJson != null) {
                        SubSectionHeading(
                            title = stringResource(Res.string.jwt_viewer_protected_header),
                            textToCopy = sig.protectedHeaderPrettyJson,
                        )
                        JsonCodeBox(sig.protectedHeaderPrettyJson)
                        Spacer(modifier = Modifier.height(12.dp))
                    }
                    if (sig.unprotectedHeaderPrettyJson != null) {
                        SubSectionHeading(
                            title = stringResource(Res.string.jwt_viewer_unprotected_header),
                            textToCopy = sig.unprotectedHeaderPrettyJson,
                        )
                        JsonCodeBox(sig.unprotectedHeaderPrettyJson)
                        Spacer(modifier = Modifier.height(12.dp))
                    }
                    SubSectionHeading(
                        title = stringResource(Res.string.jwt_viewer_signature),
                        textToCopy = sig.signature,
                    )
                    PlainCodeBox(sig.signature ?: stringResource(Res.string.jwt_viewer_unsigned))
                    Spacer(modifier = Modifier.height(12.dp))
                }
            }

            is ParsedJwtToken.SdJwtToken -> {
                SectionHeading(stringResource(Res.string.jwt_viewer_issuer_signed_jwt))
                Spacer(modifier = Modifier.height(4.dp))
                JwtPartsView(parsedToken.issuerJwt)

                if (parsedToken.disclosures.isNotEmpty()) {
                    Spacer(modifier = Modifier.height(20.dp))
                    SectionHeading(
                        stringResource(Res.string.jwt_viewer_disclosures, parsedToken.disclosures.size)
                    )
                    Spacer(modifier = Modifier.height(4.dp))

                    for (disclosure in parsedToken.disclosures) {
                        val disclosureTitle = if (disclosure.claimName != null) {
                            stringResource(
                                Res.string.jwt_viewer_disclosure_item_with_name,
                                disclosure.index + 1,
                                disclosure.claimName,
                            )
                        } else {
                            stringResource(
                                Res.string.jwt_viewer_disclosure_item,
                                disclosure.index + 1,
                            )
                        }
                        SubSectionHeading(
                            title = disclosureTitle,
                            textToCopy = disclosure.prettyJson,
                        )
                        JsonCodeBox(disclosure.prettyJson)
                        Spacer(modifier = Modifier.height(12.dp))
                    }
                }

                if (parsedToken.keyBindingJwt != null) {
                    Spacer(modifier = Modifier.height(20.dp))
                    SectionHeading(stringResource(Res.string.jwt_viewer_key_binding_jwt))
                    Spacer(modifier = Modifier.height(4.dp))
                    JwtPartsView(parsedToken.keyBindingJwt)
                }
            }

            is ParsedJwtToken.ParseError -> {
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(8.dp))
                        .background(MaterialTheme.colorScheme.errorContainer)
                        .padding(12.dp),
                ) {
                    Text(
                        text = "${stringResource(Res.string.jwt_viewer_parse_error)}: ${parsedToken.message}",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onErrorContainer,
                    )
                }
                Spacer(modifier = Modifier.height(12.dp))

                SubSectionHeading(
                    title = stringResource(Res.string.jwt_viewer_raw_token),
                    textToCopy = parsedToken.rawToken,
                )
                PlainCodeBox(parsedToken.rawToken)
            }
        }

        if (showRawToken && parsedToken !is ParsedJwtToken.ParseError) {
            Spacer(modifier = Modifier.height(16.dp))
            var isRawTokenExpanded by rememberSaveable { mutableStateOf(false) }
            val rawCopyText = (parsedToken as? ParsedJwtToken.JwsJson)?.rawTokenPrettyJson ?: rawCopyString
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(vertical = 4.dp),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Row(
                    modifier = Modifier
                        .weight(1f)
                        .clip(RoundedCornerShape(8.dp))
                        .clickable { isRawTokenExpanded = !isRawTokenExpanded }
                        .padding(vertical = 4.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        text = stringResource(Res.string.jwt_viewer_raw_token),
                        style = MaterialTheme.typography.titleSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    Spacer(modifier = Modifier.width(4.dp))
                    Icon(
                        imageVector = if (isRawTokenExpanded) {
                            Icons.Default.KeyboardArrowUp
                        } else {
                            Icons.Default.KeyboardArrowDown
                        },
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                IconButton(
                    onClick = {
                        clipboardManager.setText(AnnotatedString(rawCopyText))
                    },
                    modifier = Modifier.size(28.dp),
                ) {
                    Icon(
                        imageVector = Icons.Outlined.ContentCopy,
                        contentDescription = stringResource(Res.string.jwt_viewer_copy),
                        modifier = Modifier.size(14.dp),
                        tint = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
            if (isRawTokenExpanded) {
                if (parsedToken is ParsedJwtToken.JwsJson) {
                    JsonCodeBox(parsedToken.rawTokenPrettyJson)
                } else {
                    PlainCodeBox(rawCopyString)
                }
            }
        }
    }
}
