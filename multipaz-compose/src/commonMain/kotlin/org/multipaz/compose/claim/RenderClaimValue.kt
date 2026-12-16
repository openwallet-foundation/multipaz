package org.multipaz.compose.claim

import kotlinx.coroutines.CancellationException
import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.size
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import org.jetbrains.compose.resources.stringResource
import org.multipaz.claim.Claim
import org.multipaz.claim.MdocClaim
import org.multipaz.claim.JsonClaim
import org.multipaz.documenttype.DocumentAttributeType
import org.multipaz.util.fromBase64Url
import kotlinx.datetime.TimeZone
import kotlinx.serialization.json.boolean
import kotlinx.serialization.json.jsonPrimitive
import org.multipaz.compose.decodeImage
import org.multipaz.multipaz_compose.generated.resources.Res
import org.multipaz.multipaz_compose.generated.resources.claim_value_boolean_false
import org.multipaz.multipaz_compose.generated.resources.claim_value_boolean_true


/**
 * A composable for displaying a claim.
 *
 * This will be shown as textual information (See [Claim.render] for details) except for claims
 * with [Claim.attribute] set to [DocumentAttributeType.Picture] which will be rendered as images.
 *
 * @param claim the claim to render.
 * @param timeZone the time zone to use for rendering dates and times.
 * @param imageSize size to use for images.
 * @param modifier a [Modifier]
 */
@Composable
fun RenderClaimValue(
    claim: Claim,
    timeZone: TimeZone = TimeZone.currentSystemDefault(),
    imageSize: Dp = 150.dp,
    modifier: Modifier = Modifier
) {
    Column(
        modifier.fillMaxWidth()
    ) {
        if (claim.attribute?.type == DocumentAttributeType.Picture) {
            val img = try {
                val bytes = when (claim) {
                    is MdocClaim -> claim.value.asBstr.toByteArray()
                    is JsonClaim -> claim.value.jsonPrimitive.content.fromBase64Url().toByteArray()
                }
                decodeImage(bytes)
            } catch (err: Exception) {
                if (err is CancellationException) throw err
                Text(
                    text = "Image decoding: $err",
                    color = MaterialTheme.colorScheme.error,
                    style = MaterialTheme.typography.bodyMedium
                )
                null
            }
            if (img != null) {
                Image(
                    bitmap = img,
                    contentDescription = null,
                    alignment = Alignment.TopStart,
                    modifier = Modifier.fillMaxWidth().size(imageSize),
                )
            }
        } else {
            val str = if (claim.attribute?.type == DocumentAttributeType.Boolean) {
                val boolVal = runCatching {
                    when (claim) {
                        is MdocClaim -> claim.value.asBoolean
                        is JsonClaim -> claim.value.jsonPrimitive.boolean
                    }
                }.getOrNull()
                if (boolVal != null) {
                    stringResource(
                        if (boolVal) Res.string.claim_value_boolean_true else Res.string.claim_value_boolean_false
                    )
                } else {
                    claim.render(timeZone)
                }
            } else {
                claim.render(timeZone)
            }
            Text(
                text = str,
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}
