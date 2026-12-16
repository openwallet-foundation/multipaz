package org.multipaz.testapp.ui

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import org.multipaz.compose.scrollbar.ColumnWithScrollbar
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.dp
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.CborInt
import org.multipaz.cose.Cose
import org.multipaz.cose.CoseNumberLabel
import org.multipaz.credential.SecureAreaBoundCredential
import org.multipaz.crypto.Algorithm
import org.multipaz.mdoc.credential.MdocCredential
import org.multipaz.sdjwt.credential.SdJwtVcCredential
import org.multipaz.compose.document.DocumentModel
import org.multipaz.util.toBase64Url
import kotlinx.coroutines.launch
import org.multipaz.compose.datetime.formattedDateTime
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.text.AnnotatedString
import org.multipaz.revocation.RevocationChecker
import org.multipaz.trustmanagement.TrustManagerInterface
import org.multipaz.util.Logger
import org.multipaz.util.toHex

private const val TAG = "CredentialViewerScreen"

@Composable
fun CredentialViewerScreen(
    documentModel: DocumentModel,
    revocationChecker: RevocationChecker,
    issuerTrustManager: TrustManagerInterface,
    documentId: String,
    credentialId: String,
    showToast: (message: String) -> Unit,
    onViewCertificateChain: (encodedCertificateData: String) -> Unit,
    onViewCredentialClaims: (documentId: String, credentialId: String) -> Unit,
    onCredentialDelete: (documentId: String, credentialId: String) -> Unit
) {
    val coroutineScope = rememberCoroutineScope()
    @Suppress("DEPRECATION")
    val clipboardManager = LocalClipboardManager.current
    val documentInfos = documentModel.documentInfos.collectAsState().value
    val documentInfo = documentInfos.find { it.document.identifier == documentId }
    val credentialInfo = documentInfo?.credentialInfos?.find { it.credential.identifier == credentialId  }

    ColumnWithScrollbar(
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        if (credentialInfo == null) {
            Text("No credential for documentId $documentId credentialId $credentialId")
        } else {
            KeyValuePairText("Class", credentialInfo.credential::class.simpleName.toString())
            KeyValuePairText("Identifier", credentialInfo.credential.identifier)
            KeyValuePairText("Domain", credentialInfo.credential.domain)
            KeyValuePairText("Certified", if (credentialInfo.credential.isCertified) "Yes" else "No")
            if (credentialInfo.credential.isCertified) {
                KeyValuePairText(
                    "Valid From",
                    formattedDateTime(credentialInfo.credential.validFrom)
                )
                KeyValuePairText(
                    "Valid Until",
                    formattedDateTime(credentialInfo.credential.validUntil)
                )
                val issuerProvidedDataBytes = credentialInfo.credential.issuerProvidedData.toByteArray()
                KeyValuePairText(
                    keyText = "Issuer provided data",
                    valueText = buildAnnotatedString {
                        withStyle(style = SpanStyle(color = MaterialTheme.colorScheme.secondary)) {
                            append("${issuerProvidedDataBytes.size} bytes. Click to copy")
                        }
                    },
                    modifier = Modifier.clickable {
                        val hexString = issuerProvidedDataBytes.toHex()
                        clipboardManager.setText(AnnotatedString(hexString))
                        Logger.iHex(TAG, "Issuer-provided data", issuerProvidedDataBytes)
                        showToast("Copied issuer-provided data to clipboard")
                    }
                )
                KeyValuePairText("Usage Count", credentialInfo.credential.usageCount.toString())
                RevocationStatusSection(revocationChecker, issuerTrustManager, credentialInfo.credential)
                when (credentialInfo.credential) {
                    is MdocCredential -> {
                        val issuerSigned = Cbor.decode(credentialInfo.credential.issuerProvidedData)
                        val issuerAuth = issuerSigned["issuerAuth"].asCoseSign1
                        val msoBytes = issuerAuth.payload!!
                        KeyValuePairText(
                            keyText = "MSO size",
                            valueText = buildAnnotatedString {
                                withStyle(style = SpanStyle(color = MaterialTheme.colorScheme.secondary)) {
                                    append("${msoBytes.size} bytes. Click to copy")
                                }
                            },
                            modifier = Modifier.clickable {
                                val hexString = msoBytes.toHex()
                                clipboardManager.setText(AnnotatedString(hexString))
                                Logger.iHex(TAG, "MSO", msoBytes.toByteArray())
                                showToast("Copied MSO to clipboard")
                            }
                        )
                        KeyValuePairText(
                            "ISO mdoc DocType",
                            (credentialInfo.credential as MdocCredential).docType
                        )
                        val issuerAuthAlgItem = issuerAuth.protectedHeaders[CoseNumberLabel(Cose.COSE_LABEL_ALG)]
                        val issuerAuthAlgText = if (issuerAuthAlgItem is CborInt) {
                            val algId = issuerAuthAlgItem.asNumber
                            if (algId in Int.MIN_VALUE..Int.MAX_VALUE) {
                                try {
                                    val alg = Algorithm.fromCoseAlgorithmIdentifier(algId.toInt())
                                    "${alg.name} (${alg.description})"
                                } catch (_: IllegalArgumentException) {
                                    "Unknown COSE alg ($algId)"
                                }
                            } else {
                                "Unknown COSE alg ($algId)"
                            }
                        } else {
                            "Unknown"
                        }
                        KeyValuePairText("Issuer Auth Algorithm", issuerAuthAlgText)
                        KeyValuePairText(
                            keyText = "ISO mdoc DS Key Certificate",
                            valueText = buildAnnotatedString {
                                withStyle(style = SpanStyle(color = MaterialTheme.colorScheme.secondary)) {
                                    append("Click for details")
                                }
                            },
                            modifier = Modifier.clickable {
                                coroutineScope.launch {
                                    val certChain =
                                        issuerAuth.unprotectedHeaders[
                                            CoseNumberLabel(Cose.COSE_LABEL_X5CHAIN)
                                        ]!!.asX509CertChain
                                    onViewCertificateChain(
                                        Cbor.encode(certChain.toDataItem()).toByteArray().toBase64Url()
                                    )
                                }
                            }
                        )
                        val keyAuthorizationsText = try {
                            val mso = (credentialInfo.credential as MdocCredential).mso
                            if (mso.deviceKey == null) {
                                AnnotatedString("Keyless (no device key)")
                            } else {
                                val authorizedNamespaces = mso.deviceKeyAuthorizedNamespaces
                                val authorizedDataElements = mso.deviceKeyAuthorizedDataElements
                                if (authorizedNamespaces.isEmpty() && authorizedDataElements.isEmpty()) {
                                    AnnotatedString("None")
                                } else {
                                    buildAnnotatedString {
                                        var firstSection = true
                                        if (authorizedNamespaces.isNotEmpty()) {
                                            firstSection = false
                                            withStyle(SpanStyle(fontWeight = FontWeight.SemiBold)) {
                                                append("Namespaces:")
                                            }
                                            for (ns in authorizedNamespaces) {
                                                append("\n• $ns")
                                            }
                                        }
                                        if (authorizedDataElements.isNotEmpty()) {
                                            if (!firstSection) {
                                                append("\n\n")
                                            }
                                            withStyle(SpanStyle(fontWeight = FontWeight.SemiBold)) {
                                                append("Data Elements:")
                                            }
                                            for ((ns, elements) in authorizedDataElements) {
                                                append("\n• $ns:")
                                                for (elem in elements) {
                                                    append("\n  - $elem")
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        } catch (e: Throwable) {
                            Logger.w(TAG, "Error getting MSO key authorizations", e)
                            AnnotatedString("Error parsing MSO")
                        }
                        KeyValuePairText(
                            keyText = "Key Authorizations",
                            valueText = keyAuthorizationsText
                        )
                    }

                    is SdJwtVcCredential -> {
                        KeyValuePairText(
                            "Verifiable Credential Type",
                            (credentialInfo.credential as SdJwtVcCredential).vct
                        )
                        // TODO: Show cert chain for key used to sign issuer-signed data. Involves
                        //  getting this over the network as specified in section 5 "JWT VC Issuer Metadata"
                        //  of https://datatracker.ietf.org/doc/draft-ietf-oauth-sd-jwt-vc/ ... how annoying
                    }
                }
            }

            if (credentialInfo.credential is SecureAreaBoundCredential) {
                KeyValuePairText(
                    "Secure Area",
                    (credentialInfo.credential as SecureAreaBoundCredential).secureArea.displayName
                )
                KeyValuePairText(
                    "Secure Area Identifier",
                    (credentialInfo.credential as SecureAreaBoundCredential).secureArea.identifier
                )
                KeyValuePairText(
                    "Device Key Algorithm",
                    credentialInfo.keyInfo!!.algorithm.description
                )
                KeyValuePairText("Device Key Invalidated",
                    buildAnnotatedString {
                        if (credentialInfo.keyInvalidated) {
                            withStyle(style = SpanStyle(
                                fontWeight = FontWeight.Bold,
                                color = MaterialTheme.colorScheme.error
                            )) {
                                append("YES")
                            }
                        } else {
                            append("No")
                        }
                    })
                KeyValuePairText(
                    keyText = "Device Key Attestation",
                    valueText = buildAnnotatedString {
                        withStyle(style = SpanStyle(color = MaterialTheme.colorScheme.secondary)) {
                            append("Click for details")
                        }
                    },
                    modifier = Modifier.clickable {
                        coroutineScope.launch {
                            val attestation = (credentialInfo.credential as SecureAreaBoundCredential).getAttestation()
                            if (attestation.certChain != null) {
                                onViewCertificateChain(
                                    Cbor.encode(attestation.certChain!!.toDataItem()).toByteArray().toBase64Url()
                                )
                            } else {
                                showToast("No attestation for Device Key")
                            }
                        }
                    }
                )
            } else {
                KeyValuePairText("Secure Area", "N/A")
            }

            if (credentialInfo.credential.isCertified) {
                KeyValuePairText(
                    keyText = "Claims",
                    valueText = buildAnnotatedString {
                        withStyle(style = SpanStyle(color = MaterialTheme.colorScheme.secondary)) {
                            append("Click for details")
                        }
                    },
                    modifier = Modifier.clickable {
                        coroutineScope.launch {
                            onViewCredentialClaims(documentId, credentialId)
                        }
                    }
                )
            }
        }
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(vertical = 8.dp, horizontal = 10.dp),
            horizontalArrangement = Arrangement.spacedBy(16.dp)
        ) {
            Button(
                modifier = Modifier.weight(1.0f),
                onClick = {
                    credentialInfo?.let {
                        onCredentialDelete(
                            credentialInfo.credential.document.identifier,
                            credentialInfo.credential.identifier
                        )
                    }
                },
                colors = ButtonDefaults.buttonColors(
                    containerColor = Color.Red,
                    contentColor = Color.White
                )
            ) {
                Text(
                    modifier = Modifier.padding(vertical = 8.dp),
                    text = "Delete credential"
                )
            }
        }
    }
}
