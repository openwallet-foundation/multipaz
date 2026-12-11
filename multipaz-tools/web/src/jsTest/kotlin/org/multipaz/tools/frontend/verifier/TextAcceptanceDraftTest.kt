package org.multipaz.tools.frontend.verifier

import kotlinx.coroutines.test.runTest
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.Cdn
import org.multipaz.cbor.CdnGeneratorOptions
import org.multipaz.cbor.Simple
import org.multipaz.documenttype.ISO_18013_TRANSACTION_DATA_NAMESPACE
import org.multipaz.tools.frontend.verifier.openid4vp.buildTextAcceptanceTransactionDataDraft
import org.multipaz.utopia.knowntypes.TextAcceptanceTransaction
import org.multipaz.util.toHex
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

class TextAcceptanceDraftTest {
    private val payload = TextAcceptanceTransaction.Payload(
        summary = " I accept the work order. ",
        text = "First line\r\nSecond line.",
    )

    @Test
    fun buildersPreserveRequestText() {
        val cbor = buildTextAcceptanceTransactionCbor(payload.summary, payload.text)
        assertEquals(payload, TextAcceptanceTransaction.parseIso18013Request(cbor))

        val draft = buildTextAcceptanceTransactionDataDraft(payload.summary, payload.text, listOf("pid"))
        assertEquals(TextAcceptanceTransaction.identifier, draft.type)
        assertEquals(listOf("pid"), draft.credentialIds)
        assertEquals(payload, TextAcceptanceTransaction.parseOpenId4VpRequest(draft.jsonPayload))
    }

    @Test
    fun buildersRejectInvalidRequests() {
        for ((summary, text) in listOf(
            "" to "Valid text",
            "Valid summary" to "",
            "Valid summary" to "bad\rtext",
        )) {
            assertFailsWith<IllegalArgumentException> {
                buildTextAcceptanceTransactionCbor(summary, text)
            }
            assertFailsWith<IllegalArgumentException> {
                buildTextAcceptanceTransactionDataDraft(summary, text, listOf("pid"))
            }
        }
    }

    @Test
    fun isoWorkbenchRejectsDuplicateTextAcceptance() = runTest {
        fun entry(text: String): TransactionDataEntryConfig {
            val cbor = buildTextAcceptanceTransactionCbor(payload.summary, text)
            return TransactionDataEntryConfig(
                typeIdentifier = TextAcceptanceTransaction.identifier,
                displayName = "Text acceptance",
                cborHex = Cbor.encode(cbor).toHex(),
                cdnText = Cdn.encode(cbor, CdnGeneratorOptions.Pretty),
            )
        }
        val first = entry(payload.text)
        val second = entry("Different statement")
        val document = DocRequestConfig(
            docType = "org.example.document",
            namespaces = listOf(
                NamespaceConfig(
                    ISO_18013_TRANSACTION_DATA_NAMESPACE,
                    listOf(DataElementConfig(TextAcceptanceTransaction.identifier)),
                )
            ),
            transactionData = listOf(first),
        )
        val config = DeviceRequestConfig(
            docRequests = listOf(document),
            readerAuthAllKeyRefs = emptyList(),
        )
        val built = buildSignedDeviceRequest(config, Simple.NULL, emptyList()) {
            error("No reader authentication requested")
        }
        val requestPayload = built.deviceRequest.docRequests.single().docRequestInfo!!
            .transactionData!!.data.getValue(TextAcceptanceTransaction.identifier)
        assertEquals(payload, TextAcceptanceTransaction.parseIso18013Request(requestPayload))

        val duplicates = config.copy(docRequests = listOf(document.copy(transactionData = listOf(first, second))))
        assertFailsWith<IllegalArgumentException> {
            buildSignedDeviceRequest(duplicates, Simple.NULL, emptyList()) {
                error("No reader authentication requested")
            }
        }
        assertFailsWith<IllegalArgumentException> {
            buildUnsignedDeviceRequestFallbackCdn(duplicates, emptyList())
        }
    }
}
