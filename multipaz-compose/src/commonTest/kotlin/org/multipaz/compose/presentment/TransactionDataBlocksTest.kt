package org.multipaz.compose.presentment

import kotlinx.coroutines.test.runTest
import kotlinx.io.bytestring.ByteString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.jsonObject
import org.multipaz.cbor.DataItem
import org.multipaz.credential.Credential
import org.multipaz.documenttype.TransactionType
import org.multipaz.documenttype.TransactionUserInput
import org.multipaz.document.buildDocumentStore
import org.multipaz.mdoc.credential.KeylessMdocCredential
import org.multipaz.openid.dcql.DcqlQuery
import org.multipaz.presentment.PresentmentCredentialMatch
import org.multipaz.presentment.PresentmentCredentialMatchSourceOpenID4VP
import org.multipaz.presentment.TransactionData
import org.multipaz.presentment.TransactionProtocol
import org.multipaz.prompt.TransactionDataRenderer
import org.multipaz.prompt.TransactionDataRendererRepository
import org.multipaz.securearea.SecureAreaRepository
import org.multipaz.storage.ephemeral.EphemeralStorage
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class TransactionDataBlocksTest {

    private object TypeA : TransactionType<String>(displayName = "A", identifier = "com.example.a")
    private object TypeB : TransactionType<String>(displayName = "B", identifier = "com.example.b")

    private fun item(type: TransactionType<String>, payload: String) = TransactionData(
        type = type,
        payload = payload,
        protocol = TransactionProtocol.OPENID4VP,
        rawBytes = ByteString(payload.encodeToByteArray()),
    )

    private val rendererA = TransactionDataRendererCompose(summary = { })

    private val repositoryA = TransactionDataRendererRepository().apply {
        addRenderer(TypeA.identifier, rendererA)
    }

    @Test
    fun withoutRepositoryEveryItemIsBuiltInInRequestOrder() {
        val items = listOf(item(TypeA, "a1"), item(TypeB, "b1"), item(TypeA, "a2"))

        val blocks = transactionDataBlocks(items, transactionDataRendererRepository = null)

        assertEquals(items.map { TransactionDataBlock.BuiltIn(it) }, blocks)
    }

    @Test
    fun typeWithoutRendererIsBuiltIn() {
        val items = listOf(item(TypeB, "b1"), item(TypeB, "b2"))

        val blocks = transactionDataBlocks(items, transactionDataRendererRepository = repositoryA)

        assertEquals(items.map { TransactionDataBlock.BuiltIn(it) }, blocks)
    }

    @Test
    fun registeredTypeIsDrawnOnceWithAllItsItems() {
        val a1 = item(TypeA, "a1")
        val a2 = item(TypeA, "a2")

        val blocks = transactionDataBlocks(listOf(a1, a2), transactionDataRendererRepository = repositoryA)

        assertEquals(listOf(TransactionDataBlock.Wallet(TypeA.identifier, listOf(a1, a2), rendererA)), blocks)
    }

    @Test
    fun walletGroupTakesThePlaceOfItsFirstItem() {
        val b1 = item(TypeB, "b1")
        val a1 = item(TypeA, "a1")
        val b2 = item(TypeB, "b2")
        val a2 = item(TypeA, "a2")

        val blocks = transactionDataBlocks(listOf(b1, a1, b2, a2), transactionDataRendererRepository = repositoryA)

        assertEquals(
            listOf(
                TransactionDataBlock.BuiltIn(b1),
                TransactionDataBlock.Wallet(TypeA.identifier, listOf(a1, a2), rendererA),
                TransactionDataBlock.BuiltIn(b2),
            ),
            blocks
        )
    }

    @Test
    fun rendererForAnotherToolkitKeepsBuiltInRendering() {
        val swiftUiLike = object : TransactionDataRenderer() {}
        val repository = TransactionDataRendererRepository().apply {
            addRenderer(TypeA.identifier, swiftUiLike)
        }
        val a1 = item(TypeA, "a1")

        val blocks = transactionDataBlocks(listOf(a1), transactionDataRendererRepository = repository)

        assertEquals(listOf(TransactionDataBlock.BuiltIn(a1)), blocks)
    }

    @Test
    fun repositoryCanChooseRendererPerIdentifier() {
        val rendererB = TransactionDataRendererCompose(summary = { })
        val looked = mutableListOf<String>()
        val repository = object : TransactionDataRendererRepository() {
            override fun getRenderer(identifier: String): TransactionDataRenderer? {
                looked.add(identifier)
                return if (identifier == TypeB.identifier) rendererB else null
            }
        }
        val a1 = item(TypeA, "a1")
        val b1 = item(TypeB, "b1")

        val blocks = transactionDataBlocks(listOf(a1, b1), transactionDataRendererRepository = repository)

        assertEquals(
            listOf(
                TransactionDataBlock.BuiltIn(a1),
                TransactionDataBlock.Wallet(TypeB.identifier, listOf(b1), rendererB),
            ),
            blocks
        )
        assertEquals(listOf(TypeA.identifier, TypeB.identifier), looked)
    }

    private object AcceptanceType : TransactionType<String>(
        displayName = "Acceptance",
        identifier = "com.example.acceptance",
    ) {
        override val requiresUserAcceptance: Boolean = true

        override fun isUserInputAccepted(userInput: TransactionUserInput?): Boolean =
            userInput is AcceptanceInput && userInput.accepted
    }

    private data class AcceptanceInput(val accepted: Boolean = false) : TransactionUserInput() {
        override fun generateMdocResponseElements(
            transactionData: TransactionData<*>,
            credential: Credential
        ): Map<String, DataItem> = emptyMap()

        override fun generateSdJwtResponseClaims(
            transactionData: TransactionData<*>,
            credential: Credential
        ): Map<String, JsonElement> = emptyMap()
    }

    private suspend fun match(vararg transactions: TransactionData<*>): PresentmentCredentialMatch {
        val storage = EphemeralStorage()
        val documentStore = buildDocumentStore(
            storage = storage,
            secureAreaRepository = SecureAreaRepository.Builder().build()
        ) {}
        val document = documentStore.createDocument(displayName = "Test Document")
        return PresentmentCredentialMatch(
            credential = KeylessMdocCredential.create(
                document = document,
                asReplacementForIdentifier = null,
                domain = "test",
                docType = "com.example.doctype",
            ),
            claims = emptyMap(),
            source = PresentmentCredentialMatchSourceOpenID4VP(
                DcqlQuery.fromJson(
                    Json.parseToJsonElement(
                        """
                            {
                              "credentials": [
                                {
                                  "id": "cred1",
                                  "format": "mso_mdoc",
                                  "meta": { "doctype_value": "com.example.doctype" },
                                  "claims": [
                                    { "path": ["com.example.namespace", "element"] }
                                  ]
                                }
                              ]
                            }
                        """.trimIndent()
                    ).jsonObject
                ).credentialQueries.first()
            ),
            transactionData = transactions.toList(),
        )
    }

    @Test
    fun continueIsBlockedUntilAcceptanceIsCollected() = runTest {
        val acceptedMatch = match(
            item(AcceptanceType, "statement"),
            item(TypeB, "b1"),
        )
        val plainMatch = match(item(TypeB, "b1"))

        // No input collected: blocked, also when the map has no entry for the match at all,
        // which is what happens when no renderer is registered or on the first composition.
        assertFalse(transactionsAllowContinue(listOf(acceptedMatch), emptyMap()))
        assertFalse(transactionsAllowContinue(listOf(acceptedMatch), buildMap {
            put(acceptedMatch, emptyMap<String, TransactionUserInput>())
        }))

        // An explicit non-accepting input is blocked, an accepting one allows continuing.
        assertFalse(transactionsAllowContinue(listOf(acceptedMatch), buildMap {
            put(
                acceptedMatch,
                mapOf(AcceptanceType.identifier to AcceptanceInput(accepted = false))
            )
        }))
        assertTrue(transactionsAllowContinue(listOf(acceptedMatch), buildMap {
            put(
                acceptedMatch,
                mapOf(AcceptanceType.identifier to AcceptanceInput(accepted = true))
            )
        }))

        // Types without an acceptance requirement never block.
        assertTrue(transactionsAllowContinue(listOf(plainMatch), emptyMap()))

        // Every match in the selection must allow continuing.
        assertFalse(
            transactionsAllowContinue(listOf(plainMatch, acceptedMatch), buildMap {
                put(plainMatch, emptyMap<String, TransactionUserInput>())
            })
        )
    }
}
