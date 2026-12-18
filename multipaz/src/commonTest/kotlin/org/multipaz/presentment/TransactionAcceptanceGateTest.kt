package org.multipaz.presentment

import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runTest
import kotlinx.io.bytestring.ByteString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.buildCborMap
import org.multipaz.cbor.toDataItem
import org.multipaz.credential.Credential
import org.multipaz.documenttype.ISO_18013_TRANSACTION_DATA_NAMESPACE
import org.multipaz.documenttype.SdJwtDelegation
import org.multipaz.documenttype.TransactionType
import org.multipaz.documenttype.TransactionUserInput
import org.multipaz.documenttype.checkTransactionsPresentable
import org.multipaz.mdoc.request.DocRequest
import org.multipaz.openid.OpenID4VP
import org.multipaz.openid.dcql.DcqlQuery
import org.multipaz.sdjwt.DelegatePayload
import org.multipaz.sdjwt.credential.SdJwtVcCredential
import kotlin.test.Test
import kotlin.test.assertContains
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Tests for the fail-closed acceptance gate: presentment must refuse to generate transaction
 * evidence for a type that requires user acceptance unless the wallet collected an accepting
 * input, and must refuse more than one transaction of such a type.
 */
class TransactionAcceptanceGateTest {

    private val harness = DocumentStoreTestHarness()

    private fun runTestWithSetup(block: suspend TestScope.() -> Unit) = runTest {
        harness.initialize()
        harness.provisionStandardDocuments()
        block()
    }

    private fun transactionData(payload: GateAcceptanceTransaction.Payload) = TransactionData(
        type = GateAcceptanceTransaction,
        payload = payload,
        protocol = TransactionProtocol.OPENID4VP,
        rawBytes = ByteString(payload.statement.encodeToByteArray()),
    )

    private suspend fun credentialMatch(
        transactions: List<TransactionData<GateAcceptanceTransaction.Payload>>,
        transactionUserInput: Map<String, TransactionUserInput> = emptyMap(),
        protocol: TransactionProtocol = TransactionProtocol.OPENID4VP,
    ): PresentmentCredentialMatch {
        val source = when (protocol) {
            TransactionProtocol.OPENID4VP -> {
                val query = DcqlQuery.fromJson(
                    Json.parseToJsonElement(
                        """
                            {
                              "credentials": [
                                {
                                  "id": "cred1",
                                  "format": "mso_mdoc",
                                  "meta": { "doctype_value": "org.iso.18013.5.1.mDL" },
                                  "claims": [
                                    { "path": ["org.iso.18013.5.1", "family_name"] }
                                  ]
                                }
                              ]
                            }
                        """.trimIndent()
                    ).jsonObject
                )
                PresentmentCredentialMatchSourceOpenID4VP(query.credentialQueries.first())
            }
            TransactionProtocol.ISO_18013_5 -> PresentmentCredentialMatchSourceIso18013(
                DocRequest(
                    "org.iso.18013.5.1.mDL",
                    emptyMap(),
                    null,
                    0,
                    null,
                    buildCborMap { },
                )
            )
        }
        return PresentmentCredentialMatch(
            credential = harness.docMdl.getCredentials().first(),
            claims = emptyMap(),
            source = source,
            transactionData = transactions,
            transactionUserInput = transactionUserInput,
        )
    }

    private suspend fun sdJwtCredential(): SdJwtVcCredential =
        harness.provisionSdJwtVc(
            displayName = "PID",
            vct = "urn:eudi:pid:1",
            data = listOf("family_name" to JsonPrimitive("Mustermann")),
        ).getCredentials().first() as SdJwtVcCredential

    @Test
    fun mdocResponseRequiresAcceptance() = runTestWithSetup {
        val match = credentialMatch(
            listOf(transactionData(GateAcceptanceTransaction.Payload("first")))
        )
        val error = assertFailsWith<IllegalStateException> { computeTransactionResponse(match) }
        val message = error.message.orEmpty()
        assertTrue(
            GateAcceptanceTransaction.identifier in message,
            "Expected the refusal to name the transaction type, got: $message"
        )
        assertTrue(
            "requires the holder" in message,
            "Expected the refusal to say acceptance is required, got: $message"
        )
    }

    @Test
    fun mdocResponseWithAcceptedInputSucceeds() = runTestWithSetup {
        val payload = GateAcceptanceTransaction.Payload("first")
        val match = credentialMatch(
            transactions = listOf(transactionData(payload)),
            transactionUserInput = mapOf(
                GateAcceptanceTransaction.identifier to
                    GateAcceptanceTransaction.UserInput(accepted = true)
            ),
        )
        val response = computeTransactionResponse(match)
        val elements = response.data[GateAcceptanceTransaction.identifier]
        assertEquals(payload.statement, elements?.get("statement")?.asTstr)
        assertTrue(
            elements.orEmpty().containsKey("transactionDataHash"),
            "Expected the transaction data hash in the response"
        )
    }

    @Test
    fun mdocResponseWithUnacceptedInputIsRefused() = runTestWithSetup {
        val match = credentialMatch(
            transactions = listOf(transactionData(GateAcceptanceTransaction.Payload("first"))),
            transactionUserInput = mapOf(
                GateAcceptanceTransaction.identifier to
                    GateAcceptanceTransaction.UserInput(accepted = false)
            ),
        )
        assertFailsWith<IllegalStateException> { computeTransactionResponse(match) }
    }

    @Test
    fun iso18013MdocResponseRequiresAcceptance() = runTestWithSetup {
        val match = credentialMatch(
            transactions = listOf(transactionData(GateAcceptanceTransaction.Payload("first"))),
            protocol = TransactionProtocol.ISO_18013_5,
        )
        assertFailsWith<IllegalStateException> { computeTransactionResponse(match) }
    }

    @Test
    fun iso18013MdocResponseWithAcceptedInputSucceeds() = runTestWithSetup {
        val payload = GateAcceptanceTransaction.Payload("first")
        val match = credentialMatch(
            transactions = listOf(transactionData(payload)),
            transactionUserInput = mapOf(
                GateAcceptanceTransaction.identifier to
                    GateAcceptanceTransaction.UserInput(accepted = true)
            ),
            protocol = TransactionProtocol.ISO_18013_5,
        )
        val response = computeTransactionResponse(match)
        val elements = response.data[ISO_18013_TRANSACTION_DATA_NAMESPACE]
            ?.get(GateAcceptanceTransaction.identifier)
        assertEquals(payload.statement, elements?.get("statement")?.asTstr)
    }

    @Test
    fun sdJwtResponseRequiresAcceptance() = runTestWithSetup {
        assertFailsWith<IllegalStateException> {
            OpenID4VP.processTransactions(
                credential = sdJwtCredential(),
                transactionData = listOf(transactionData(GateAcceptanceTransaction.Payload("first"))),
                transactionUserInput = emptyMap(),
            )
        }
    }

    @Test
    fun sdJwtResponseWithAcceptedInputSucceeds() = runTestWithSetup {
        val response = OpenID4VP.processTransactions(
            credential = sdJwtCredential(),
            transactionData = listOf(transactionData(GateAcceptanceTransaction.Payload("first"))),
            transactionUserInput = mapOf(
                GateAcceptanceTransaction.identifier to
                    GateAcceptanceTransaction.UserInput(accepted = true)
            ),
        )
        val statement = (response[GateAcceptanceTransaction.identifier] as JsonObject)
            .let { it["statement"]!!.jsonPrimitive.content }
        assertEquals("first", statement)
    }

    @Test
    fun defaultDelegationRequiresAcceptance() = runTestWithSetup {
        val transaction = transactionData(GateAcceptanceTransaction.Payload("first"))
        val credential = sdJwtCredential() as Credential
        assertFailsWith<IllegalStateException> {
            transaction.generateSdJwtDelegation(credential, null)
        }
        assertFailsWith<IllegalStateException> {
            transaction.generateSdJwtDelegation(credential, GateAcceptanceTransaction.UserInput(false))
        }
        assertNull(transaction.generateSdJwtDelegation(
            credential, GateAcceptanceTransaction.UserInput(true)
        ))
    }

    @Test
    fun delegationOverrideIsNotCalledWithoutAcceptance() = runTestWithSetup {
        var calls = 0
        val type = object : TransactionType<String>("Acceptance", "test.delegation.acceptance") {
            override val requiresUserAcceptance = true
            override fun isUserInputAccepted(userInput: TransactionUserInput?): Boolean =
                userInput is GateAcceptanceTransaction.UserInput && userInput.accepted

            override suspend fun generateSdJwtDelegation(
                transactionData: TransactionData<String>,
                credential: Credential,
                userInput: TransactionUserInput?,
            ): SdJwtDelegation? {
                calls++
                return null
            }
        }
        val transaction = TransactionData(
            type = type,
            payload = "statement",
            protocol = TransactionProtocol.OPENID4VP,
            rawBytes = ByteString("statement".encodeToByteArray()),
        )
        val credential = sdJwtCredential() as Credential
        for (input in listOf(emptyMap(), mapOf(type.identifier to GateAcceptanceTransaction.UserInput(false)))) {
            assertFailsWith<IllegalStateException> {
                requestedSdJwtDelegation(credential, listOf(transaction), input)
            }
            assertEquals(0, calls)
        }
        assertNull(requestedSdJwtDelegation(
            credential, listOf(transaction),
            mapOf(type.identifier to GateAcceptanceTransaction.UserInput(true))
        ))
        assertEquals(1, calls)
    }

    @Test
    fun duplicateAcceptanceRequiringTransactionIsRefused() = runTestWithSetup {
        val transactions = listOf(
            transactionData(GateAcceptanceTransaction.Payload("first")),
            transactionData(GateAcceptanceTransaction.Payload("second")),
        )
        val acceptedInput = mapOf(
            GateAcceptanceTransaction.identifier to
                GateAcceptanceTransaction.UserInput(accepted = true)
        )
        val error = assertFailsWith<IllegalStateException> {
            checkTransactionsPresentable(transactions, acceptedInput)
        }
        assertTrue(
            "more than one" in error.message.orEmpty(),
            "Expected the refusal to mention the duplicate, got: ${error.message}"
        )
        // Also refused on the full presentment paths, even with the acceptance collected.
        assertFailsWith<IllegalStateException> {
            computeTransactionResponse(credentialMatch(transactions, acceptedInput))
        }
        assertFailsWith<IllegalStateException> {
            OpenID4VP.processTransactions(
                credential = sdJwtCredential(),
                transactionData = transactions,
                transactionUserInput = acceptedInput,
            )
        }
    }

    @Test
    fun multipleDelegatingItemsShareOneAcceptance() = runTestWithSetup {
        val type = delegatingType(SdJwtDelegation(listOf(
            DelegatePayload.fromJsonObject(JsonObject(mapOf("permission" to JsonPrimitive("buy"))))
        )))
        val transactions = listOf("checkout", "payment").map {
            TransactionData(type, it, TransactionProtocol.OPENID4VP, ByteString(it.encodeToByteArray()))
        }
        assertEquals(transactions, validateTransactionRequests(mapOf("cred1" to transactions)).getValue("cred1"))
        val accepted = mapOf(type.identifier to GateAcceptanceTransaction.UserInput(true))
        checkTransactionsPresentable(transactions, accepted)
        val delegation = requestedSdJwtDelegation(sdJwtCredential() as Credential, transactions, accepted)
        assertEquals(2, delegation!!.delegatePayloads.size)
        for (input in listOf(emptyMap(), mapOf(type.identifier to GateAcceptanceTransaction.UserInput(false)))) {
            assertFailsWith<IllegalStateException> { checkTransactionsPresentable(transactions, input) }
        }
    }

    @Test
    fun preConsentRejectsMultipleNonDelegatingAcceptanceItems() = runTest {
        val transactions = listOf("first", "second").map {
            transactionData(GateAcceptanceTransaction.Payload(it))
        }
        assertFailsWith<IllegalArgumentException> {
            validateTransactionRequests(mapOf("cred1" to transactions))
        }
    }

    @Test
    fun requestedDelegationValidatesTypesThatSkipPreConsentValidation() = runTestWithSetup {
        val credential = sdJwtCredential() as Credential
        for (delegation in listOf(
            SdJwtDelegation(emptyList()),
            SdJwtDelegation(listOf(DelegatePayload.fromJsonObject(
                JsonObject(mapOf("_sd_alg" to JsonPrimitive("sha-256")))
            ))),
        )) {
            val type = delegatingType(delegation)
            val transaction = TransactionData(
                type, "payload", TransactionProtocol.OPENID4VP, ByteString("payload".encodeToByteArray())
            )
            val validated = validateTransactionRequests(mapOf("cred1" to listOf(transaction))).getValue("cred1")
            val error = assertFailsWith<IllegalStateException> {
                requestedSdJwtDelegation(
                    credential, validated, mapOf(type.identifier to GateAcceptanceTransaction.UserInput(true))
                )
            }
            assertTrue(error.cause is IllegalArgumentException)
        }
    }

    @Test
    fun duplicateTransactionResponseClaimsAreRefused() = runTestWithSetup {
        val credential = sdJwtCredential()
        val type = object : TransactionType<String>("Delegation", "test.response") {
            override val delegates = true

            override suspend fun generateSdJwtResponseClaims(
                transactionData: TransactionData<String>,
                credential: Credential,
                userInput: TransactionUserInput?,
                docRequestId: Int?,
            ): Map<String, JsonElement> = mapOf("answer" to JsonPrimitive(transactionData.payload))
        }
        val first = TransactionData(type, "first", TransactionProtocol.OPENID4VP, ByteString(1))
        val second = TransactionData(type, "second", TransactionProtocol.OPENID4VP, ByteString(2))
        val singleResponse = OpenID4VP.processTransactions(credential, listOf(first), emptyMap())
        assertEquals(JsonPrimitive("first"), singleResponse.getValue(type.identifier).jsonObject["answer"])
        assertFailsWith<IllegalStateException> {
            OpenID4VP.processTransactions(credential, listOf(first, second), emptyMap())
        }
    }

    private fun delegatingType(delegation: SdJwtDelegation) =
        object : TransactionType<String>("Delegation", "test.delegation") {
            override val delegates = true
            override val requiresUserAcceptance = true
            override fun isUserInputAccepted(userInput: TransactionUserInput?) =
                userInput is GateAcceptanceTransaction.UserInput && userInput.accepted

            override suspend fun generateSdJwtDelegation(
                transactionData: TransactionData<String>,
                credential: Credential,
                userInput: TransactionUserInput?,
            ) = delegation
        }

    @Test
    fun transactionsWithoutAcceptanceRequirementStillPresent() = runTestWithSetup {
        // The gate must not affect types that do not require acceptance, such as a payment
        // confirmation collected without any user input.
        val transaction = TransactionData(
            type = NoAcceptanceTransaction,
            payload = "payload",
            protocol = TransactionProtocol.OPENID4VP,
            rawBytes = ByteString("payload".encodeToByteArray()),
        )
        checkTransactionsPresentable(listOf(transaction), emptyMap())
        assertContains(
            OpenID4VP.processTransactions(
                credential = sdJwtCredential(),
                transactionData = listOf(transaction),
                transactionUserInput = emptyMap(),
            ).keys,
            "transaction_data_hashes",
        )
    }
}

/**
 * A transaction type requiring explicit acceptance, mirroring the contract of
 * `TextAcceptanceTransaction` without depending on `multipaz-utopia`.
 */
private object GateAcceptanceTransaction : TransactionType<GateAcceptanceTransaction.Payload>(
    displayName = "Gate acceptance",
    identifier = "org.multipaz.test.gate_acceptance",
) {
    data class Payload(val statement: String)

    data class UserInput(val accepted: Boolean = false) : TransactionUserInput() {
        override fun generateMdocResponseElements(
            transactionData: TransactionData<*>,
            credential: Credential
        ): Map<String, DataItem> = emptyMap()

        override fun generateSdJwtResponseClaims(
            transactionData: TransactionData<*>,
            credential: Credential
        ): Map<String, JsonElement> = emptyMap()
    }

    override val requiresUserAcceptance: Boolean = true

    override fun isUserInputAccepted(userInput: TransactionUserInput?): Boolean =
        userInput is UserInput && userInput.accepted

    override fun serializeIso18013Request(payload: Payload): DataItem = buildCborMap {
        put("statement", payload.statement)
    }

    override fun parseIso18013Request(dataItem: DataItem): Payload =
        Payload(dataItem["statement"].asTstr)

    override suspend fun generateMdocResponseElements(
        transactionData: TransactionData<Payload>,
        credential: Credential,
        userInput: TransactionUserInput?,
        docRequestId: Int?
    ): Map<String, DataItem> = buildMap {
        putAll(super.generateMdocResponseElements(transactionData, credential, userInput, docRequestId))
        put("statement", transactionData.payload.statement.toDataItem())
    }

    override suspend fun generateSdJwtResponseClaims(
        transactionData: TransactionData<Payload>,
        credential: Credential,
        userInput: TransactionUserInput?,
        docRequestId: Int?
    ): Map<String, JsonElement> = buildMap {
        putAll(super.generateSdJwtResponseClaims(transactionData, credential, userInput, docRequestId))
        put("statement", JsonPrimitive(transactionData.payload.statement))
    }
}

/** A transaction type that does not require acceptance, like a payment confirmation. */
private object NoAcceptanceTransaction : TransactionType<String>(
    displayName = "No acceptance",
    identifier = "org.multipaz.test.no_acceptance",
) {
    override fun serializeIso18013Request(payload: String): DataItem = buildCborMap {
        put("statement", payload)
    }

    override fun parseIso18013Request(dataItem: DataItem): String = dataItem["statement"].asTstr
}
