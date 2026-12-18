package org.multipaz.testapp

import kotlinx.io.bytestring.encodeToByteString
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import org.multipaz.documenttype.DocumentTypeRepository
import org.multipaz.sdjwt.VerifiedDelegatedSdJwt
import kotlinx.serialization.json.JsonObject
import org.multipaz.util.toBase64Url
import org.multipaz.utopia.knowntypes.DelegateTransaction
import org.multipaz.utopia.knowntypes.ap2DelegateCannedRequest
import org.multipaz.verification.OpenID4VPPresentmentRecord
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull

class ResponseDelegationPolicyTest {
    private val repository = DocumentTypeRepository().apply { addTransactionType(DelegateTransaction) }

    private val unexpectedDelegation = VerifiedDelegatedSdJwt(JsonObject(emptyMap()), emptyList(), null)

    private fun record(transactions: List<String>) = OpenID4VPPresentmentRecord(
        vpToken = "{}",
        vpRequest = buildJsonObject {
            put("transaction_data", JsonArray(transactions.map { JsonPrimitive(it) }))
        }.toString(),
        mdocSessionTranscript = null,
    )

    @Test
    fun ordinaryRequestRefusesDelegation() {
        val policy = ResponseDelegationPolicy.fromRequest(record(emptyList()), repository)
        assertNull(policy.policy)
        policy.checkResponse("cred1", delegation = null)
        assertFailsWith<IllegalStateException> { policy.checkResponse("cred1", delegation = unexpectedDelegation) }
    }

    @Test
    fun ap2AllowsOnlyRequestedQueriesAndRequiresDelegation() {
        val transactions = ap2DelegateCannedRequest().transactionData.map {
            it.getSerializedJson(listOf("payment")).encodeToByteString().toBase64Url()
        }
        val policy = ResponseDelegationPolicy.fromRequest(record(transactions), repository)
        assertEquals(true, policy.policy?.allowOpenDelegation)
        assertEquals(true, policy.policy?.allowMultipleDelegatePayloads)
        policy.checkResponse("identity", delegation = null)
        assertFailsWith<IllegalStateException> { policy.checkResponse("identity", delegation = unexpectedDelegation) }
        assertFailsWith<IllegalStateException> { policy.checkResponse(null, delegation = unexpectedDelegation) }
        assertFailsWith<IllegalStateException> { policy.checkResponse("payment", delegation = null) }
    }

    @Test
    fun terminalSingleMandateKeepsTheRecordPolicyRestricted() {
        val terminal = """{"type":"delegate","format":"dc+sd-jwt","credential_ids":["terminal"],
            "delegate_payload":[{"vct":"mandate.payment.open.1","exp":1821496085}]}"""
        val policy = ResponseDelegationPolicy.fromRequest(
            record(listOf(terminal.encodeToByteString().toBase64Url())), repository,
        )
        assertEquals(false, policy.policy?.allowOpenDelegation)
        assertEquals(false, policy.policy?.allowMultipleDelegatePayloads)
    }

    @Test
    fun transactionDataMustContainNonEmptyStrings() {
        for (bad in listOf(JsonPrimitive(1), JsonPrimitive(""))) {
            val request = OpenID4VPPresentmentRecord(
                vpToken = "{}",
                vpRequest = buildJsonObject { put("transaction_data", JsonArray(listOf(bad))) }.toString(),
                mdocSessionTranscript = null,
            )
            assertFailsWith<IllegalArgumentException> { ResponseDelegationPolicy.fromRequest(request, repository) }
        }
    }

    @Test
    fun transactionsCannotEnableDelegationWithoutRepository() {
        val transactions = ap2DelegateCannedRequest().transactionData.map {
            it.getSerializedJson(listOf("payment")).encodeToByteString().toBase64Url()
        }
        assertFailsWith<IllegalArgumentException> {
            ResponseDelegationPolicy.fromRequest(record(transactions), null)
        }
    }
}
