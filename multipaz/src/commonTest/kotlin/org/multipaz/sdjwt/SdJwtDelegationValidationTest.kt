package org.multipaz.sdjwt

import kotlinx.io.bytestring.encodeToByteString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonObject
import org.multipaz.crypto.Algorithm
import org.multipaz.documenttype.SdJwtDelegation
import org.multipaz.util.toBase64Url
import kotlin.test.Test
import kotlin.test.assertFailsWith

class SdJwtDelegationValidationTest {
    private val terminal = JsonObject(mapOf("vct" to JsonPrimitive("mandate.test")))
    private val continuing = Json.parseToJsonElement(
        """{"vct":"mandate.test","cnf":{"jwk":{"kty":"EC","crv":"P-256",
            "x":"r-WKiCQPFDhr5NXvy71dAgN73kF3rgqiXZUETu_16JU",
            "y":"3Cb9VmU5GZIwXfm7IxzjNP2FJMjmW6pIkv4PM8uA_ps"}}}"""
    ).jsonObject

    private fun encoded(content: JsonObject) =
        DelegatePayload.fromArrayDisclosure("""["salt",$content]""".encodeToByteString().toBase64Url())

    @Test
    fun onlyHashAlgorithmsAreAllowedForDelegationDigests() {
        val payloads = listOf(DelegatePayload.fromJsonObject(terminal))
        SdJwtDelegation(payloads, digestAlgorithm = Algorithm.SHA384).requireValid()
        assertFailsWith<IllegalArgumentException> {
            SdJwtDelegation(payloads, digestAlgorithm = Algorithm.ESP256).requireValid()
        }
    }

    @Test
    fun disclosureRequiresStringSaltAndClaimName() {
        for (json in listOf("[123,{}]", "[null,{}]", "[\"salt\",123,{}]", "[\"salt\",null,{}]")) {
            assertFailsWith<IllegalArgumentException> {
                Disclosure.fromDisclosureString(json.encodeToByteString().toBase64Url())
            }
        }
        Disclosure.fromDisclosureString("[\"salt\",\"field\",{}]".encodeToByteString().toBase64Url())
    }

    @Test
    fun emptyPayloadsAreRejected() {
        assertFailsWith<IllegalArgumentException> { SdJwtDelegation(emptyList()).requireValid() }
    }

    @Test
    fun sdAlgIsRejectedInBothPayloadForms() {
        val content = JsonObject(terminal + ("_sd_alg" to JsonPrimitive("sha-256")))
        for (payload in listOf(DelegatePayload.fromJsonObject(content), encoded(content))) {
            assertFailsWith<IllegalArgumentException> { SdJwtDelegation(listOf(payload)).requireValid() }
        }
        SdJwtDelegation(listOf(DelegatePayload.fromJsonObject(terminal))).requireValid()
        SdJwtDelegation(listOf(encoded(terminal))).requireValid()
    }

    @Test
    fun repeatedDisclosuresAreRejectedWithinAndAcrossPayloads() {
        val disclosure = """["salt","merchant","shop"]""".encodeToByteString().toBase64Url()
        val one = DelegatePayload.fromJsonObject(terminal, disclosures = listOf(disclosure))
        SdJwtDelegation(listOf(one)).requireValid()
        for (payloads in listOf(
            listOf(DelegatePayload.fromJsonObject(terminal, disclosures = listOf(disclosure, disclosure))),
            listOf(one, one),
            listOf(encoded(terminal), encoded(terminal)),
            listOf(one, DelegatePayload.fromArrayDisclosure(
                """["other-salt",$terminal]""".encodeToByteString().toBase64Url(),
                disclosures = listOf(disclosure),
            )),
        )) {
            assertFailsWith<IllegalArgumentException> { SdJwtDelegation(payloads).requireValid() }
        }
    }

    @Test
    fun typeMustAgreeWithCnfInBothPayloadForms() {
        for (content in listOf(terminal, continuing)) {
            for (payload in listOf(DelegatePayload.fromJsonObject(content), encoded(content))) {
                SdJwtDelegation(listOf(payload)).requireValid()
                val validTypes = if ("cnf" in content) {
                    listOf("kb-sd-jwt+kb", "kb+sd-jwt+kb")
                } else {
                    listOf("kb+sd-jwt")
                }
                for (type in listOf("kb+sd-jwt", "kb-sd-jwt+kb", "kb+sd-jwt+kb", "unknown")) {
                    if (type in validTypes) {
                        SdJwtDelegation(listOf(payload), type = type).requireValid()
                    } else {
                        assertFailsWith<IllegalArgumentException> {
                            SdJwtDelegation(listOf(payload), type = type).requireValid()
                        }
                    }
                }
            }
        }
    }
}