package org.multipaz.revocation

import kotlinx.coroutines.test.runTest
import kotlinx.io.bytestring.ByteString
import org.multipaz.cbor.Cdn
import org.multipaz.cbor.CdnGeneratorOptions
import org.multipaz.cbor.buildCborArray
import org.multipaz.cbor.putCborMap
import org.multipaz.cbor.toDataItem
import org.multipaz.cose.Cose
import org.multipaz.cose.CoseNumberLabel
import org.multipaz.cose.CoseSign1
import org.multipaz.cose.toCoseLabel
import org.multipaz.rpc.handler.InvalidRequestException
import org.multipaz.util.fromHex
import org.multipaz.webtoken.WebTokenClaim
import org.multipaz.webtoken.WebTokenClaim.Companion.put
import org.multipaz.webtoken.buildCwt
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.hours
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds

class IdentifierListTest {
    @Test
    fun roundtripCwt() = runTest {
        val dsKey = createTestDsKey()
        val iacaCert = dsKey.certChain.certificates.last()
        val dsCert = dsKey.certChain.certificates.first()
        val id1 = "1122334455667788990011223344556677889900112233445566778899001122".fromHex()
        val id2 = "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899".fromHex()
        val absentId = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff".fromHex()

        val creationTime = dsCert.validityNotBefore
        val expirationTime = dsCert.validityNotAfter

        val identifierList = IdentifierList(
            identifiers = setOf(id1, id2),
            creationTime = creationTime,
            expirationTime = expirationTime
        )

        val cwt = identifierList.serializeAsCwt(dsKey, "https://example.com/identifierlists/1")

        val decodedCwt = Cdn.encode(ByteString(cwt), CdnGeneratorOptions.Pretty)
        val lines = decodedCwt.lines().toMutableList()
        lines[lines.size - 2] = "  /signature/ h'' # Signature redacted"
        val sanitizedCdn = lines.joinToString("\n")

        val expectedCdn = """
            18([ # COSE_Sign1
              /protected/ << {
                /alg/ 1: -9, # ESP256: ECDSA using P-256 curve and SHA-256
                16: "application/identifierlist+cwt",
                /x5chain/ 33:
                # Subject DN: C=US,CN=DS test key
                # Issuer DN: C=US,CN=IACA test key
                cert'''${"\n" + dsCert.toPem().trimEnd().prependIndent("                  ")}
                '''
              } >>,
              /unprotected/ {},
              /payload/ << {
                4: ${expirationTime.epochSeconds},
                6: ${creationTime.epochSeconds},
                2: "https://example.com/identifierlists/1",
                65530: {
                  "identifiers": {
                    h'1122334455667788990011223344556677889900112233445566778899001122': {},
                    h'aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899': {}
                  }
                },
                65534: 86400
              } >>,
              /signature/ h'' # Signature redacted
            ])
        """.trimIndent()

        assertEquals(expectedCdn, sanitizedCdn)

        val parsedList = IdentifierList.fromCwt(cwt, iacaCert, atTime = creationTime + 100.seconds)

        assertTrue(parsedList.contains(id1))
        assertTrue(parsedList.contains(id2))
        assertFalse(parsedList.contains(absentId))
    }

    @Test
    fun fromCwtRejectsFutureNbfAndUnsupportedCrit() = runTest {
        val dsKey = createTestDsKey()
        val iacaCert = dsKey.certChain.certificates.last()
        val dsCert = dsKey.certChain.certificates.first()
        val now = dsCert.validityNotBefore + 1.hours
        val id = "1122334455667788990011223344556677889900112233445566778899001122".fromHex()

        // Positive control: valid nbf in the past is accepted
        val validCwt = buildCwt(
            type = "application/identifierlist+cwt",
            key = dsKey,
            creationTime = now,
            expiresIn = 2.hours,
        ) {
            put(WebTokenClaim.Sub, "https://example.com/identifierlists/1")
            put(WebTokenClaim.Nbf, now - 5.minutes)
            putCborMap(65530L) {
                putCborMap("identifiers") {
                    putCborMap(id.toDataItem()) {}
                }
            }
        }
        assertTrue(IdentifierList.fromCwt(validCwt.toByteArray(), iacaCert, atTime = now).contains(id))

        // Future nbf is rejected
        val futureNbfCwt = buildCwt(
            type = "application/identifierlist+cwt",
            key = dsKey,
            creationTime = now,
            expiresIn = 2.hours,
        ) {
            put(WebTokenClaim.Sub, "https://example.com/identifierlists/1")
            put(WebTokenClaim.Nbf, now + 1.hours)
            putCborMap(65530L) {
                putCborMap("identifiers") {
                    putCborMap(id.toDataItem()) {}
                }
            }
        }
        val nbfErr = assertFailsWith<InvalidRequestException> {
            IdentifierList.fromCwt(futureNbfCwt.toByteArray(), iacaCert, atTime = now)
        }
        assertTrue(nbfErr.message!!.contains("nbf"))

        // Unsupported crit is rejected
        val critCwt = buildCwt(
            type = "application/identifierlist+cwt",
            key = dsKey,
            protectedHeaders = mapOf(
                CoseNumberLabel(Cose.COSE_LABEL_CRIT) to buildCborArray { add(-65537L) },
                (-65537L).toCoseLabel to true.toDataItem(),
            ),
            creationTime = now,
            expiresIn = 2.hours,
        ) {
            put(WebTokenClaim.Sub, "https://example.com/identifierlists/1")
            putCborMap(65530L) {
                putCborMap("identifiers") {
                    putCborMap(id.toDataItem()) {}
                }
            }
        }
        val critErr = assertFailsWith<InvalidRequestException> {
            IdentifierList.fromCwt(critCwt.toByteArray(), iacaCert, atTime = now)
        }
        assertTrue(critErr.message!!.contains("crit"))

        // NoTrust path: positive control & unsupported crit rejection
        assertTrue(IdentifierList.fromCwtNoTrust(validCwt.toByteArray(), fetchedAt = now).contains(id))
        val noTrustCritErr = assertFailsWith<IllegalArgumentException> {
            IdentifierList.fromCwtNoTrust(critCwt.toByteArray(), fetchedAt = now)
        }
        assertTrue(noTrustCritErr.message!!.contains("crit"))
    }

    @Test
    fun testAggregationUriRoundTrip() = runTest {
        val dsKey = createTestDsKey()
        val iacaCert = dsKey.certChain.certificates.last()
        val dsCert = dsKey.certChain.certificates.first()
        val id1 = "1122334455667788990011223344556677889900112233445566778899001122".fromHex()
        val creationTime = dsCert.validityNotBefore
        val expirationTime = dsCert.validityNotAfter
        val aggregationUri = "https://example.com/status-aggregation/1"

        // 1. With aggregationUri set via Builder.setAggregationUri
        val builderList = IdentifierList.Builder()
            .apply { add(id1) }
            .setAggregationUri(aggregationUri)
            .build()
        assertEquals(aggregationUri, builderList.aggregationUri)

        val cwtWithUri = IdentifierList(
            identifiers = builderList.identifiers,
            creationTime = creationTime,
            expirationTime = expirationTime,
            aggregationUri = builderList.aggregationUri,
        ).serializeAsCwt(dsKey, "https://example.com/identifierlists/agg")
        val payloadMap = org.multipaz.cbor.Cbor.decode(
            CoseSign1.fromDataItem(org.multipaz.cbor.Cbor.decode(ByteString(cwtWithUri)).asTagged).payload!!
        )
        assertEquals(aggregationUri, payloadMap[65530L]["aggregation_uri"].asTstr)

        val parsedTrusted = IdentifierList.fromCwt(cwtWithUri, iacaCert, atTime = creationTime + 100.seconds)
        assertEquals(aggregationUri, parsedTrusted.aggregationUri)
        assertTrue(parsedTrusted.contains(id1))

        val parsedNoTrust = IdentifierList.fromCwtNoTrust(cwtWithUri, fetchedAt = creationTime + 100.seconds)
        assertEquals(aggregationUri, parsedNoTrust.aggregationUri)

        // 2. Without aggregationUri (via direct constructor) -> omitted on wire and null on parse
        val noUriList = IdentifierList(
            identifiers = setOf(id1),
            creationTime = creationTime,
            expirationTime = expirationTime,
            aggregationUri = null,
        )
        assertNull(noUriList.aggregationUri)
        val cwtNoUri = noUriList.serializeAsCwt(dsKey, "https://example.com/identifierlists/noagg")
        val payloadNoUri = org.multipaz.cbor.Cbor.decode(
            CoseSign1.fromDataItem(org.multipaz.cbor.Cbor.decode(ByteString(cwtNoUri)).asTagged).payload!!
        )
        assertFalse(payloadNoUri[65530L].hasKey("aggregation_uri"))
        assertNull(IdentifierList.fromCwt(cwtNoUri, iacaCert, atTime = creationTime + 100.seconds).aggregationUri)

        // 3. Reject blank or non-string aggregation_uri values
        assertFailsWith<IllegalArgumentException> {
            IdentifierList(identifiers = setOf(id1), aggregationUri = "  ")
        }
        val now = creationTime + 100.seconds
        val badBlankCwt = buildCwt(
            type = "application/identifierlist+cwt",
            key = dsKey,
            creationTime = now,
            expiresIn = 2.hours,
        ) {
            put(WebTokenClaim.Sub, "https://example.com/identifierlists/bad")
            putCborMap(65530L) {
                put("aggregation_uri", " ")
                putCborMap("identifiers") {
                    putCborMap(id1.toDataItem()) {}
                }
            }
        }
        val badTypeCwt = buildCwt(
            type = "application/identifierlist+cwt",
            key = dsKey,
            creationTime = now,
            expiresIn = 2.hours,
        ) {
            put(WebTokenClaim.Sub, "https://example.com/identifierlists/bad")
            putCborMap(65530L) {
                put("aggregation_uri", 123L)
                putCborMap("identifiers") {
                    putCborMap(id1.toDataItem()) {}
                }
            }
        }
        assertFailsWith<IllegalArgumentException> { IdentifierList.fromCwt(badBlankCwt.toByteArray(), iacaCert, atTime = now) }
        assertFailsWith<IllegalArgumentException> { IdentifierList.fromCwtNoTrust(badBlankCwt.toByteArray(), fetchedAt = now) }
        assertFailsWith<IllegalArgumentException> { IdentifierList.fromCwt(badTypeCwt.toByteArray(), iacaCert, atTime = now) }
        assertFailsWith<IllegalArgumentException> { IdentifierList.fromCwtNoTrust(badTypeCwt.toByteArray(), fetchedAt = now) }
    }
}
