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
        val id1 = ByteString("1122334455667788990011223344556677889900112233445566778899001122".fromHex())
        val id2 = ByteString("aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899".fromHex())
        val absentId = ByteString("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff".fromHex())

        val creationTime = dsCert.validityNotBefore
        val expirationTime = dsCert.validityNotAfter

        val identifierList = IdentifierList(
            identifiers = setOf(id1, id2),
            creationTime = creationTime,
            expirationTime = expirationTime
        )

        val cwt = identifierList.serializeAsCwt(dsKey, "https://example.com/identifierlists/1")

        val decodedCwt = Cdn.encode(cwt, CdnGeneratorOptions.Pretty)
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
        val id = ByteString("1122334455667788990011223344556677889900112233445566778899001122".fromHex())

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
                    putCborMap(id.toByteArray().toDataItem()) {}
                }
            }
        }
        assertTrue(IdentifierList.fromCwt(validCwt, iacaCert, atTime = now).contains(id))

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
                    putCborMap(id.toByteArray().toDataItem()) {}
                }
            }
        }
        val nbfErr = assertFailsWith<InvalidRequestException> {
            IdentifierList.fromCwt(futureNbfCwt, iacaCert, atTime = now)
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
                    putCborMap(id.toByteArray().toDataItem()) {}
                }
            }
        }
        val critErr = assertFailsWith<InvalidRequestException> {
            IdentifierList.fromCwt(critCwt, iacaCert, atTime = now)
        }
        assertTrue(critErr.message!!.contains("crit"))

        // NoTrust path: positive control & unsupported crit rejection
        assertTrue(IdentifierList.fromCwtNoTrust(validCwt, fetchedAt = now).contains(id))
        val noTrustCritErr = assertFailsWith<IllegalArgumentException> {
            IdentifierList.fromCwtNoTrust(critCwt, fetchedAt = now)
        }
        assertTrue(noTrustCritErr.message!!.contains("crit"))
    }
}
