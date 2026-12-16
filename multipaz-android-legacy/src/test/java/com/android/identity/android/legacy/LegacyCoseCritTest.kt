package com.android.identity.android.legacy

import kotlinx.io.bytestring.ByteString
import org.junit.Assert.assertThrows
import org.junit.Test
import org.multipaz.cbor.Bstr
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.buildCborArray
import org.multipaz.cbor.buildCborMap
import org.multipaz.cbor.toDataItem
import org.multipaz.cose.CoseLabel
import org.multipaz.cose.CoseNumberLabel
import org.multipaz.cose.toCoseLabel
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.toEcPrivateKey
import org.multipaz.crypto.toEcPublicKey
import java.security.KeyPairGenerator
import java.security.spec.ECGenParameterSpec

class LegacyCoseCritTest {

    private fun generateP256KeyPair() =
        KeyPairGenerator.getInstance("EC").apply {
            initialize(ECGenParameterSpec("secp256r1"))
        }.generateKeyPair()

    @Test
    @Suppress("DEPRECATION")
    fun coseSign1CheckRejectsCritHeaders() {
        val kp = generateP256KeyPair()
        val ecPriv = kp.private.toEcPrivateKey(kp.public, EcCurve.P256)
        val ecPub = kp.public.toEcPublicKey(EcCurve.P256)
        val payload = "legacy cose crit test".encodeToByteArray()

        // Positive control: non-critical unknown header is accepted
        val nonCritSign1 = Cose.coseSign1Sign(
            key = ecPriv,
            dataToSign = payload,
            includeDataInPayload = true,
            signatureAlgorithm = Algorithm.ES256,
            protectedHeaders = mapOf<CoseLabel, DataItem>(
                CoseNumberLabel(Cose.COSE_LABEL_ALG) to Algorithm.ES256.coseAlgorithmIdentifier!!.toDataItem(),
                (-65537L).toCoseLabel to true.toDataItem(),
            ),
            unprotectedHeaders = emptyMap(),
        )
        Cose.coseSign1Check(ecPub, null, nonCritSign1, Algorithm.ES256)

        // Negative cases: unsupported crit, empty crit, non-array crit, missing target header, unprotected crit
        val critLabel: CoseLabel = CoseNumberLabel(Cose.COSE_LABEL_CRIT)
        val algPair: Pair<CoseLabel, DataItem> =
            CoseNumberLabel(Cose.COSE_LABEL_ALG) to Algorithm.ES256.coseAlgorithmIdentifier!!.toDataItem()
        val badProtectedCases = listOf<Map<CoseLabel, DataItem>>(
            mapOf<CoseLabel, DataItem>(
                algPair,
                critLabel to buildCborArray { add(-65537L) },
                (-65537L).toCoseLabel to true.toDataItem(),
            ),
            mapOf<CoseLabel, DataItem>(algPair, critLabel to buildCborArray {}),
            mapOf<CoseLabel, DataItem>(algPair, critLabel to "alg".toDataItem()),
            mapOf<CoseLabel, DataItem>(algPair, critLabel to buildCborMap { put(1L, 1L) }),
            mapOf<CoseLabel, DataItem>(algPair, critLabel to buildCborArray { add(Bstr(ByteString(1))) }),
            mapOf<CoseLabel, DataItem>(algPair, critLabel to buildCborArray { add(Cose.COSE_LABEL_CRIT) }),
            mapOf<CoseLabel, DataItem>(algPair, critLabel to buildCborArray { add(-65537L) }),
        )
        for (badProt in badProtectedCases) {
            val signed = Cose.coseSign1Sign(
                key = ecPriv,
                dataToSign = payload,
                includeDataInPayload = true,
                signatureAlgorithm = Algorithm.ES256,
                protectedHeaders = badProt,
                unprotectedHeaders = mapOf<CoseLabel, DataItem>((-65537L).toCoseLabel to true.toDataItem()),
            )
            assertThrows(IllegalArgumentException::class.java) {
                Cose.coseSign1Check(ecPub, null, signed, Algorithm.ES256)
            }
        }

        val unprotectedCrit = Cose.coseSign1Sign(
            key = ecPriv,
            dataToSign = payload,
            includeDataInPayload = true,
            signatureAlgorithm = Algorithm.ES256,
            protectedHeaders = mapOf<CoseLabel, DataItem>(algPair),
            unprotectedHeaders = mapOf<CoseLabel, DataItem>(
                critLabel to buildCborArray { add(Cose.COSE_LABEL_ALG) }
            ),
        )
        assertThrows(IllegalArgumentException::class.java) {
            Cose.coseSign1Check(ecPub, null, unprotectedCrit, Algorithm.ES256)
        }
    }
}
