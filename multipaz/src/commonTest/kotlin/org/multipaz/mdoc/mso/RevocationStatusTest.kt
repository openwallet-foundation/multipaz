package org.multipaz.mdoc.mso

import kotlinx.coroutines.test.runTest
import kotlinx.io.bytestring.ByteString
import org.multipaz.asn1.ASN1Integer
import org.multipaz.cbor.Bstr
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.Tagged
import org.multipaz.cbor.Tstr
import org.multipaz.cbor.buildCborMap
import org.multipaz.cbor.putCborMap
import org.multipaz.cose.CoseSign1
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.X500Name
import org.multipaz.crypto.buildX509Cert
import org.multipaz.revocation.RevocationStatus
import org.multipaz.testUtilSetupCryptoProvider
import org.multipaz.util.fromHex
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.time.Clock
import kotlin.time.Duration.Companion.days

class RevocationStatusTest {
    @BeforeTest
    fun setup() = testUtilSetupCryptoProvider()

    @Test
    fun statusList() {
        // This is an example mdoc from
        // https://datatracker.ietf.org/doc/draft-ietf-oauth-status-list/
        val mdocCredential = Cbor.decode("""
               8443a10126a118215901f3308201ef30820195a00302010202140bfec7da97e048e
               15ac3dacb9eafe82e64fd07f5300a06082a8648ce3d040302302331143012060355
               04030c0b75746f7069612069616361310b3009060355040613025553301e170d323
               4313030313030303030305a170d3235313030313030303030305a30213112301006
               035504030c0975746f706961206473310b300906035504061302555330593013060
               72a8648ce3d020106082a8648ce3d03010703420004ace7ab7340e5d9648c5a72a9
               a6f56745c7aad436a03a43efea77b5fa7b88f0197d57d8983e1b37d3a539f4d5883
               65e38cbbf5b94d68c547b5bc8731dcd2f146ba381a83081a5301c0603551d1f0415
               30133011a00fa00d820b6578616d706c652e636f6d301e0603551d1204173015811
               36578616d706c65406578616d706c652e636f6d301d0603551d0e0416041414e290
               17a6c35621ffc7a686b7b72db06cd12351301f0603551d2304183016801454fa238
               3a04c28e0d930792261c80c4881d2c00b300e0603551d0f0101ff04040302078030
               150603551d250101ff040b3009060728818c5d050102300a06082a8648ce3d04030
               20348003045022100b7103fd4b90529f50bd6f70c5ae5ce7f4f3d4d15a4e082812f
               9fa1f5c2e5aa0a0220070b2822ec7ce6c56804923a85b2cfbffd054cf9a915f070c
               fef7179a4bc6569590320d81859031ba766737461747573a16b7374617475735f6c
               697374a26369647819019c63757269782168747470733a2f2f6578616d706c652e6
               36f6d2f7374617475736c697374732f3167646f6354797065756f72672e69736f2e
               31383031332e352e312e6d444c6776657273696f6e63312e306c76616c696469747
               9496e666fa3667369676e6564c074323032342d31302d30315431333a33303a3032
               5a6976616c696446726f6dc074323032342d31302d30315431333a33303a30325a6
               a76616c6964556e74696cc074323032352d31302d30315431333a33303a30325a6c
               76616c756544696765737473a1716f72672e69736f2e31383031332e352e31ac005
               820a81d65ed5075fbd7ee19fa66e2bb3047ed826e2769873e7ef07c923da7a6f243
               01582048701a9546492284d266ed81d439230a582d0e1f17a08ab1859a3efe98069
               0a4025820d11fe48c8835b30bfb3895c3905436ddfb63f59ab9eee181b110985329
               2a8f62035820a741bf05e20a8bc359e32426106ed0899b2c60262cc3acc637ddc99
               41095fb7a045820ab67cb9a8f20a8572f77f02727367d08dc8e57fb89deb46b9c62
               6e94457b7d8b055820bacddb4142b3842bd555206eb5acb27ded063294995c7e7fe
               fbf93ece522604d065820bfd02b3aebdc05b53b5539226c38088d6d784b0ea0fab6
               9eb9311650a48d325307582027dab70fe71da63e5e5d199e8ae5b79cbe8904bc30c
               5b7544fb809e02ccb3e6a0858200dbd7ccc9c7727d3d17295f1b6f1914071670ee2
               3d4d33530c31f1f406b8e3b7095820a5beb5efadf37f21637209abc519830681cc5
               1f334818a823fec13b29552f5ba0a5820d8047c95f9272d7d07b2c13a9f5ac2ee02
               380ab272a165e569391d89a2152c3c0b582004939930ffb4911ef03487a153605a3
               0368b69f2437d6d21b4c90f92bc144c3e6d6465766963654b6579496e666fa16964
               65766963654b6579a40102200121582096313d6c63e24e3372742bfdb1a33ba2c89
               7dcd68ab8c753e4fbd48dca6b7f9a2258201fb3269edd418857de1b39a4e4a44b92
               fa484caa722c228288f01d0c03a2c3d66f646967657374416c676f726974686d675
               348412d3235365840b7c2d4abe85aa5ba814ef95de0385c71c802be8ac33a4a971a
               85ed800ba7acb59cb21035f4a68fc0caa450cbefd3b255aec72f83595f0ae7b7d50
               fe8a1c4cafe
        """.replace(Regex("\\s+"), "").fromHex())
        val signed = CoseSign1.fromDataItem(mdocCredential)
        val body = (Cbor.decode(signed.payload!!) as Tagged).taggedItem.asBstr
        val mso = MobileSecurityObject.fromDataItem(Cbor.decode(body))
        val revocationStatus = mso.revocationStatus as RevocationStatus.StatusList
        assertEquals("https://example.com/statuslists/1", revocationStatus.uri)
        assertEquals(412, revocationStatus.idx)
    }

    @Test
    fun combinedRoundTripAndFailClosedParsing() = runTest {
        val now = Clock.System.now()
        val key = Crypto.createEcPrivateKey(EcCurve.P256)
        val cert = buildX509Cert(
            publicKey = key.publicKey,
            signingKey = AsymmetricKey.anonymous(key, Algorithm.ES256),
            serialNumber = ASN1Integer(1),
            subject = X500Name.fromName("CN=Status Signer,C=US"),
            issuer = X500Name.fromName("CN=Status Signer,C=US"),
            validFrom = now - 1.days,
            validUntil = now + 30.days,
        ) {}
        val idBytes = ByteString(0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08)

        // Round-trip without certificates.
        val combinedNoCert = RevocationStatus.Combined(
            statusList = RevocationStatus.StatusList(idx = 42, uri = "https://issuer.example/status/1", certificate = null),
            identifierList = RevocationStatus.IdentifierList(id = idBytes, uri = "https://issuer.example/idlist/1", certificate = null),
        )
        val decodedNoCert = RevocationStatus.fromDataItem(combinedNoCert.toDataItem())
        assertEquals(combinedNoCert, decodedNoCert)
        assertFailsWith<NotImplementedError> { combinedNoCert.toJson() }

        // Round-trip with optional certificates.
        val combinedWithCert = RevocationStatus.Combined(
            statusList = RevocationStatus.StatusList(idx = 7, uri = "https://issuer.example/status/2", certificate = cert),
            identifierList = RevocationStatus.IdentifierList(id = idBytes, uri = "https://issuer.example/idlist/2", certificate = cert),
        )
        val decodedWithCert = RevocationStatus.fromDataItem(combinedWithCert.toDataItem())
        assertEquals(combinedWithCert, decodedWithCert)

        // Non-map input fails closed to UnknownCbor.
        assertIs<RevocationStatus.UnknownCbor>(RevocationStatus.fromDataItem(Tstr("bad")))

        // Valid status_list + malformed identifier_list fails closed to UnknownCbor.
        val badIdSibling = buildCborMap {
            putCborMap("status_list") {
                put("idx", 1)
                put("uri", "https://issuer.example/status/1")
            }
            putCborMap("identifier_list") {
                put("id", "not-a-bstr")
                put("uri", "https://issuer.example/idlist/1")
            }
        }
        assertIs<RevocationStatus.UnknownCbor>(RevocationStatus.fromDataItem(badIdSibling))

        // Valid status_list + identifier_list with invalid X.509 cert fails closed to UnknownCbor.
        val badIdCert = buildCborMap {
            putCborMap("status_list") {
                put("idx", 1)
                put("uri", "https://issuer.example/status/1")
            }
            putCborMap("identifier_list") {
                put("id", idBytes)
                put("uri", "https://issuer.example/idlist/1")
                put("certificate", Bstr(ByteString(0x00, 0x01, 0x02)))
            }
        }
        assertIs<RevocationStatus.UnknownCbor>(RevocationStatus.fromDataItem(badIdCert))

        // Valid identifier_list + malformed status_list fails closed to UnknownCbor.
        val badStatusSibling = buildCborMap {
            putCborMap("status_list") {
                put("idx", "not-an-int")
                put("uri", "https://issuer.example/status/1")
            }
            putCborMap("identifier_list") {
                put("id", idBytes)
                put("uri", "https://issuer.example/idlist/1")
            }
        }
        assertIs<RevocationStatus.UnknownCbor>(RevocationStatus.fromDataItem(badStatusSibling))

        // Valid identifier_list + status_list with invalid X.509 cert fails closed to UnknownCbor.
        val badStatusCert = buildCborMap {
            putCborMap("status_list") {
                put("idx", 1)
                put("uri", "https://issuer.example/status/1")
                put("certificate", Bstr(ByteString(0xde.toByte(), 0xad.toByte(), 0xbe.toByte(), 0xef.toByte())))
            }
            putCborMap("identifier_list") {
                put("id", idBytes)
                put("uri", "https://issuer.example/idlist/1")
            }
        }
        assertIs<RevocationStatus.UnknownCbor>(RevocationStatus.fromDataItem(badStatusCert))

        // idx > Int.MAX_VALUE fails closed to UnknownCbor.
        val overflowIdx = buildCborMap {
            putCborMap("status_list") {
                put("idx", Int.MAX_VALUE.toLong() + 1L)
                put("uri", "https://issuer.example/status/1")
            }
        }
        assertIs<RevocationStatus.UnknownCbor>(RevocationStatus.fromDataItem(overflowIdx))
    }
}