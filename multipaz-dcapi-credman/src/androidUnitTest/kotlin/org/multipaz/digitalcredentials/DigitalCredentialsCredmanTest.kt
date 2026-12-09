package org.multipaz.digitalcredentials

import kotlinx.coroutines.test.runTest
import kotlinx.io.bytestring.ByteString
import kotlinx.io.bytestring.encodeToByteString
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import org.multipaz.asn1.ASN1Integer
import org.multipaz.cbor.Bstr
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.RawCbor
import org.multipaz.cbor.Tagged
import org.multipaz.cbor.Tstr
import org.multipaz.cbor.buildCborMap
import org.multipaz.cbor.toDataItem
import org.multipaz.cose.Cose
import org.multipaz.cose.CoseLabel
import org.multipaz.cose.CoseNumberLabel
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.X500Name
import org.multipaz.crypto.X509Cert
import org.multipaz.crypto.X509CertChain
import org.multipaz.crypto.X509KeyUsage
import org.multipaz.document.buildDocumentStore
import org.multipaz.documenttype.DocumentTypeRepository
import org.multipaz.mdoc.credential.KeyBoundMdocCredential
import org.multipaz.mdoc.issuersigned.buildIssuerNamespaces
import org.multipaz.mdoc.mso.MobileSecurityObject
import org.multipaz.mdoc.util.MdocUtil
import org.multipaz.sdjwt.SdJwt
import org.multipaz.sdjwt.credential.KeyBoundSdJwtVcCredential
import org.multipaz.securearea.SecureAreaRepository
import org.multipaz.securearea.software.SoftwareCreateKeySettings
import org.multipaz.securearea.software.SoftwareSecureArea
import org.multipaz.storage.ephemeral.EphemeralStorage
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.time.Clock
import kotlin.time.Duration.Companion.days
import kotlin.time.Instant

class DigitalCredentialsCredmanTest {
    @Test
    fun testGetAppOrigin() = runTest {
        // Test with bytes whose SHA-256 hash contains bytes that produce '-' and '_' in Base64Url
        // (which would produce '+' and '/' in standard Base64).
        // SHA-256("test_cert_0") = 55 fb 70 69 bd ee d2 48 c2 fc ef c5 e8 7a 40 93 47 36 ad e6 7c fe 29 43 0b a0 ef d3 5a 55 ac d6
        // Base64Url (unpadded): Vftwab3u0kjC_O_F6HpAk0c2reZ8_ilDC6Dv01pVrNY
        // Standard Base64:      Vftwab3u0kjC/O/F6HpAk0c2reZ8/ilDC6Dv01pVrNY
        val testData = "test_cert_0".encodeToByteArray()
        val origin = getAppOrigin(testData)
        assertEquals("android:apk-key-hash:Vftwab3u0kjC_O_F6HpAk0c2reZ8_ilDC6Dv01pVrNY", origin)
    }

    @Test
    fun testCalculateCredentialDatabaseExportsMultiProfileCredentialProfiles() = runTest {
        val now = Instant.fromEpochSeconds(Clock.System.now().epochSeconds)
        val validFrom = now - 1.days
        val validUntil = now + 30.days

        suspend fun createDsKey(curve: EcCurve, cn: String): AsymmetricKey.X509CertifiedExplicit {
            val iacaPriv = Crypto.createEcPrivateKey(curve)
            val iacaCert = X509Cert.Builder(
                publicKey = iacaPriv.publicKey,
                signingKey = AsymmetricKey.anonymous(iacaPriv),
                serialNumber = ASN1Integer(1),
                subject = X500Name.fromName("CN=Test IACA $cn"),
                issuer = X500Name.fromName("CN=Test IACA $cn"),
                validFrom = validFrom,
                validUntil = validUntil,
            )
                .includeSubjectKeyIdentifier()
                .setKeyUsage(setOf(X509KeyUsage.KEY_CERT_SIGN, X509KeyUsage.CRL_SIGN))
                .setBasicConstraints(ca = true, pathLenConstraint = 0)
                .build()
            val iacaKey = AsymmetricKey.X509CertifiedExplicit(
                certChain = X509CertChain(listOf(iacaCert)),
                privateKey = iacaPriv,
            )
            val dsPriv = Crypto.createEcPrivateKey(curve)
            val dsCert = MdocUtil.generateDsCertificate(
                iacaKey = iacaKey,
                dsKey = dsPriv.publicKey,
                subject = X500Name.fromName("CN=Test DS $cn"),
                serial = ASN1Integer(2),
                validFrom = validFrom,
                validUntil = validUntil,
            )
            return AsymmetricKey.X509CertifiedExplicit(
                privateKey = dsPriv,
                certChain = X509CertChain(listOf(dsCert, iacaCert)),
            )
        }

        val dsP256 = createDsKey(EcCurve.P256, "P256")
        val dsP384 = createDsKey(EcCurve.P384, "P384")
        val storage = EphemeralStorage()
        val softwareSecureArea = SoftwareSecureArea.create(storage)
        val secureAreaRepository = SecureAreaRepository.Builder()
            .add(softwareSecureArea)
            .build()
        val documentStore = buildDocumentStore(storage = storage, secureAreaRepository = secureAreaRepository) {}

        // 1. mdoc Document with both P-256 and P-384 credentials
        val mdocDoc = documentStore.createDocument(displayName = "Multi-Alg mDL")
        val mdlDocType = "org.iso.18013.5.1.mDL"
        val mdlNs = "org.iso.18013.5.1"
        val issuerNamespaces = buildIssuerNamespaces {
            addNamespace(mdlNs) {
                addDataElement("given_name", Tstr("Erika"))
            }
        }
        suspend fun addMdocProfile(domain: String, deviceAlg: Algorithm, dsKey: AsymmetricKey.X509Certified) {
            val cred = KeyBoundMdocCredential.create(
                document = mdocDoc,
                asReplacementForIdentifier = null,
                domain = domain,
                secureArea = softwareSecureArea,
                docType = mdlDocType,
                createKeySettings = SoftwareCreateKeySettings.Builder().setAlgorithm(deviceAlg).build(),
            )
            val mso = MobileSecurityObject(
                version = "1.0",
                docType = mdlDocType,
                signedAt = now,
                validFrom = validFrom,
                validUntil = validUntil,
                expectedUpdate = null,
                digestAlgorithm = Algorithm.SHA256,
                valueDigests = issuerNamespaces.getValueDigests(Algorithm.SHA256),
                deviceKey = cred.getAttestation().publicKey,
            )
            val taggedMso = Cbor.encode(Tagged(Tagged.ENCODED_CBOR, Bstr(Cbor.encode(mso.toDataItem()))))
            val issuerAlg = dsKey.algorithm
            val encodedIssuerAuth = Cbor.encode(
                Cose.coseSign1Sign(
                    dsKey,
                    taggedMso,
                    true,
                    protectedHeaders = mapOf<CoseLabel, DataItem>(
                        CoseNumberLabel(Cose.COSE_LABEL_ALG) to issuerAlg.coseAlgorithmIdentifier!!.toDataItem(),
                    ),
                    unprotectedHeaders = mapOf<CoseLabel, DataItem>(
                        CoseNumberLabel(Cose.COSE_LABEL_X5CHAIN) to dsKey.certChain.toDataItem(),
                    ),
                ).toDataItem()
            )
            cred.certify(
                ByteString(
                    Cbor.encode(
                        buildCborMap {
                            put("nameSpaces", issuerNamespaces.toDataItem())
                            put("issuerAuth", RawCbor(encodedIssuerAuth))
                        }
                    )
                )
            )
        }
        addMdocProfile("mdoc_p256", Algorithm.ESP256, dsP256)
        addMdocProfile("mdoc_p384", Algorithm.ESP384, dsP384)

        // 2. SD-JWT VC Document with both P-256 and P-384 credentials
        val sdDoc = documentStore.createDocument(displayName = "Multi-Alg PID")
        val vct = "urn:eudi:pid:1"
        suspend fun addSdJwtProfile(domain: String, kbAlg: Algorithm, dsKey: AsymmetricKey.X509Certified) {
            val cred = KeyBoundSdJwtVcCredential.create(
                document = sdDoc,
                asReplacementForIdentifier = null,
                domain = domain,
                secureArea = softwareSecureArea,
                vct = vct,
                createKeySettings = SoftwareCreateKeySettings.Builder().setAlgorithm(kbAlg).build(),
            )
            val sdJwt = SdJwt.create(
                issuerKey = dsKey,
                kbKey = cred.secureArea.getKeyInfo(cred.alias).publicKey,
                claims = buildJsonObject { put("given_name", JsonPrimitive("Erika")) },
                nonSdClaims = buildJsonObject {
                    put("iss", "https://issuer.example")
                    put("vct", vct)
                },
            )
            cred.certify(sdJwt.compactSerialization.encodeToByteString())
        }
        addSdJwtProfile("sd_p256", Algorithm.ESP256, dsP256)
        addSdJwtProfile("sd_p384", Algorithm.ESP384, dsP384)

        val db = calculateCredentialDatabase(
            appName = "Test",
            documentStore = documentStore,
            documentTypeRepository = DocumentTypeRepository(),
            selectedProtocols = setOf("openid4vp-v1-signed"),
        )
        val creds = db["credentials"].asArray
        assertEquals(2, creds.size)

        val mdocItem = creds.first { it.asMap.containsKey(Tstr("mdoc")) }["mdoc"]
        val mdocProfiles = mdocItem["credentialProfiles"].asArray
        assertEquals(2, mdocProfiles.size)
        val mdocIssuerSets = mdocProfiles.map { profile ->
            profile["issuerAlgs"].asArray.map { it.asNumber }.toSet()
        }
        val mdocDeviceSets = mdocProfiles.map { profile ->
            profile["deviceAlgs"].asArray.map { it.asNumber }.toSet()
        }
        assertTrue(mdocIssuerSets.any { Algorithm.ESP256.coseAlgorithmIdentifier!!.toLong() in it })
        assertTrue(mdocIssuerSets.any { Algorithm.ESP384.coseAlgorithmIdentifier!!.toLong() in it })
        assertTrue(mdocDeviceSets.any { Algorithm.ES256.coseAlgorithmIdentifier!!.toLong() in it })
        assertTrue(mdocDeviceSets.any { Algorithm.ESP256.coseAlgorithmIdentifier!!.toLong() in it })
        assertTrue(mdocDeviceSets.any { Algorithm.ES384.coseAlgorithmIdentifier!!.toLong() in it })
        assertTrue(mdocDeviceSets.any { Algorithm.ESP384.coseAlgorithmIdentifier!!.toLong() in it })
        assertTrue(mdocProfiles.all { it["issuerIdentifiers"].asArray.isNotEmpty() && it["keyBound"].asBoolean })

        val sdItem = creds.first { it.asMap.containsKey(Tstr("sdjwt")) }["sdjwt"]
        val sdProfiles = sdItem["credentialProfiles"].asArray
        assertEquals(2, sdProfiles.size)
        val sdIssuerSets = sdProfiles.map { profile ->
            profile["issuerAlgs"].asArray.map { it.asTstr }.toSet()
        }
        val sdKbSets = sdProfiles.map { profile ->
            profile["kbAlgs"].asArray.map { it.asTstr }.toSet()
        }
        assertTrue(sdIssuerSets.any { "ES256" in it })
        assertTrue(sdIssuerSets.any { "ES384" in it })
        assertTrue(sdKbSets.any { "ES256" in it })
        assertTrue(sdKbSets.any { "ES384" in it })
        assertTrue(sdProfiles.all { it["issuerIdentifiers"].asArray.isNotEmpty() && it["keyBound"].asBoolean })
    }
}

