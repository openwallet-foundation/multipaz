/*
 * Copyright 2023 The Android Open Source Project
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.multipaz.mdoc.response

import org.multipaz.asn1.ASN1Integer
import org.multipaz.cbor.Bstr
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.Tagged
import org.multipaz.cbor.Tstr
import org.multipaz.cbor.toDataItem
import org.multipaz.cose.Cose
import org.multipaz.cose.CoseLabel
import org.multipaz.cose.CoseNumberLabel
import org.multipaz.mdoc.credential.KeyBoundMdocCredential
import org.multipaz.mdoc.credential.MdocCredential
import org.multipaz.document.Document
import org.multipaz.document.DocumentRequest
import org.multipaz.document.DocumentRequest.DataElement
import org.multipaz.document.NameSpacedData
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.X509Cert
import org.multipaz.crypto.X509CertChain
import org.multipaz.crypto.X509KeyUsage
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.EcPrivateKey
import org.multipaz.crypto.X500Name
import org.multipaz.mdoc.mso.MobileSecurityObjectGenerator
import org.multipaz.mdoc.mso.StaticAuthDataGenerator
import org.multipaz.mdoc.mso.StaticAuthDataParser
import org.multipaz.mdoc.util.MdocUtil
import org.multipaz.securearea.SecureAreaRepository
import org.multipaz.securearea.software.SoftwareCreateKeySettings
import org.multipaz.securearea.software.SoftwareSecureArea
import org.multipaz.storage.Storage
import org.multipaz.storage.ephemeral.EphemeralStorage
import kotlinx.coroutines.test.runTest
import kotlinx.io.bytestring.ByteString
import org.multipaz.cbor.DiagnosticOption
import org.multipaz.crypto.AsymmetricKey
import kotlin.time.Clock
import kotlin.time.Instant
import org.multipaz.document.buildDocumentStore
import org.multipaz.prompt.Reason
import org.multipaz.util.truncateToWholeSeconds
import kotlin.random.Random
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

class DeviceResponseGeneratorTest {
    private lateinit var storage: Storage
    private lateinit var secureAreaRepository: SecureAreaRepository

    private lateinit var mdocCredentialSign: KeyBoundMdocCredential
    private lateinit var mdocCredentialMac: KeyBoundMdocCredential
    private lateinit var document: Document
    private lateinit var timeSigned: Instant
    private lateinit var timeValidityBegin: Instant
    private lateinit var timeValidityEnd: Instant
    private lateinit var dsKey: EcPrivateKey
    private lateinit var dsCert: X509Cert

    @BeforeTest
    fun setup() = runTest {
        storage = EphemeralStorage()
        secureAreaRepository = SecureAreaRepository.Builder()
            .add(SoftwareSecureArea.create(storage))
            .build()
    }

    // This isn't really used, we only use a single domain.
    private val AUTH_KEY_DOMAIN = "domain"

    private suspend fun provisionDocument() {
        val documentStore = buildDocumentStore(
            storage = storage,
            secureAreaRepository = secureAreaRepository
        ) {
            setDocumentMetadataFactory(TestDocumentMetadata::create)
        }

        val randomProvider = Random(42)

        // Create the document...
        document = documentStore.createDocument()
        val nameSpacedData = NameSpacedData.Builder()
            .putEntryString("ns1", "foo1", "bar1")
            .putEntryString("ns1", "foo2", "bar2")
            .putEntryString("ns1", "foo3", "bar3")
            .putEntryString("ns2", "bar1", "foo1")
            .putEntryString("ns2", "bar2", "foo2")
            .build()
        document.edit {
            metadata = TestDocumentMetadata(nameSpacedData)
        }
        val overrides: MutableMap<String, Map<String, ByteArray>> = HashMap()
        val overridesForNs1: MutableMap<String, ByteArray> = HashMap()
        overridesForNs1["foo3"] = Cbor.encode(Tstr("bar3_override")).toByteArray()
        overrides["ns1"] = overridesForNs1
        val exceptions: MutableMap<String, List<String>> = HashMap()
        exceptions["ns1"] = mutableListOf("foo3")
        exceptions["ns2"] = mutableListOf("bar2")

        // Create two authentication keys... one for mdoc ECDSA authentication and one for MAC authentication.
        val now = Clock.System.now().truncateToWholeSeconds()
        val nowSeconds = now.epochSeconds
        timeSigned = now
        timeValidityBegin = Instant.fromEpochSeconds(nowSeconds + 3600)
        timeValidityEnd = Instant.fromEpochSeconds(nowSeconds + 10 * 86400)
        mdocCredentialSign = KeyBoundMdocCredential.create(
            document,
            null,
            AUTH_KEY_DOMAIN,
            secureAreaRepository.getImplementation(SoftwareSecureArea.IDENTIFIER)!!,
            "org.iso.18013.5.1.mDL",
            SoftwareCreateKeySettings.Builder()
                .setAlgorithm(Algorithm.ESP256)
                .build()
        )
        assertFalse(mdocCredentialSign.isCertified)
        mdocCredentialMac = KeyBoundMdocCredential.create(
            document,
            null,
            AUTH_KEY_DOMAIN,
            secureAreaRepository.getImplementation(SoftwareSecureArea.IDENTIFIER)!!,
            "org.iso.18013.5.1.mDL",
            SoftwareCreateKeySettings.Builder()
                .setAlgorithm(Algorithm.ECDH_P256)
                .build()
        )
        assertFalse(mdocCredentialMac.isCertified)

        // Generate an MSO and issuer-signed data for these authentication keys.
        val validFrom = now
        val validUntil = Instant.fromEpochMilliseconds(
            validFrom.toEpochMilliseconds() + 5L * 365 * 24 * 60 * 60 * 1000
        )
        dsKey = Crypto.createEcPrivateKey(EcCurve.P256)
        dsCert = X509Cert.Builder(
            publicKey = dsKey.publicKey,
            signingKey = AsymmetricKey.anonymous(dsKey, Algorithm.ES256),
            serialNumber = ASN1Integer(1),
            subject = X500Name.fromName("CN=State of Utopia DS Key"),
            issuer = X500Name.fromName("CN=State of Utopia DS Key"),
            validFrom = validFrom,
            validUntil = validUntil
        ).setKeyUsage(setOf(X509KeyUsage.DIGITAL_SIGNATURE)).build()
        for (mdocCredential in listOf(mdocCredentialSign, mdocCredentialMac)) {
            val msoGenerator = MobileSecurityObjectGenerator(
                Algorithm.SHA256,
                DOC_TYPE,
                mdocCredential.getAttestation().ecPublicKey
            )
            msoGenerator.setValidityInfo(timeSigned, timeValidityBegin, timeValidityEnd, null)
            msoGenerator.setDeviceKeyAuthorizedNameSpaces(listOf("ns1", "ns3", "ns4"))
            val issuerNameSpaces = MdocUtil.generateIssuerNameSpaces(
                nameSpacedData,
                randomProvider,
                16,
                overrides
            )
            for (nameSpaceName in issuerNameSpaces.keys) {
                val digests = MdocUtil.calculateDigestsForNameSpace(
                    nameSpaceName,
                    issuerNameSpaces,
                    Algorithm.SHA256
                )
                msoGenerator.addDigestIdsForNamespace(nameSpaceName, digests)
            }
            val mso = msoGenerator.generate()
            val taggedEncodedMso = Cbor.encode(Tagged(24, Bstr(ByteString(mso))))

            // IssuerAuth is a COSE_Sign1 where payload is MobileSecurityObjectBytes
            //
            // MobileSecurityObjectBytes = #6.24(bstr .cbor MobileSecurityObject)
            //
            val protectedHeaders = mapOf<CoseLabel, DataItem>(
                Pair(
                    CoseNumberLabel(Cose.COSE_LABEL_ALG),
                    Algorithm.ES256.coseAlgorithmIdentifier!!.toDataItem()
                )
            )
            val unprotectedHeaders = mapOf<CoseLabel, DataItem>(
                Pair(
                    CoseNumberLabel(Cose.COSE_LABEL_X5CHAIN),
                    X509CertChain(listOf(dsCert)).toDataItem()
                )
            )
            val encodedIssuerAuth = Cbor.encode(
                Cose.coseSign1Sign(
                    dsKey,
                    taggedEncodedMso.toByteArray(),
                    true,
                    Algorithm.ES256,
                    protectedHeaders,
                    unprotectedHeaders
                ).toDataItem()
            )
            val issuerProvidedAuthenticationData = StaticAuthDataGenerator(
                MdocUtil.stripIssuerNameSpaces(issuerNameSpaces, exceptions),
                encodedIssuerAuth.toByteArray()
            ).generate()

            // Now that we have issuer-provided authentication data we certify the authentication key.
            mdocCredential.certify(ByteString(issuerProvidedAuthenticationData))
        }
    }

    @Test
    fun testDocumentGeneratorEcdsa() = runTest {
        provisionDocument()

        // OK, now do the request... request a strict subset of the data in the document
        // and also request data not in the document.
        val dataElements = listOf(
            DataElement("ns1", "foo1", false, false),
            DataElement("ns1", "foo2", false, false),
            DataElement("ns1", "foo3", false, false),
            DataElement("ns2", "bar1", false, false),
            DataElement("ns2", "does_not_exist", false, false),
            DataElement("ns_does_not_exist", "boo", false, false)
        )
        val request = DocumentRequest(dataElements)
        val encodedSessionTranscript = Cbor.encode(Tstr("Doesn't matter"))

        val staticAuthData = StaticAuthDataParser(mdocCredentialSign.issuerProvidedData.toByteArray())
            .parse()
        val mergedIssuerNamespaces: Map<String, List<ByteArray>> =
            MdocUtil.mergeIssuerNamesSpaces(
                request,
                document.testMetadata.nameSpacedData,
                staticAuthData
            )
        val deviceResponseGenerator = DeviceResponseGenerator(0)
        deviceResponseGenerator.addDocument(
            DocumentGenerator(DOC_TYPE, staticAuthData.issuerAuth, encodedSessionTranscript.toByteArray())
                .setIssuerNamespaces(mergedIssuerNamespaces)
                .setDeviceNamespacesSignature(
                    NameSpacedData.Builder().build(),
                    mdocCredentialSign.secureArea,
                    mdocCredentialSign.alias,
                    Reason.Unspecified
                )
                .generate()
        )
        val encodedDeviceResponse = deviceResponseGenerator.generate()

        // To verify, parse the response...
        val parser = DeviceResponseParser(
            encodedDeviceResponse,
            encodedSessionTranscript.toByteArray()
        )
        val deviceResponse = parser.parse()
        assertEquals(1, deviceResponse.documents.size.toLong())
        val doc = deviceResponse.documents[0]

        // Check the MSO was properly signed.
        assertEquals(1, doc.issuerCertificateChain.certificates.size.toLong())
        assertEquals(dsCert, doc.issuerCertificateChain.certificates[0])
        assertEquals(DOC_TYPE, doc.docType)
        assertEquals(timeSigned, doc.validityInfoSigned)
        assertEquals(timeValidityBegin, doc.validityInfoValidFrom)
        assertEquals(timeValidityEnd, doc.validityInfoValidUntil)
        assertNull(doc.validityInfoExpectedUpdate)

        // Check DeviceSigned data
        assertEquals(0, doc.deviceNamespaces.size.toLong())
        // Check the key which signed DeviceSigned was the expected one.
        assertEquals(mdocCredentialSign.getAttestation().publicKey, doc.deviceKey)
        // Check DeviceSigned was correctly authenticated.
        assertTrue(doc.deviceSignedAuthenticated)
        assertTrue(doc.deviceSignedAuthenticatedViaSignature)

        // Check IssuerSigned data didn't have any digest failures (meaning all the hashes were correct).
        assertEquals(0, doc.numIssuerEntryDigestMatchFailures.toLong())
        // Check IssuerSigned data was correctly authenticated.
        assertTrue(doc.issuerSignedAuthenticated)

        // Check Issuer Signed data
        assertEquals(2, doc.issuerNamespaces.size.toLong())
        assertEquals("ns1", doc.issuerNamespaces[0])
        assertEquals(3, doc.getIssuerEntryNames("ns1").size.toLong())
        assertEquals("bar1", doc.getIssuerEntryString("ns1", "foo1"))
        assertEquals("bar2", doc.getIssuerEntryString("ns1", "foo2"))
        assertEquals("bar3_override", doc.getIssuerEntryString("ns1", "foo3"))
        assertEquals("ns2", doc.issuerNamespaces[1])
        assertEquals(1, doc.getIssuerEntryNames("ns2").size.toLong())
        assertEquals("foo1", doc.getIssuerEntryString("ns2", "bar1"))

        // Check the new DeviceResponse class can parse the data
        val dr = DeviceResponse.fromDataItem(Cbor.decode(ByteString(encodedDeviceResponse)))
        dr.verify(
            sessionTranscript = Cbor.decode(encodedSessionTranscript),
            atTime = timeValidityBegin
        )
        assertEquals(
            """
                {
                  "ns1": [24(<< {
                    "digestID": 0,
                    "random": h'2b714e4520aabd26420972f8d80c48fa',
                    "elementIdentifier": "foo1",
                    "elementValue": "bar1"
                  } >>), 24(<< {
                    "digestID": 4,
                    "random": h'46905e101902b697c6132dacdfbf5a4b',
                    "elementIdentifier": "foo2",
                    "elementValue": "bar2"
                  } >>), 24(<< {
                    "digestID": 2,
                    "random": h'55b35d23743b5af1e1f2d3976124091d',
                    "elementIdentifier": "foo3",
                    "elementValue": "bar3_override"
                  } >>)],
                  "ns2": [24(<< {
                    "digestID": 1,
                    "random": h'320908313266a9a296f81c7b45ffdecd',
                    "elementIdentifier": "bar1",
                    "elementValue": "foo1"
                  } >>)]
                }
            """.trimIndent(),
            Cbor.toDiagnostics(dr.documents[0].issuerNamespaces.toDataItem(), setOf(DiagnosticOption.PRETTY_PRINT))
        )
        assertEquals(
            "{}",
            Cbor.toDiagnostics(dr.documents[0].deviceNamespaces.toDataItem(), setOf(DiagnosticOption.PRETTY_PRINT))
        )
    }

    @Test
    fun testDocumentGeneratorMac() = runTest {
        provisionDocument()

        // Also check that Mac authentication works. This requires creating an ephemeral
        // reader key... we generate a new response, parse it, and check that the
        // DeviceSigned part is as expected.
        val dataElements = listOf(
            DataElement("ns1", "foo1", false, false),
            DataElement("ns1", "foo2", false, false),
            DataElement("ns1", "foo3", false, false),
            DataElement("ns2", "bar1", false, false),
            DataElement("ns2", "does_not_exist", false, false),
            DataElement("ns_does_not_exist", "boo", false, false)
        )
        val request = DocumentRequest(dataElements)
        val encodedSessionTranscript = Cbor.encode(Tstr("Doesn't matter"))
        val staticAuthData = StaticAuthDataParser(mdocCredentialMac.issuerProvidedData.toByteArray())
            .parse()
        val eReaderKey = AsymmetricKey.anonymous(
            privateKey = Crypto.createEcPrivateKey(EcCurve.P256),
            algorithm = Algorithm.ECDH_P256
        )
        val mergedIssuerNamespaces: Map<String, List<ByteArray>> = MdocUtil.mergeIssuerNamesSpaces(
            request,
            document.testMetadata.nameSpacedData,
            staticAuthData
        )
        val deviceResponseGenerator = DeviceResponseGenerator(0)
        deviceResponseGenerator.addDocument(
            DocumentGenerator(DOC_TYPE, staticAuthData.issuerAuth, encodedSessionTranscript.toByteArray())
                .setIssuerNamespaces(mergedIssuerNamespaces)
                .setDeviceNamespacesMac(
                    NameSpacedData.Builder().build(),
                    mdocCredentialMac.secureArea,
                    mdocCredentialMac.alias,
                    eReaderKey.ecPublicKey,
                    Reason.Unspecified
                )
                .generate()
        )
        val encodedDeviceResponse = deviceResponseGenerator.generate()

        val parser = DeviceResponseParser(
            encodedDeviceResponse,
            encodedSessionTranscript.toByteArray()
        )
        parser.setEphemeralReaderKey(eReaderKey)
        val deviceResponse = parser.parse()
        assertEquals(1, deviceResponse.documents.size.toLong())
        val doc = deviceResponse.documents[0]
        assertTrue(doc.deviceSignedAuthenticated)
        assertFalse(doc.deviceSignedAuthenticatedViaSignature)

        // Check the new DeviceResponse class can parse the data
        val dr = DeviceResponse.fromDataItem(Cbor.decode(ByteString(encodedDeviceResponse)))
        dr.verify(
            sessionTranscript = Cbor.decode(encodedSessionTranscript),
            eReaderKey = eReaderKey as AsymmetricKey.Anonymous,
            atTime = timeValidityBegin
        )
        assertEquals(
            """
                {
                  "ns1": [24(<< {
                    "digestID": 0,
                    "random": h'b18c4204e313c872303161e877fa9b38',
                    "elementIdentifier": "foo1",
                    "elementValue": "bar1"
                  } >>), 24(<< {
                    "digestID": 3,
                    "random": h'e87d6c40e62fcc6a385acc823a163ac7',
                    "elementIdentifier": "foo2",
                    "elementValue": "bar2"
                  } >>), 24(<< {
                    "digestID": 2,
                    "random": h'9c0b3524dc833aaefe8225fa49535898',
                    "elementIdentifier": "foo3",
                    "elementValue": "bar3_override"
                  } >>)],
                  "ns2": [24(<< {
                    "digestID": 4,
                    "random": h'd2f519b1fc0fccc92fdfc1eecf8f02fc',
                    "elementIdentifier": "bar1",
                    "elementValue": "foo1"
                  } >>)]
                }
            """.trimIndent(),
            Cbor.toDiagnostics(dr.documents[0].issuerNamespaces.toDataItem(), setOf(DiagnosticOption.PRETTY_PRINT))
        )
        assertEquals(
            "{}",
            Cbor.toDiagnostics(dr.documents[0].deviceNamespaces.toDataItem(), setOf(DiagnosticOption.PRETTY_PRINT))
        )
    }

    @Test
    fun testDeviceSigned() = runTest {
        provisionDocument()

        val dataElements = listOf(
            DataElement("ns1", "foo1", false, false),
            DataElement("ns1", "foo2", false, false),
            DataElement("ns1", "foo3", false, false),
            DataElement("ns2", "bar1", false, false),
            DataElement("ns2", "does_not_exist", false, false),
            DataElement("ns_does_not_exist", "boo", false, false)
        )
        val eReaderKey = AsymmetricKey.anonymous(
            privateKey = Crypto.createEcPrivateKey(EcCurve.P256),
            algorithm = Algorithm.ECDH_P256
        )
        val request = DocumentRequest(dataElements)
        val encodedSessionTranscript = Cbor.encode(Tstr("Doesn't matter"))
        val staticAuthData = StaticAuthDataParser(mdocCredentialSign.issuerProvidedData.toByteArray())
            .parse()
        val mergedIssuerNamespaces: Map<String, List<ByteArray>> = MdocUtil.mergeIssuerNamesSpaces(
            request,
            document.testMetadata.nameSpacedData,
            staticAuthData
        )

        // Check that DeviceSigned works.
        val deviceSignedData = NameSpacedData.Builder()
            .putEntryString("ns1", "foo_dev", "bar1_override")
            .putEntryString("ns3", "baz1", "bah1")
            .putEntryString("ns4", "baz2", "bah2")
            .putEntryString("ns4", "baz3", "bah3")
            .build()
        val deviceResponseGenerator = DeviceResponseGenerator(0)
        deviceResponseGenerator.addDocument(
            DocumentGenerator(DOC_TYPE, staticAuthData.issuerAuth, encodedSessionTranscript.toByteArray())
                .setIssuerNamespaces(mergedIssuerNamespaces)
                .setDeviceNamespacesSignature(
                    deviceSignedData,
                    mdocCredentialSign.secureArea,
                    mdocCredentialSign.alias,
                    Reason.Unspecified
                )
                .generate()
        )
        val encodedDeviceResponse = deviceResponseGenerator.generate()

        val parser = DeviceResponseParser(
            encodedDeviceResponse,
            encodedSessionTranscript.toByteArray()
        )
        parser.setEphemeralReaderKey(eReaderKey)
        val deviceResponse = parser.parse()
        assertEquals(1, deviceResponse.documents.size.toLong())
        val doc = deviceResponse.documents[0]
        assertTrue(doc.deviceSignedAuthenticated)
        assertTrue(doc.deviceSignedAuthenticatedViaSignature)
        // Check all Issuer Signed data is still there
        assertEquals(2, doc.issuerNamespaces.size.toLong())
        assertEquals("ns1", doc.issuerNamespaces[0])
        assertEquals(3, doc.getIssuerEntryNames("ns1").size.toLong())
        assertEquals("bar1", doc.getIssuerEntryString("ns1", "foo1"))
        assertEquals("bar2", doc.getIssuerEntryString("ns1", "foo2"))
        assertEquals("bar3_override", doc.getIssuerEntryString("ns1", "foo3"))
        assertEquals("ns2", doc.issuerNamespaces[1])
        assertEquals(1, doc.getIssuerEntryNames("ns2").size.toLong())
        assertEquals("foo1", doc.getIssuerEntryString("ns2", "bar1"))
        // Check all Device Signed data is there
        assertEquals(3, doc.deviceNamespaces.size.toLong())
        assertEquals("ns1", doc.deviceNamespaces[0])
        assertEquals(1, doc.getDeviceEntryNames("ns1").size.toLong())
        assertEquals("bar1_override", doc.getDeviceEntryString("ns1", "foo_dev"))
        assertEquals("ns3", doc.deviceNamespaces[1])
        assertEquals(1, doc.getDeviceEntryNames("ns3").size.toLong())
        assertEquals("bah1", doc.getDeviceEntryString("ns3", "baz1"))
        assertEquals("ns4", doc.deviceNamespaces[2])
        assertEquals(2, doc.getDeviceEntryNames("ns4").size.toLong())
        assertEquals("bah2", doc.getDeviceEntryString("ns4", "baz2"))
        assertEquals("bah3", doc.getDeviceEntryString("ns4", "baz3"))

        // Check the new DeviceResponse class can parse the data
        val dr = DeviceResponse.fromDataItem(Cbor.decode(ByteString(encodedDeviceResponse)))
        dr.verify(
            sessionTranscript = Cbor.decode(encodedSessionTranscript),
            atTime = timeValidityBegin
        )
        assertEquals(
            """
                {
                  "ns1": [24(<< {
                    "digestID": 0,
                    "random": h'2b714e4520aabd26420972f8d80c48fa',
                    "elementIdentifier": "foo1",
                    "elementValue": "bar1"
                  } >>), 24(<< {
                    "digestID": 4,
                    "random": h'46905e101902b697c6132dacdfbf5a4b',
                    "elementIdentifier": "foo2",
                    "elementValue": "bar2"
                  } >>), 24(<< {
                    "digestID": 2,
                    "random": h'55b35d23743b5af1e1f2d3976124091d',
                    "elementIdentifier": "foo3",
                    "elementValue": "bar3_override"
                  } >>)],
                  "ns2": [24(<< {
                    "digestID": 1,
                    "random": h'320908313266a9a296f81c7b45ffdecd',
                    "elementIdentifier": "bar1",
                    "elementValue": "foo1"
                  } >>)]
                }
            """.trimIndent(),
            Cbor.toDiagnostics(dr.documents[0].issuerNamespaces.toDataItem(), setOf(DiagnosticOption.PRETTY_PRINT))
        )
        assertEquals(
            """
                {
                  "ns1": {
                    "foo_dev": "bar1_override"
                  },
                  "ns3": {
                    "baz1": "bah1"
                  },
                  "ns4": {
                    "baz2": "bah2",
                    "baz3": "bah3"
                  }
                }
            """.trimIndent(),
            Cbor.toDiagnostics(dr.documents[0].deviceNamespaces.toDataItem(), setOf(DiagnosticOption.PRETTY_PRINT))
        )
    }

    @Test
    fun testDeviceSignedOnly() = runTest {
        provisionDocument()

        val encodedSessionTranscript = Cbor.encode(Tstr("Doesn't matter"))
        val staticAuthData = StaticAuthDataParser(mdocCredentialSign.issuerProvidedData.toByteArray())
            .parse()

        // Check that DeviceSigned works.
        val deviceSignedData = NameSpacedData.Builder()
            .putEntryString("ns1", "foo1", "bar1_override")
            .putEntryString("ns3", "baz1", "bah1")
            .putEntryString("ns4", "baz2", "bah2")
            .putEntryString("ns4", "baz3", "bah3")
            .build()
        val eReaderKey = AsymmetricKey.anonymous(
            privateKey = Crypto.createEcPrivateKey(EcCurve.P256),
            algorithm = Algorithm.ECDH_P256
        )
        val deviceResponseGenerator = DeviceResponseGenerator(0)
        deviceResponseGenerator.addDocument(
            DocumentGenerator(DOC_TYPE, staticAuthData.issuerAuth, encodedSessionTranscript.toByteArray())
                .setDeviceNamespacesSignature(
                    deviceSignedData,
                    mdocCredentialSign.secureArea,
                    mdocCredentialSign.alias,
                    Reason.Unspecified
                )
                .generate()
        )
        val encodedDeviceResponse = deviceResponseGenerator.generate()
        val parser = DeviceResponseParser(
            encodedDeviceResponse,
            encodedSessionTranscript.toByteArray()
        )
        parser.setEphemeralReaderKey(eReaderKey)
        val deviceResponse = parser.parse()
        assertEquals(1, deviceResponse.documents.size.toLong())
        val doc = deviceResponse.documents[0]
        assertTrue(doc.deviceSignedAuthenticated)
        assertTrue(doc.deviceSignedAuthenticatedViaSignature)
        // Check there is no Issuer Signed data
        assertEquals(0, doc.issuerNamespaces.size.toLong())
        // Check all Device Signed data is there
        assertEquals(3, doc.deviceNamespaces.size.toLong())
        assertEquals("ns1", doc.deviceNamespaces[0])
        assertEquals(1, doc.getDeviceEntryNames("ns1").size.toLong())
        assertEquals("bar1_override", doc.getDeviceEntryString("ns1", "foo1"))
        assertEquals("ns3", doc.deviceNamespaces[1])
        assertEquals(1, doc.getDeviceEntryNames("ns3").size.toLong())
        assertEquals("bah1", doc.getDeviceEntryString("ns3", "baz1"))
        assertEquals("ns4", doc.deviceNamespaces[2])
        assertEquals(2, doc.getDeviceEntryNames("ns4").size.toLong())
        assertEquals("bah2", doc.getDeviceEntryString("ns4", "baz2"))
        assertEquals("bah3", doc.getDeviceEntryString("ns4", "baz3"))

        // Check the new DeviceResponse class can parse the data
        val dr = DeviceResponse.fromDataItem(Cbor.decode(ByteString(encodedDeviceResponse)))
        dr.verify(
            sessionTranscript = Cbor.decode(encodedSessionTranscript),
            atTime = timeValidityBegin
        )
        assertEquals(
            "{}",
            Cbor.toDiagnostics(dr.documents[0].issuerNamespaces.toDataItem(), setOf(DiagnosticOption.PRETTY_PRINT))
        )
        assertEquals(
            """
                {
                  "ns1": {
                    "foo1": "bar1_override"
                  },
                  "ns3": {
                    "baz1": "bah1"
                  },
                  "ns4": {
                    "baz2": "bah2",
                    "baz3": "bah3"
                  }
                }
            """.trimIndent(),
            Cbor.toDiagnostics(dr.documents[0].deviceNamespaces.toDataItem(), setOf(DiagnosticOption.PRETTY_PRINT))
        )
    }

    @Test
    fun testDocumentGeneratorDoNotSend() = runTest {
        provisionDocument()

        val ns1_foo2 = DataElement("ns1", "foo2", false, false)
        ns1_foo2.doNotSend = true
        val dataElements = listOf(
            DataElement("ns1", "foo1", false, false),
            ns1_foo2,
            DataElement("ns1", "foo3", false, false),
            DataElement("ns2", "bar1", false, false),
            DataElement("ns2", "does_not_exist", false, false),
            DataElement("ns_does_not_exist", "boo", false, false)
        )
        val request = DocumentRequest(dataElements)
        val encodedSessionTranscript = Cbor.encode(Tstr("Doesn't matter"))

        val staticAuthData = StaticAuthDataParser(mdocCredentialSign.issuerProvidedData.toByteArray())
            .parse()
        val mergedIssuerNamespaces: Map<String, List<ByteArray>> =
            MdocUtil.mergeIssuerNamesSpaces(
                request,
                document.testMetadata.nameSpacedData,
                staticAuthData
            )
        val deviceResponseGenerator = DeviceResponseGenerator(0)
        deviceResponseGenerator.addDocument(
            DocumentGenerator(DOC_TYPE, staticAuthData.issuerAuth, encodedSessionTranscript.toByteArray())
                .setIssuerNamespaces(mergedIssuerNamespaces)
                .setDeviceNamespacesSignature(
                    NameSpacedData.Builder().build(),
                    mdocCredentialSign.secureArea,
                    mdocCredentialSign.alias,
                    Reason.Unspecified
                )
                .generate()
        )
        val encodedDeviceResponse = deviceResponseGenerator.generate()

        // To verify, parse the response...
        val parser = DeviceResponseParser(
            encodedDeviceResponse,
            encodedSessionTranscript.toByteArray()
        )
        val deviceResponse = parser.parse()
        assertEquals(1, deviceResponse.documents.size.toLong())
        val doc = deviceResponse.documents[0]

        // Check the MSO was properly signed.
        assertEquals(1, doc.issuerCertificateChain.certificates.size.toLong())
        assertEquals(dsCert, doc.issuerCertificateChain.certificates[0])
        assertEquals(DOC_TYPE, doc.docType)
        assertEquals(timeSigned, doc.validityInfoSigned)
        assertEquals(timeValidityBegin, doc.validityInfoValidFrom)
        assertEquals(timeValidityEnd, doc.validityInfoValidUntil)
        assertNull(doc.validityInfoExpectedUpdate)

        // Check DeviceSigned data
        assertEquals(0, doc.deviceNamespaces.size.toLong())
        // Check the key which signed DeviceSigned was the expected one.
        assertEquals(mdocCredentialSign.getAttestation().publicKey, doc.deviceKey)
        // Check DeviceSigned was correctly authenticated.
        assertTrue(doc.deviceSignedAuthenticated)
        assertTrue(doc.deviceSignedAuthenticatedViaSignature)

        // Check IssuerSigned data didn't have any digest failures (meaning all the hashes were correct).
        assertEquals(0, doc.numIssuerEntryDigestMatchFailures.toLong())
        // Check IssuerSigned data was correctly authenticated.
        assertTrue(doc.issuerSignedAuthenticated)

        // Check Issuer Signed data
        assertEquals(2, doc.issuerNamespaces.size.toLong())
        assertEquals("ns1", doc.issuerNamespaces[0])
        assertEquals(2, doc.getIssuerEntryNames("ns1").size.toLong())
        assertEquals("bar1", doc.getIssuerEntryString("ns1", "foo1"))
        // Note: "ns1", "foo2" is not returned b/c it was marked as DoNotSend() above
        assertEquals("bar3_override", doc.getIssuerEntryString("ns1", "foo3"))
        assertEquals("ns2", doc.issuerNamespaces[1])
        assertEquals(1, doc.getIssuerEntryNames("ns2").size.toLong())
        assertEquals("foo1", doc.getIssuerEntryString("ns2", "bar1"))

        // Check the new DeviceResponse class can parse the data
        val dr = DeviceResponse.fromDataItem(Cbor.decode(ByteString(encodedDeviceResponse)))
        dr.verify(
            sessionTranscript = Cbor.decode(encodedSessionTranscript),
            atTime = timeValidityBegin
        )
    }

    companion object {
        private const val DOC_TYPE = "com.example.document_xyz"
    }
}