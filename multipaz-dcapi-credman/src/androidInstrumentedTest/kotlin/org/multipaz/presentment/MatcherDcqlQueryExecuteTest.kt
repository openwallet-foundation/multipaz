package org.multipaz.presentment

import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.addJsonObject
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import org.junit.Assert
import org.junit.Test
import kotlinx.io.bytestring.ByteString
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
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.MlKemPublicKey
import org.multipaz.crypto.PrivateKey
import org.multipaz.crypto.PublicKey
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.X500Name
import org.multipaz.crypto.X509CertChain
import org.multipaz.digitalcredentials.DigitalCredentialsCredman
import org.multipaz.digitalcredentials.calculateCredentialDatabase
import org.multipaz.documenttype.knowntypes.DrivingLicense
import org.multipaz.documenttype.knowntypes.EUPersonalID
import org.multipaz.mdoc.credential.KeyBoundMdocCredential
import org.multipaz.mdoc.issuersigned.buildIssuerNamespaces
import org.multipaz.mdoc.mso.MobileSecurityObject
import org.multipaz.mdoc.util.MdocUtil
import org.multipaz.openid.OpenID4VP
import org.multipaz.openid.OpenID4VPClientMetadata
import org.multipaz.openid.OpenID4VPVpFormatsSupported
import org.multipaz.securearea.software.SoftwareCreateKeySettings
import org.multipaz.util.toBase64Url
import org.multipaz.verification.VerifierIdentity
import kotlin.random.Random

// This is like the tests in org.multipaz.openid.dcql.* in commonTest but this time for
// DCQL query execution logic in the matcher (c++) instead of the wallet app (Kotlin)...
//
class MatcherDcqlQueryExecuteTest {
    companion object {
        private const val TAG = "MatcherTest"

        private const val CLIENT_ID = "x509_san_dns:verifier.multipaz.org"
        private const val ORIGIN = "https://verifier.multipaz.org"

        init {
            System.loadLibrary("MatcherTest")
        }

        /** JNI visibility error is expected. */
        @JvmStatic
        external fun executeDcqlQuery(
            request: ByteArray,
            credentialDatabase: ByteArray,
        ): String
    }

    suspend fun testExecuteDcqlQuery(
        signRequest: Boolean,
        encryptionKey: PrivateKey?,
        harnessInitializer: suspend (harness: DocumentStoreTestHarness) -> Unit,
        dcql: String,
        clientMetadata: OpenID4VPClientMetadata? = null,
        responseEncryptionKey: PublicKey? = encryptionKey?.publicKey,
        responseEncryptionAlg: Algorithm? = null,
        transformRequestData: (requestData: JsonObject) -> JsonObject = { it },
    ): String {
        val harness = DocumentStoreTestHarness()
        harness.initialize()
        harnessInitializer(harness)

        val nonce = Random.nextBytes(16).toBase64Url()

        val readerAuthKey = if (signRequest) {
            val key = Crypto.createEcPrivateKey(EcCurve.P256)
            val readerRootCerts = harness.readerRootKey.certChain.certificates
            val cert = MdocUtil.generateReaderCertificate(
                readerRootKey = harness.readerRootKey,
                readerKey = key.publicKey,
                subject = X500Name.fromName("CN=Multipaz Reader Cert Single-Use key"),
                dnsName = "localhost",
                serial = ASN1Integer.fromRandom(128),
                validFrom = readerRootCerts.first().validityNotBefore,
                validUntil = readerRootCerts.first().validityNotAfter
            )
            AsymmetricKey.X509CertifiedExplicit(
                privateKey = key,
                certChain = X509CertChain(listOf(cert) + readerRootCerts)
            )
        } else {
            null
        }

        val requestData = OpenID4VP.generateRequest(
            origin = ORIGIN,
            nonce = nonce,
            responseEncryptionKey = responseEncryptionKey,
            verifierIdentities = buildList {
                readerAuthKey?.let { add(VerifierIdentity(it, CLIENT_ID)) }
            },
            responseMode = OpenID4VP.ResponseMode.DC_API,
            responseUri = null,
            dcqlQuery = Json.decodeFromString(JsonObject.serializer(), dcql),
            clientMetadata = clientMetadata,
            responseEncryptionAlg = responseEncryptionAlg,
        )
        val protocolName = if (signRequest) "openid4vp-v1-signed" else "openid4vp-v1-unsigned"

        val credentialDatabase = calculateCredentialDatabase(
            appName = "Test App",
            documentStore = harness.documentStore,
            documentTypeRepository = harness.documentTypeRepository,
            selectedProtocols = DigitalCredentialsCredman.create().supportedProtocols
        )

        var result = executeDcqlQuery(
            request = buildJsonObject {
                putJsonArray("requests") {
                    addJsonObject {
                        put("protocol", protocolName)
                        put("data", transformRequestData(requestData))
                    }
                }
            }.toString().encodeToByteArray(),
            credentialDatabase = Cbor.encode(credentialDatabase)
        )
        // To get stable output, replace all document IDs with displayName
        for (docId in harness.documentStore.listDocumentIds()) {
            val doc = harness.documentStore.lookupDocument(docId)!!
            result = result.replace(docId, "__${doc.displayName!!}__")
        }
        return result
    }

    // TODO: add tests for more complicated DCQL, including requests for multiple credentials...
    @Test
    fun test_OpenID4VP_mDL_simple() = runTest {
        val dcqlExecutionDump = testExecuteDcqlQuery(
            signRequest = true,
            encryptionKey = null,
            harnessInitializer = { harness -> harness.provisionStandardDocuments() },
            dcql =
                """
                    {
                      "credentials": [{
                          "id": "mDL",
                          "format": "mso_mdoc",
                          "meta": { "doctype_value": "org.iso.18013.5.1.mDL" },
                          "claims": [
                            { "path": ["org.iso.18013.5.1", "age_over_21"] },
                            { "path": ["org.iso.18013.5.1", "portrait"] }
                    ]}]}
                """.trimIndent().trim(),
        )
        Assert.assertEquals(
            """
                DcqlResponse
                  CredentialSet
                    optional false
                    options
                      option
                        members
                          member
                            matches
                              match
                                credential mDL
                                claims
                                  claim
                                    claimName org.iso.18013.5.1.age_over_21
                                    displayName Older than 21 years
                                    value true
                                  claim
                                    claimName org.iso.18013.5.1.portrait
                                    displayName Photo of holder
                                    value 5318 bytes
            """.trimIndent().trim() + "\n",
            dcqlExecutionDump
        )
    }

    @Test
    fun test_OpenID4VP_sdjwt_simple() = runTest {
        val dcqlExecutionDump = testExecuteDcqlQuery(
            signRequest = true,
            encryptionKey = null,
            harnessInitializer = { harness -> harness.provisionStandardDocuments() },
            dcql =
                """
                    {
                      "credentials": [
                        {
                          "id": "pid",
                          "format": "dc+sd-jwt",
                          "meta": {
                            "vct_values": [
                              "urn:eudi:pid:1"
                            ]
                          },
                          "claims": [
                            {
                              "path": [
                                "place_of_birth",
                                "locality"
                              ]
                            },
                            {
                              "path": [
                                "picture"
                              ]
                            }
                          ]
                        }
                      ]
                    }
                """.trimIndent().trim(),
        )
        Assert.assertEquals(
            """
                DcqlResponse
                  CredentialSet
                    optional false
                    options
                      option
                        members
                          member
                            matches
                              match
                                credential EU PID
                                claims
                                  claim
                                    claimName place_of_birth.locality
                                    displayName City of birth
                                    value "Sample City"
                                  claim
                                    claimName picture
                                    displayName Photo of holder
                                    value Image (5318 bytes)
                              match
                                credential EU PID 2
                                claims
                                  claim
                                    claimName place_of_birth.locality
                                    displayName City of birth
                                    value "Sample City"
                                  claim
                                    claimName picture
                                    displayName Photo of holder
                                    value Image (5318 bytes)
            """.trimIndent().trim() + "\n",
            dcqlExecutionDump
        )
    }

    @Test
    fun test_OpenID4VP_sdjwt_otherVcts() = runTest {
        val dcqlExecutionDump = testExecuteDcqlQuery(
            signRequest = true,
            encryptionKey = null,
            harnessInitializer = { harness ->
                harness.provisionSdJwtVc(
                    displayName = "DE PID",
                    vct = "urn:eudi:pid:de:1",
                    otherVcts = listOf(EUPersonalID.EUPID_VCT),
                    data = listOf(
                        "given_name" to JsonPrimitive("Erika"),
                        "family_name" to JsonPrimitive("Mustermann"),
                    )
                )
            },
            dcql =
                """
                    {
                      "credentials": [
                        {
                          "id": "pid",
                          "format": "dc+sd-jwt",
                          "meta": {
                            "vct_values": [
                              "urn:eudi:pid:1"
                            ]
                          },
                          "claims": [
                            {
                              "path": [
                                "given_name"
                              ]
                            }
                          ]
                        }
                      ]
                    }
                """.trimIndent().trim(),
        )
        Assert.assertEquals(
            """
                DcqlResponse
                  CredentialSet
                    optional false
                    options
                      option
                        members
                          member
                            matches
                              match
                                credential DE PID
                                claims
                                  claim
                                    claimName given_name
                                    displayName Given names
                                    value Erika
            """.trimIndent().trim() + "\n",
            dcqlExecutionDump
        )
    }

    @Test
    fun test_mDL_or_PID() = runTest {
        val dcqlExecutionDump = testExecuteDcqlQuery(
            signRequest = true,
            encryptionKey = null,
            harnessInitializer = { harness -> harness.provisionStandardDocuments() },
            dcql =
                """
                    {
                      "credentials": [
                        {
                          "id": "mdl",
                          "format": "mso_mdoc",
                          "meta": {
                            "doctype_value": "org.iso.18013.5.1.mDL"
                          },
                          "claims": [
                            {
                              "path": [
                                "org.iso.18013.5.1",
                                "given_name"
                              ]
                            },
                            {
                              "path": [
                                "org.iso.18013.5.1",
                                "family_name"
                              ]
                            }
                          ]
                        },
                        {
                          "id": "pid",
                          "format": "dc+sd-jwt",
                          "meta": {
                            "vct_values": [
                              "urn:eudi:pid:1"
                            ]
                          },
                          "claims": [
                            {
                              "path": [
                                "family_name"
                              ]
                            },
                            {
                              "path": [
                                "given_name"
                              ]
                            }
                          ]
                        }
                      ],
                      "credential_sets": [
                        {
                          "options": [
                            [
                              "mdl"
                            ],
                            [
                              "pid"
                            ]
                          ]
                        }
                      ]
                    }
                """.trimIndent().trim(),
        )
        Assert.assertEquals(
            """
                DcqlResponse
                  CredentialSet
                    optional false
                    options
                      option
                        members
                          member
                            matches
                              match
                                credential mDL
                                claims
                                  claim
                                    claimName org.iso.18013.5.1.given_name
                                    displayName Given names
                                    value Erika
                                  claim
                                    claimName org.iso.18013.5.1.family_name
                                    displayName Family name
                                    value Mustermann
                      option
                        members
                          member
                            matches
                              match
                                credential EU PID
                                claims
                                  claim
                                    claimName family_name
                                    displayName Family name
                                    value Mustermann
                                  claim
                                    claimName given_name
                                    displayName Given names
                                    value Erika
                              match
                                credential EU PID 2
                                claims
                                  claim
                                    claimName family_name
                                    displayName Family name
                                    value Mustermann
                                  claim
                                    claimName given_name
                                    displayName Given names
                                    value Max
            """.trimIndent().trim() + "\n",
            dcqlExecutionDump
        )
    }

    private suspend fun addCredPid(harness: DocumentStoreTestHarness) {
        harness.provisionSdJwtVc(
            displayName = "my-pid",
            vct = "https://credentials.example.com/identity_credential",
            data = listOf(
                "given_name" to JsonPrimitive("Erika"),
                "family_name" to JsonPrimitive("Mustermann"),
                "address" to buildJsonObject {
                    put("street_address", JsonPrimitive("Sample Street 123"))
                }
            )
        )
    }

    private suspend fun addCredPidMax(harness: DocumentStoreTestHarness) {
        harness.provisionSdJwtVc(
            displayName = "my-pid-max",
            vct = "https://credentials.example.com/identity_credential",
            data = listOf(
                "given_name" to JsonPrimitive("Max"),
                "family_name" to JsonPrimitive("Mustermann"),
                "address" to buildJsonObject {
                    put("street_address", JsonPrimitive("Sample Street 456"))
                }
            )
        )
    }

    private suspend fun addCredOtherPid(harness: DocumentStoreTestHarness) {
        harness.provisionSdJwtVc(
            displayName = "my-other-pid",
            vct = "https://othercredentials.example/pid",
            data = listOf(
                "given_name" to JsonPrimitive("Erika"),
                "family_name" to JsonPrimitive("Mustermann"),
                "address" to buildJsonObject {
                    put("street_address", JsonPrimitive("Sample Street 123"))
                }
            )
        )
    }

    private suspend fun addCredPidReduced1(harness: DocumentStoreTestHarness) {
        harness.provisionSdJwtVc(
            displayName = "my-pid-reduced1",
            vct = "https://credentials.example.com/reduced_identity_credential",
            data = listOf(
                "given_name" to JsonPrimitive("Erika"),
                "family_name" to JsonPrimitive("Mustermann"),
            )
        )
    }

    private suspend fun addCredPidReduced2(harness: DocumentStoreTestHarness) {
        harness.provisionSdJwtVc(
            displayName = "my-pid-reduced2",
            vct = "https://cred.example/residence_credential",
            data = listOf(
                "postal_code" to JsonPrimitive(90210),
                "locality" to JsonPrimitive("Beverly Hills"),
                "region" to JsonPrimitive("Los Angeles Basin"),
            )
        )
    }

    private suspend fun addCredCompanyRewards(harness: DocumentStoreTestHarness) {
        harness.provisionSdJwtVc(
            displayName = "my-reward-card",
            vct = "https://company.example/company_rewards",
            data = listOf(
                "rewards_number" to JsonPrimitive(24601),
            )
        )
    }

    @Test
    fun test_complexQuery_haveAll() = runTest {
        val dcqlExecutionDump = testExecuteDcqlQuery(
            signRequest = true,
            encryptionKey = null,
            harnessInitializer = { harness ->
                harness.initialize()
                addCredPid(harness)
                addCredPidMax(harness)
                addCredOtherPid(harness)
                addCredPidReduced1(harness)
                addCredPidReduced2(harness)
                addCredCompanyRewards(harness)
            },
            dcql =
                """
                    {
                      "credentials": [
                        {
                          "id": "pid",
                          "format": "dc+sd-jwt",
                          "meta": {
                            "vct_values": ["https://credentials.example.com/identity_credential"]
                          },
                          "claims": [
                            {"path": ["given_name"]},
                            {"path": ["family_name"]},
                            {"path": ["address", "street_address"]}
                          ]
                        },
                        {
                          "id": "other_pid",
                          "format": "dc+sd-jwt",
                          "meta": {
                            "vct_values": ["https://othercredentials.example/pid"]
                          },
                          "claims": [
                            {"path": ["given_name"]},
                            {"path": ["family_name"]},
                            {"path": ["address", "street_address"]}
                          ]
                        },
                        {
                          "id": "pid_reduced_cred_1",
                          "format": "dc+sd-jwt",
                          "meta": {
                            "vct_values": ["https://credentials.example.com/reduced_identity_credential"]
                          },
                          "claims": [
                            {"path": ["family_name"]},
                            {"path": ["given_name"]}
                          ]
                        },
                        {
                          "id": "pid_reduced_cred_2",
                          "format": "dc+sd-jwt",
                          "meta": {
                            "vct_values": ["https://cred.example/residence_credential"]
                          },
                          "claims": [
                            {"path": ["postal_code"]},
                            {"path": ["locality"]},
                            {"path": ["region"]}
                          ]
                        },
                        {
                          "id": "nice_to_have",
                          "format": "dc+sd-jwt",
                          "meta": {
                            "vct_values": ["https://company.example/company_rewards"]
                          },
                          "claims": [
                            {"path": ["rewards_number"]}
                          ]
                        }
                      ],
                      "credential_sets": [
                        {
                          "options": [
                            [ "pid" ],
                            [ "other_pid" ],
                            [ "pid_reduced_cred_1", "pid_reduced_cred_2" ]
                          ]
                        },
                        {
                          "required": false,
                          "options": [
                            [ "nice_to_have" ]
                          ]
                        }
                      ]
                    }
                """.trimIndent().trim(),
        )
        Assert.assertEquals(
            """
                DcqlResponse
                  CredentialSet
                    optional false
                    options
                      option
                        members
                          member
                            matches
                              match
                                credential my-pid
                                claims
                                  claim
                                    claimName given_name
                                    displayName given_name
                                    value Erika
                                  claim
                                    claimName family_name
                                    displayName family_name
                                    value Mustermann
                                  claim
                                    claimName address.street_address
                                    displayName street_address
                                    value "Sample Street 123"
                              match
                                credential my-pid-max
                                claims
                                  claim
                                    claimName given_name
                                    displayName given_name
                                    value Max
                                  claim
                                    claimName family_name
                                    displayName family_name
                                    value Mustermann
                                  claim
                                    claimName address.street_address
                                    displayName street_address
                                    value "Sample Street 456"
                      option
                        members
                          member
                            matches
                              match
                                credential my-other-pid
                                claims
                                  claim
                                    claimName given_name
                                    displayName given_name
                                    value Erika
                                  claim
                                    claimName family_name
                                    displayName family_name
                                    value Mustermann
                                  claim
                                    claimName address.street_address
                                    displayName street_address
                                    value "Sample Street 123"
                      option
                        members
                          member
                            matches
                              match
                                credential my-pid-reduced1
                                claims
                                  claim
                                    claimName family_name
                                    displayName family_name
                                    value Mustermann
                                  claim
                                    claimName given_name
                                    displayName given_name
                                    value Erika
                          member
                            matches
                              match
                                credential my-pid-reduced2
                                claims
                                  claim
                                    claimName postal_code
                                    displayName postal_code
                                    value 90210
                                  claim
                                    claimName locality
                                    displayName locality
                                    value Beverly Hills
                                  claim
                                    claimName region
                                    displayName region
                                    value Los Angeles Basin
                  CredentialSet
                    optional true
                    options
                      option
                        members
                          member
                            matches
                              match
                                credential my-reward-card
                                claims
                                  claim
                                    claimName rewards_number
                                    displayName rewards_number
                                    value 24601
            """.trimIndent().trim() + "\n",
            dcqlExecutionDump
        )
    }

    private suspend fun addArrayClaimsPidDocs(harness: DocumentStoreTestHarness) {
        harness.provisionSdJwtVc(
            displayName = "EU PID Erika",
            vct = EUPersonalID.EUPID_VCT,
            data = listOf(
                "given_name" to JsonPrimitive("Erika"),
                "nationalities" to buildJsonArray {
                    add(JsonPrimitive("DE"))
                    add(JsonPrimitive("DK"))
                },
                "degrees" to buildJsonArray {
                    addJsonObject {
                        put("type", JsonPrimitive("Bachelor of Science"))
                    }
                    addJsonObject {
                        put("type", JsonPrimitive("Master of Science"))
                    }
                }
            )
        )
        harness.provisionSdJwtVc(
            displayName = "EU PID Max",
            vct = EUPersonalID.EUPID_VCT,
            data = listOf(
                "given_name" to JsonPrimitive("Max"),
                "nationalities" to buildJsonArray {
                    add(JsonPrimitive("AT"))
                },
                "degrees" to buildJsonArray {
                    addJsonObject {
                        put("type", JsonPrimitive("Doctor of Philosophy"))
                    }
                }
            )
        )
    }

    @Test
    fun test_OpenID4VP_sdjwt_array_claims() = runTest {
        val dcqlExecutionDump = testExecuteDcqlQuery(
            signRequest = true,
            encryptionKey = null,
            harnessInitializer = { harness ->
                addArrayClaimsPidDocs(harness)
            },
            dcql =
                """
                    {
                      "credentials": [
                        {
                          "id": "pid",
                          "format": "dc+sd-jwt",
                          "meta": {
                            "vct_values": ["urn:eudi:pid:1"]
                          },
                          "claims": [
                            {"path": ["given_name"]},
                            {"path": ["nationalities", null]},
                            {"path": ["nationalities", 0]},
                            {"path": ["degrees", null, "type"]}
                          ]
                        }
                      ]
                    }
                """.trimIndent().trim(),
        )
        Assert.assertEquals(
            """
                DcqlResponse
                  CredentialSet
                    optional false
                    options
                      option
                        members
                          member
                            matches
                              match
                                credential EU PID Erika
                                claims
                                  claim
                                    claimName given_name
                                    displayName Given names
                                    value Erika
                                  claim
                                    claimName nationalities.null
                                    displayName Nationality
                                    value ["DE","DK"]
                                  claim
                                    claimName nationalities.0
                                    displayName Nationality
                                    value DE
                                  claim
                                    claimName degrees.null.type
                                    displayName type
                                    value ["Bachelor of Science","Master of Science"]
                              match
                                credential EU PID Max
                                claims
                                  claim
                                    claimName given_name
                                    displayName Given names
                                    value Max
                                  claim
                                    claimName nationalities.null
                                    displayName Nationality
                                    value ["AT"]
                                  claim
                                    claimName nationalities.0
                                    displayName Nationality
                                    value AT
                                  claim
                                    claimName degrees.null.type
                                    displayName type
                                    value ["Doctor of Philosophy"]
            """.trimIndent().trim() + "\n",
            dcqlExecutionDump
        )
    }

    @Test
    fun test_OpenID4VP_sdjwt_array_value_matching() = runTest {
        val matchIndex1Dump = testExecuteDcqlQuery(
            signRequest = true,
            encryptionKey = null,
            harnessInitializer = { harness ->
                addArrayClaimsPidDocs(harness)
            },
            dcql =
                """
                    {
                      "credentials": [
                        {
                          "id": "pid",
                          "format": "dc+sd-jwt",
                          "meta": {
                            "vct_values": ["urn:eudi:pid:1"]
                          },
                          "claims": [
                            {"path": ["given_name"]},
                            {"path": ["nationalities", 1], "values": ["DK"]}
                          ]
                        }
                      ]
                    }
                """.trimIndent().trim(),
        )
        Assert.assertEquals(
            """
                DcqlResponse
                  CredentialSet
                    optional false
                    options
                      option
                        members
                          member
                            matches
                              match
                                credential EU PID Erika
                                claims
                                  claim
                                    claimName given_name
                                    displayName Given names
                                    value Erika
                                  claim
                                    claimName nationalities.1
                                    displayName Nationality
                                    value DK
            """.trimIndent().trim() + "\n",
            matchIndex1Dump
        )

        val matchIndex0Dump = testExecuteDcqlQuery(
            signRequest = true,
            encryptionKey = null,
            harnessInitializer = { harness ->
                addArrayClaimsPidDocs(harness)
            },
            dcql =
                """
                    {
                      "credentials": [
                        {
                          "id": "pid",
                          "format": "dc+sd-jwt",
                          "meta": {
                            "vct_values": ["urn:eudi:pid:1"]
                          },
                          "claims": [
                            {"path": ["given_name"]},
                            {"path": ["nationalities", 0], "values": ["AT"]}
                          ]
                        }
                      ]
                    }
                """.trimIndent().trim(),
        )
        Assert.assertEquals(
            """
                DcqlResponse
                  CredentialSet
                    optional false
                    options
                      option
                        members
                          member
                            matches
                              match
                                credential EU PID Max
                                claims
                                  claim
                                    claimName given_name
                                    displayName Given names
                                    value Max
                                  claim
                                    claimName nationalities.0
                                    displayName Nationality
                                    value AT
            """.trimIndent().trim() + "\n",
            matchIndex0Dump
        )

        // Value matching is not defined on array wildcard selections
        val matchWildcardNoResultDump = testExecuteDcqlQuery(
            signRequest = true,
            encryptionKey = null,
            harnessInitializer = { harness ->
                addArrayClaimsPidDocs(harness)
            },
            dcql =
                """
                    {
                      "credentials": [
                        {
                          "id": "pid",
                          "format": "dc+sd-jwt",
                          "meta": {
                            "vct_values": ["urn:eudi:pid:1"]
                          },
                          "claims": [
                            {"path": ["given_name"]},
                            {"path": ["nationalities", null], "values": ["DK"]}
                          ]
                        }
                      ]
                    }
                """.trimIndent().trim(),
        )
        Assert.assertEquals(
            "",
            matchWildcardNoResultDump
        )
    }

    @Test
    fun test_OpenID4VP_sdjwt_multiple() = runTest {
        val withoutCredentialSetsDump = testExecuteDcqlQuery(
            signRequest = true,
            encryptionKey = null,
            harnessInitializer = { harness -> harness.provisionStandardDocuments() },
            dcql =
                """
                    {
                      "credentials": [
                        {
                          "id": "pid",
                          "format": "dc+sd-jwt",
                          "multiple": true,
                          "meta": {
                            "vct_values": [
                              "urn:eudi:pid:1"
                            ]
                          },
                          "claims": [
                            {
                              "path": [
                                "given_name"
                              ]
                            }
                          ]
                        }
                      ]
                    }
                """.trimIndent().trim(),
        )
        Assert.assertEquals(
            """
                DcqlResponse
                  CredentialSet
                    optional false
                    options
                      option
                        members
                          member
                            matches
                              match
                                credential EU PID
                                claims
                                  claim
                                    claimName given_name
                                    displayName Given names
                                    value Erika
                          member
                            matches
                              match
                                credential EU PID 2
                                claims
                                  claim
                                    claimName given_name
                                    displayName Given names
                                    value Max
            """.trimIndent().trim() + "\n",
            withoutCredentialSetsDump
        )

        val withCredentialSetsDump = testExecuteDcqlQuery(
            signRequest = true,
            encryptionKey = null,
            harnessInitializer = { harness -> harness.provisionStandardDocuments() },
            dcql =
                """
                    {
                      "credentials": [
                        {
                          "id": "mdl",
                          "format": "mso_mdoc",
                          "meta": {
                            "doctype_value": "org.iso.18013.5.1.mDL"
                          },
                          "claims": [
                            {
                              "path": [
                                "org.iso.18013.5.1",
                                "given_name"
                              ]
                            }
                          ]
                        },
                        {
                          "id": "pid",
                          "format": "dc+sd-jwt",
                          "multiple": true,
                          "meta": {
                            "vct_values": [
                              "urn:eudi:pid:1"
                            ]
                          },
                          "claims": [
                            {
                              "path": [
                                "given_name"
                              ]
                            }
                          ]
                        }
                      ],
                      "credential_sets": [
                        {
                          "options": [
                            ["mdl", "pid"]
                          ]
                        }
                      ]
                    }
                """.trimIndent().trim(),
        )
        Assert.assertEquals(
            """
                DcqlResponse
                  CredentialSet
                    optional false
                    options
                      option
                        members
                          member
                            matches
                              match
                                credential mDL
                                claims
                                  claim
                                    claimName org.iso.18013.5.1.given_name
                                    displayName Given names
                                    value Erika
                          member
                            matches
                              match
                                credential EU PID
                                claims
                                  claim
                                    claimName given_name
                                    displayName Given names
                                    value Erika
                          member
                            matches
                              match
                                credential EU PID 2
                                claims
                                  claim
                                    claimName given_name
                                    displayName Given names
                                    value Max
            """.trimIndent().trim() + "\n",
            withCredentialSetsDump
        )
    }

    @Test
    fun test_OpenID4VP_vpFormatsSupported_filtering() = runTest {
        val mdlDcql =
            """
                {
                  "credentials": [{
                    "id": "mDL",
                    "format": "mso_mdoc",
                    "meta": { "doctype_value": "org.iso.18013.5.1.mDL" },
                    "claims": [
                      { "path": ["org.iso.18013.5.1", "age_over_21"] }
                    ]
                  }]
                }
            """.trimIndent().trim()

        // Disjoint algorithm list -> no match
        val mismatchedDump = testExecuteDcqlQuery(
            signRequest = true,
            encryptionKey = null,
            harnessInitializer = { harness -> harness.provisionStandardDocuments() },
            dcql = mdlDcql,
            clientMetadata = OpenID4VPClientMetadata(
                vpFormatsSupported = OpenID4VPVpFormatsSupported(
                    msoMdoc = OpenID4VPVpFormatsSupported.MsoMdocFormat(
                        issuerAuthAlgValues = listOf(-36),
                    ),
                ),
            ),
        )
        Assert.assertEquals("", mismatchedDump)

        // Matching ES256 (-7) -> matches mDL
        val matchedDump = testExecuteDcqlQuery(
            signRequest = true,
            encryptionKey = null,
            harnessInitializer = { harness -> harness.provisionStandardDocuments() },
            dcql = mdlDcql,
            clientMetadata = OpenID4VPClientMetadata(
                vpFormatsSupported = OpenID4VPVpFormatsSupported(
                    msoMdoc = OpenID4VPVpFormatsSupported.MsoMdocFormat(
                        issuerAuthAlgValues = listOf(-7),
                        deviceAuthAlgValues = listOf(-7),
                    ),
                ),
            ),
        )
        Assert.assertTrue(matchedDump.contains("credential mDL"))
    }

    @Test
    fun test_OpenID4VP_multiProfileSameDocument() = runTest {
        val mdlDcql =
            """
                {
                  "credentials": [{
                    "id": "mDL",
                    "format": "mso_mdoc",
                    "meta": { "doctype_value": "org.iso.18013.5.1.mDL" },
                    "claims": [
                      { "path": ["org.iso.18013.5.1", "given_name"] }
                    ]
                  }]
                }
            """.trimIndent().trim()

        val initializer: suspend (harness: DocumentStoreTestHarness) -> Unit = { harness ->
            harness.provisionStandardDocuments()
            val p384DsPriv = Crypto.createEcPrivateKey(EcCurve.P384)
            val p384DsCert = MdocUtil.generateDsCertificate(
                iacaKey = harness.iacaKey,
                dsKey = p384DsPriv.publicKey,
                subject = X500Name.fromName("CN=Test P384 DS"),
                serial = ASN1Integer(99),
                validFrom = harness.validFrom,
                validUntil = harness.validUntil,
            )
            val p384DsKey = AsymmetricKey.X509CertifiedExplicit(
                privateKey = p384DsPriv,
                certChain = X509CertChain(listOf(p384DsCert) + harness.iacaKey.certChain.certificates),
            )
            val cred = KeyBoundMdocCredential.create(
                document = harness.docMdl,
                asReplacementForIdentifier = null,
                domain = "mdoc_p384",
                secureArea = harness.softwareSecureArea,
                docType = DrivingLicense.MDL_DOCTYPE,
                createKeySettings = SoftwareCreateKeySettings.Builder()
                    .setAlgorithm(Algorithm.ESP384)
                    .build(),
            )
            val namespaces = buildIssuerNamespaces {
                addNamespace(DrivingLicense.MDL_NAMESPACE) {
                    addDataElement("given_name", Tstr("Erika"))
                }
            }
            val mso = MobileSecurityObject(
                version = "1.0",
                docType = DrivingLicense.MDL_DOCTYPE,
                signedAt = harness.signedAt,
                validFrom = harness.validFrom,
                validUntil = harness.validUntil,
                expectedUpdate = null,
                digestAlgorithm = Algorithm.SHA256,
                valueDigests = namespaces.getValueDigests(Algorithm.SHA256),
                deviceKey = cred.getAttestation().publicKey,
            )
            val taggedMso = Cbor.encode(Tagged(Tagged.ENCODED_CBOR, Bstr(Cbor.encode(mso.toDataItem()))))
            val encodedIssuerAuth = Cbor.encode(
                Cose.coseSign1Sign(
                    p384DsKey,
                    taggedMso,
                    true,
                    protectedHeaders = mapOf<CoseLabel, DataItem>(
                        CoseNumberLabel(Cose.COSE_LABEL_ALG) to
                            Algorithm.ES384.coseAlgorithmIdentifier!!.toDataItem(),
                    ),
                    unprotectedHeaders = mapOf<CoseLabel, DataItem>(
                        CoseNumberLabel(Cose.COSE_LABEL_X5CHAIN) to p384DsKey.certChain.toDataItem(),
                    ),
                ).toDataItem()
            )
            cred.certify(
                ByteString(
                    Cbor.encode(
                        buildCborMap {
                            put("nameSpaces", namespaces.toDataItem())
                            put("issuerAuth", RawCbor(encodedIssuerAuth))
                        }
                    )
                )
            )
        }

        // Requesting ES384 (-35) matches via the P-384 credential profile on the same mDL Document
        val p384Dump = testExecuteDcqlQuery(
            signRequest = true,
            encryptionKey = null,
            harnessInitializer = initializer,
            dcql = mdlDcql,
            clientMetadata = OpenID4VPClientMetadata(
                vpFormatsSupported = OpenID4VPVpFormatsSupported(
                    msoMdoc = OpenID4VPVpFormatsSupported.MsoMdocFormat(
                        issuerAuthAlgValues = listOf(-35),
                        deviceAuthAlgValues = listOf(-35),
                    ),
                ),
            ),
        )
        Assert.assertTrue(p384Dump.contains("credential mDL"))

        // Requesting EdDSA (-8) matches neither P-256 nor P-384 profile
        val noneDump = testExecuteDcqlQuery(
            signRequest = true,
            encryptionKey = null,
            harnessInitializer = initializer,
            dcql = mdlDcql,
            clientMetadata = OpenID4VPClientMetadata(
                vpFormatsSupported = OpenID4VPVpFormatsSupported(
                    msoMdoc = OpenID4VPVpFormatsSupported.MsoMdocFormat(
                        issuerAuthAlgValues = listOf(-8),
                    ),
                ),
            ),
        )
        Assert.assertEquals("", noneDump)
    }

    @Test
    fun test_OpenID4VP_joseHpke_encryption() = runTest {
        val mdlDcql =
            """
                {
                  "credentials": [{
                    "id": "mDL",
                    "format": "mso_mdoc",
                    "meta": { "doctype_value": "org.iso.18013.5.1.mDL" },
                    "claims": [
                      { "path": ["org.iso.18013.5.1", "age_over_21"] }
                    ]
                  }]
                }
            """.trimIndent().trim()

        val p384Key = Crypto.createEcPrivateKey(EcCurve.P384)
        val hpke1Dump = testExecuteDcqlQuery(
            signRequest = true,
            encryptionKey = p384Key,
            responseEncryptionAlg = Algorithm.HPKE_1,
            harnessInitializer = { harness -> harness.provisionStandardDocuments() },
            dcql = mdlDcql,
        )
        Assert.assertTrue(
            "Expected mDL match for HPKE-1 dc_api.jwt, got:\n$hpke1Dump",
            hpke1Dump.contains("credential mDL")
        )

        // Unsupported enc values in OpenID4VPClientMetadata for HPKE-1 Integrated should still match
        val hpke1UnsupportedEncDump = testExecuteDcqlQuery(
            signRequest = true,
            encryptionKey = p384Key,
            responseEncryptionAlg = Algorithm.HPKE_1,
            harnessInitializer = { harness -> harness.provisionStandardDocuments() },
            dcql = mdlDcql,
            clientMetadata = OpenID4VPClientMetadata(
                encryptedResponseEncValuesSupported = listOf("XC20P"),
            ),
        )
        Assert.assertTrue(
            "Expected HPKE-1 Integrated to ignore encrypted_response_enc_values_supported, got:\n$hpke1UnsupportedEncDump",
            hpke1UnsupportedEncDump.contains("credential mDL")
        )

        // HPKE-12 (ML-KEM-768 AKP) also matches and executes DCQL cleanly
        val mlKemPub = MlKemPublicKey(Algorithm.ML_KEM_768, ByteString(ByteArray(1184) { 3 }))
        val hpke12Dump = testExecuteDcqlQuery(
            signRequest = true,
            encryptionKey = null,
            responseEncryptionKey = mlKemPub,
            responseEncryptionAlg = Algorithm.HPKE_12,
            harnessInitializer = { harness -> harness.provisionStandardDocuments() },
            dcql = mdlDcql,
        )
        Assert.assertTrue(
            "Expected mDL match for HPKE-12 dc_api.jwt, got:\n$hpke12Dump",
            hpke12Dump.contains("credential mDL")
        )
    }
}
