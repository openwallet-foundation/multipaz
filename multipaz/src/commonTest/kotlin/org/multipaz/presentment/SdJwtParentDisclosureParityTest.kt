package org.multipaz.presentment

import kotlinx.coroutines.test.runTest
import kotlinx.io.bytestring.ByteString
import kotlinx.io.bytestring.encodeToByteString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.add
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlinx.serialization.json.putJsonObject
import org.multipaz.asn1.ASN1Integer
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.Simple
import org.multipaz.cbor.Tstr
import org.multipaz.cbor.addCborArray
import org.multipaz.cbor.buildCborArray
import org.multipaz.cbor.buildCborMap
import org.multipaz.claim.Claim
import org.multipaz.claim.JsonClaim
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.Hpke
import org.multipaz.crypto.JsonWebEncryption
import org.multipaz.crypto.JsonWebSignature
import org.multipaz.crypto.X500Name
import org.multipaz.crypto.X509CertChain
import org.multipaz.crypto.X509KeyUsage
import org.multipaz.crypto.buildX509Cert
import org.multipaz.document.Document
import org.multipaz.documenttype.DocumentAttributeSensitivity
import org.multipaz.documenttype.DocumentAttributeType
import org.multipaz.documenttype.DocumentType
import org.multipaz.documenttype.DocumentTypeRepository
import org.multipaz.documenttype.knowntypes.EUPersonalID
import org.multipaz.eventlogger.Event
import org.multipaz.eventlogger.EventLogger
import org.multipaz.eventlogger.EventPresentmentDataDocument
import org.multipaz.eventlogger.EventPresentmentDigitalCredentialsMdocApi
import org.multipaz.eventlogger.EventPresentmentDigitalCredentialsOpenID4VP
import org.multipaz.mdoc.request.DeviceRequestInfo
import org.multipaz.mdoc.request.DocRequestInfo
import org.multipaz.mdoc.request.DocumentSet
import org.multipaz.mdoc.request.EncryptionParameters
import org.multipaz.mdoc.request.UseCase
import org.multipaz.mdoc.request.buildDeviceRequest
import org.multipaz.mdoc.response.DeviceResponse
import org.multipaz.mdoc.util.MdocUtil
import org.multipaz.openid.OpenID4VP
import org.multipaz.prompt.promptModelSilentConsent
import org.multipaz.request.OpenID4VPRequesterIdentity
import org.multipaz.sdjwt.DisclosureMetadata
import org.multipaz.sdjwt.DisclosureMetadata.Companion.listOfArrayDisclosures
import org.multipaz.sdjwt.SdJwt
import org.multipaz.sdjwt.credential.KeyBoundSdJwtVcCredential
import org.multipaz.sdjwt.credential.KeylessSdJwtVcCredential
import org.multipaz.securearea.software.SoftwareCreateKeySettings
import org.multipaz.trustmanagement.TrustMetadata
import org.multipaz.util.fromBase64Url
import org.multipaz.util.toBase64Url
import org.multipaz.util.truncateToWholeSeconds
import org.multipaz.util.zlibInflate
import org.multipaz.verification.VerifierIdentity
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlin.time.Clock
import kotlin.time.Duration.Companion.hours

/**
 * End-to-end parity tests ensuring SD-JWT consent prompts, audit logs, and wire payloads match.
 *
 * When an issuer places plain members or array elements inside a selectively disclosable parent
 * claim (flat or hybrid layouts), or places user claims directly in the clear JWT payload, filtering
 * for a nested claim keeps the entire parent disclosure and sends all sibling values on the wire.
 * These tests independently decode raw SD-JWT compact serializations from protocol responses
 * (without calling [SdJwt.getRevealedClaims]) and assert exact leaf-claim equality across:
 * 1. The consent prompt ([PresentmentCredentialMatch.disclosedClaims]),
 * 2. The recorded audit log ([EventPresentmentDataDocument.disclosedClaims]), both in memory and
 *    after CBOR serialization/deserialization, and
 * 3. Every concrete non-protocol claim actually released on the wire.
 */
class SdJwtParentDisclosureParityTest {

    companion object {
        private const val ORIGIN = "https://verifier.multipaz.org"
        private const val APP_ID = "org.multipaz.testApp"
        private const val CLIENT_ID = "x509_san_dns:verifier.multipaz.org"
        private const val DNS_NAME = "verifier.multipaz.org"
        private const val RESPONSE_URI = "https://verifier.multipaz.org/direct_post"

        private val WIRE_PROTOCOL_CLAIMS = setOf(
            "iss",
            "sub",
            "aud",
            "exp",
            "nbf",
            "iat",
            "jti",
            "cnf",
            "vct",
            "vct#integrity",
            "status",
        )
    }

    private sealed interface PathSeg {
        data class Key(val name: String) : PathSeg
        data class Index(val index: Int) : PathSeg
    }

    private data class WireLeaf(
        val path: List<PathSeg>,
        val value: JsonElement,
    )

    private class RecordingEventLogger : EventLogger {
        val events = mutableListOf<Event>()

        override suspend fun addEvent(event: Event): Event {
            events.add(event)
            return event
        }

        override fun addEventAsync(event: Event) {
            events.add(event)
        }
    }

    private class ParitySource(
        val source: PresentmentSource,
        val consentSelections: MutableList<PresentmentSelection> = mutableListOf(),
        val eventLogger: RecordingEventLogger = RecordingEventLogger(),
    )

    /**
     * Decodes a presented SD-JWT / SD-JWT+KB compact serialization from raw wire bytes without
     * calling [SdJwt.getRevealedClaims], returning every non-protocol revealed concrete leaf.
     */
    private suspend fun decodeWireRevealedLeafClaims(compactSerialization: String): Set<WireLeaf> {
        val parts = compactSerialization.split("~")
        val jwtSegments = parts[0].split(".")
        val jwtBody = Json.parseToJsonElement(
            jwtSegments[1].fromBase64Url().decodeToString()
        ).jsonObject
        val sdAlg = jwtBody["_sd_alg"]?.jsonPrimitive?.content ?: "sha-256"
        val digestAlg = when (sdAlg) {
            "sha-256" -> Algorithm.SHA256
            "sha-384" -> Algorithm.SHA384
            "sha-512" -> Algorithm.SHA512
            else -> error("Unsupported _sd_alg in test: $sdAlg")
        }
        val digestToDisclosure = mutableMapOf<String, JsonArray>()
        for (rawDisclosure in parts.subList(1, parts.size - 1)) {
            if (rawDisclosure.isEmpty()) continue
            val digest = Crypto.digest(digestAlg, rawDisclosure.encodeToByteArray()).toBase64Url()
            val decoded = Json.parseToJsonElement(
                rawDisclosure.fromBase64Url().decodeToString()
            ).jsonArray
            digestToDisclosure[digest] = decoded
        }
        val out = mutableSetOf<WireLeaf>()
        walkWireObject(
            obj = jwtBody,
            path = emptyList(),
            inDisclosure = false,
            digestToDisclosure = digestToDisclosure,
            out = out,
        )
        return out
    }

    private fun walkWireValue(
        elem: JsonElement,
        path: List<PathSeg>,
        inDisclosure: Boolean,
        digestToDisclosure: Map<String, JsonArray>,
        out: MutableSet<WireLeaf>,
    ) {
        when (elem) {
            is JsonPrimitive -> out.add(WireLeaf(path, elem))
            is JsonObject -> if (elem.isEmpty()) {
                out.add(WireLeaf(path, elem))
            } else {
                walkWireObject(elem, path, inDisclosure, digestToDisclosure, out)
            }
            is JsonArray -> if (elem.isEmpty()) {
                out.add(WireLeaf(path, elem))
            } else {
                walkWireArray(elem, path, inDisclosure, digestToDisclosure, out)
            }
        }
    }

    private fun walkWireObject(
        obj: JsonObject,
        path: List<PathSeg>,
        inDisclosure: Boolean,
        digestToDisclosure: Map<String, JsonArray>,
        out: MutableSet<WireLeaf>,
    ) {
        for ((key, value) in obj) {
            if (key == "_sd" || (path.isEmpty() && key == "_sd_alg")) continue
            if (!inDisclosure && path.isEmpty() && key in WIRE_PROTOCOL_CLAIMS) continue
            walkWireValue(value, path + PathSeg.Key(key), inDisclosure, digestToDisclosure, out)
        }
        val sdDigests = obj["_sd"]?.jsonArray ?: return
        for (digestElem in sdDigests) {
            val digest = digestElem.jsonPrimitive.content
            val disclosure = digestToDisclosure[digest] ?: continue
            val claimName = disclosure[1].jsonPrimitive.content
            val claimValue = disclosure[2]
            walkWireValue(claimValue, path + PathSeg.Key(claimName), true, digestToDisclosure, out)
        }
    }

    private fun walkWireArray(
        arr: JsonArray,
        path: List<PathSeg>,
        inDisclosure: Boolean,
        digestToDisclosure: Map<String, JsonArray>,
        out: MutableSet<WireLeaf>,
    ) {
        arr.forEachIndexed { idx, elem ->
            val placeholderDigest = (elem as? JsonObject)
                ?.takeIf { it.size == 1 && it.containsKey("...") }
                ?.get("...")
                ?.jsonPrimitive
                ?.content
            if (placeholderDigest != null) {
                val disclosure = digestToDisclosure[placeholderDigest] ?: return@forEachIndexed
                walkWireValue(disclosure[1], path + PathSeg.Index(idx), true, digestToDisclosure, out)
            } else {
                walkWireValue(elem, path + PathSeg.Index(idx), inDisclosure, digestToDisclosure, out)
            }
        }
    }

    /**
     * Flattens wallet-side [Claim] objects into canonical [WireLeaf] entries so whole-object and
     * `null`-wildcard requested claims can be compared directly against wire-decoded leaf claims.
     */
    private fun claimsToLeafSet(claims: List<Claim>): Set<WireLeaf> {
        val out = mutableSetOf<WireLeaf>()
        for (claim in claims) {
            val jsonClaim = assertIs<JsonClaim>(claim)
            val nullIndex = jsonClaim.claimPath.indexOfFirst { it is JsonNull }
            if (nullIndex == -1) {
                val segs = jsonClaim.claimPath.map { component ->
                    val primitive = component.jsonPrimitive
                    if (primitive.isString) {
                        PathSeg.Key(primitive.content)
                    } else {
                        PathSeg.Index(primitive.intOrNull!!)
                    }
                }
                collectClaimLeaves(segs, jsonClaim.value, out)
            } else {
                val elements = jsonClaim.value.jsonArray
                for (arrIdx in elements.indices) {
                    val segs = jsonClaim.claimPath.mapIndexed { pos, component ->
                        if (pos == nullIndex) {
                            PathSeg.Index(arrIdx)
                        } else {
                            val primitive = component.jsonPrimitive
                            if (primitive.isString) {
                                PathSeg.Key(primitive.content)
                            } else {
                                PathSeg.Index(primitive.intOrNull!!)
                            }
                        }
                    }
                    collectClaimLeaves(segs, elements[arrIdx], out)
                }
            }
        }
        return out
    }

    private fun collectClaimLeaves(
        path: List<PathSeg>,
        elem: JsonElement,
        out: MutableSet<WireLeaf>,
    ) {
        when (elem) {
            is JsonPrimitive -> out.add(WireLeaf(path, elem))
            is JsonObject -> if (elem.isEmpty()) {
                out.add(WireLeaf(path, elem))
            } else {
                for ((k, v) in elem) {
                    collectClaimLeaves(path + PathSeg.Key(k), v, out)
                }
            }
            is JsonArray -> if (elem.isEmpty()) {
                out.add(WireLeaf(path, elem))
            } else {
                elem.forEachIndexed { idx, v ->
                    collectClaimLeaves(path + PathSeg.Index(idx), v, out)
                }
            }
        }
    }

    private fun createParitySource(harness: DocumentStoreTestHarness): ParitySource {
        val parity = ParitySource(source = harness.presentmentSource)
        val source = SimplePresentmentSource(
            documentStore = harness.documentStore,
            documentTypeRepository = harness.documentTypeRepository,
            eventLogger = parity.eventLogger,
            resolveTrustFn = harness.presentmentSource::resolveTrust,
            showConsentPromptFn = { requester, trustedId, data, preselected, onDocsInFocus ->
                val selection = promptModelSilentConsent(
                    requester = requester,
                    trustedRequesterIdentity = trustedId,
                    presentmentData = data,
                    preselectedDocuments = preselected,
                    onDocumentsInFocus = onDocsInFocus,
                )
                if (selection != null) {
                    parity.consentSelections.add(selection)
                }
                selection
            },
            preferSignatureToKeyAgreement = true,
            domainsMdocSignature = listOf("mdoc"),
            domainsKeylessMdoc = listOf("mdoc_keyless"),
            domainsKeyBoundSdJwt = listOf("sdjwt"),
            domainsKeylessSdJwt = listOf("sdjwt_keyless"),
        )
        return ParitySource(
            source = source,
            consentSelections = parity.consentSelections,
            eventLogger = parity.eventLogger,
        )
    }

    private suspend fun provisionSdJwtFromMetadata(
        harness: DocumentStoreTestHarness,
        vct: String,
        claimsWithMetadata: JsonObject,
        keyless: Boolean = false,
        displayName: String = "Test SD-JWT",
    ): Document {
        harness.initialize()
        val document = harness.documentStore.createDocument(displayName = displayName)
        if (keyless) {
            val credential = KeylessSdJwtVcCredential.create(
                document = document,
                asReplacementForIdentifier = null,
                domain = "sdjwt_keyless",
                vct = vct,
            )
            val sdJwt = SdJwt.createFromMetadata(
                issuerKey = harness.dsKey,
                kbKey = null,
                claims = claimsWithMetadata,
                creationTime = harness.signedAt,
                expiresIn = harness.validUntil - harness.signedAt,
            )
            credential.certify(sdJwt.compactSerialization.encodeToByteString())
        } else {
            val credential = KeyBoundSdJwtVcCredential.create(
                document = document,
                asReplacementForIdentifier = null,
                domain = "sdjwt",
                secureArea = harness.softwareSecureArea,
                vct = vct,
                createKeySettings = SoftwareCreateKeySettings.Builder().build(),
            )
            val sdJwt = SdJwt.createFromMetadata(
                issuerKey = harness.dsKey,
                kbKey = credential.getAttestation().publicKey,
                claims = claimsWithMetadata,
                creationTime = harness.signedAt,
                expiresIn = harness.validUntil - harness.signedAt,
            )
            credential.certify(sdJwt.compactSerialization.encodeToByteString())
        }
        return document
    }

    private suspend fun makeVerifierIdentity(
        harness: DocumentStoreTestHarness,
        dnsName: String = DNS_NAME,
        clientId: String = CLIENT_ID,
    ): VerifierIdentity {
        val readerKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val rootCerts = harness.readerRootKey.certChain.certificates
        val cert = MdocUtil.generateReaderCertificate(
            readerRootKey = harness.readerRootKey,
            readerKey = readerKey.publicKey,
            subject = X500Name.fromName("CN=Multipaz Test Reader"),
            dnsName = dnsName,
            serial = ASN1Integer.fromRandom(128),
            validFrom = rootCerts.first().validityNotBefore,
            validUntil = rootCerts.first().validityNotAfter,
        )
        return VerifierIdentity(
            key = AsymmetricKey.X509CertifiedExplicit(
                certChain = X509CertChain(listOf(cert) + rootCerts),
                privateKey = readerKey,
            ),
            clientId = clientId,
        )
    }

    /**
     * Asserts exact parity between raw wire-revealed claims, consent prompt claims, in-memory event
     * log claims, and CBOR round-tripped event log claims (including attribute/retention metadata).
     */
    private suspend fun verifyParity(
        wireSdJwtCompact: String,
        consentMatch: PresentmentCredentialMatch,
        eventDoc: EventPresentmentDataDocument,
        documentTypeRepository: DocumentTypeRepository,
    ) {
        val wireLeaves = decodeWireRevealedLeafClaims(wireSdJwtCompact)
        val consentLeaves = claimsToLeafSet(consentMatch.disclosedClaims)
        val eventLeaves = claimsToLeafSet(eventDoc.disclosedClaims)
        assertEquals(wireLeaves, consentLeaves, "Consent disclosedClaims diverged from wire")
        assertEquals(wireLeaves, eventLeaves, "Event log disclosedClaims diverged from wire")

        val roundTripped = EventPresentmentDataDocument.fromDataItem(
            dataItem = eventDoc.toDataItem(),
            documentTypeRepository = documentTypeRepository,
        )
        assertEquals(eventDoc.additionalDisclosedClaims.size, roundTripped.additionalDisclosedClaims.size)
        assertEquals(
            wireLeaves,
            claimsToLeafSet(roundTripped.disclosedClaims),
            "Round-tripped event disclosedClaims diverged from wire",
        )
        assertEquals(
            eventDoc.retainedDisclosedClaims.map { it.displayName to it.render() }.toSet(),
            roundTripped.retainedDisclosedClaims.map { it.displayName to it.render() }.toSet(),
        )
        assertEquals(
            eventDoc.nonRetainedDisclosedClaims.map { it.displayName to it.render() }.toSet(),
            roundTripped.nonRetainedDisclosedClaims.map { it.displayName to it.render() }.toSet(),
        )
        for ((orig, restored) in eventDoc.additionalDisclosedClaims.zip(roundTripped.additionalDisclosedClaims)) {
            if (orig.attribute != null) {
                assertNotNull(
                    restored.attribute,
                    "Expected attribute to be restored for ${orig.displayName}",
                )
            }
        }
    }

    private suspend fun executeDcApiOpenId4Vp(
        harness: DocumentStoreTestHarness,
        protocol: String,
        dcql: JsonObject,
        encryptResponse: Boolean,
        wrapMultisignedInRequest: Boolean = false,
        verifiersCount: Int = when (protocol) {
            "openid4vp-v1-signed" -> 1
            "openid4vp-v1-multisigned" -> 2
            else -> 0
        },
    ): Triple<String, PresentmentCredentialMatch, EventPresentmentDataDocument> {
        val paritySource = createParitySource(harness)
        val version = if (protocol == "openid4vp") {
            OpenID4VP.Version.DRAFT_24
        } else {
            OpenID4VP.Version.DRAFT_29
        }
        val encKey = if (encryptResponse) Crypto.createEcPrivateKey(EcCurve.P256) else null
        val verifiers = (0 until verifiersCount).map { idx ->
            val dns = if (idx == 0) DNS_NAME else "secondary.verifier.multipaz.org"
            makeVerifierIdentity(harness, dnsName = dns, clientId = "x509_san_dns:$dns")
        }
        val rawRequest = OpenID4VP.generateRequest(
            version = version,
            origin = ORIGIN,
            nonce = "parity-nonce-${Random.nextInt()}",
            responseEncryptionKey = encKey?.publicKey,
            verifierIdentities = verifiers,
            responseMode = OpenID4VP.ResponseMode.DC_API,
            responseUri = null,
            dcqlQuery = dcql,
        )
        val requestData = if (wrapMultisignedInRequest) {
            buildJsonObject { put("request", rawRequest) }
        } else {
            rawRequest
        }
        val dcResponse = digitalCredentialsPresentment(
            protocol = protocol,
            data = requestData,
            appId = APP_ID,
            origin = ORIGIN,
            preselectedDocuments = emptyList(),
            source = paritySource.source,
        )
        val responseObj = dcResponse["data"]!!.jsonObject
        val payloadObj = if (encKey != null) {
            JsonWebEncryption.decrypt(
                encryptedJwt = responseObj["response"]!!.jsonPrimitive.content,
                recipientKey = AsymmetricKey.anonymous(encKey, encKey.curve.defaultKeyAgreementAlgorithm),
            )
        } else {
            responseObj
        }
        val credId = dcql["credentials"]!!.jsonArray[0].jsonObject["id"]!!.jsonPrimitive.content
        val wireToken = when (version) {
            OpenID4VP.Version.DRAFT_24 -> payloadObj["vp_token"]!!.jsonObject[credId]!!.jsonPrimitive.content
            OpenID4VP.Version.DRAFT_29 ->
                payloadObj["vp_token"]!!.jsonObject[credId]!!.jsonArray[0].jsonPrimitive.content
        }
        val consentMatch = paritySource.consentSelections.single().matches.single()
        val loggedEvent = assertIs<EventPresentmentDigitalCredentialsOpenID4VP>(
            paritySource.eventLogger.events.single()
        )
        val eventDoc = loggedEvent.presentmentData!!.requestedDocuments.single()
        return Triple(wireToken, consentMatch, eventDoc)
    }

    /**
     * Verifies flat `address` widening across every W3C Digital Credentials API OpenID4VP mode.
     *
     * The EU PID credential stores `address` as a single flat parent disclosure with seven plain
     * sub-claims while DCQL requests only `["address", "country"]`. Keeping the parent disclosure
     * releases all six sibling fields alongside `country`, which must match across Draft 24, Draft
     * 29 unsigned/signed/multisigned (both top-level and `{"request": ...}` wrapper formats),
     * encrypted and unencrypted responses, and both key-bound and keyless credentials.
     */
    @Test
    fun dcApiOpenId4VpProtocolsAndCredentials_parity() = runTest {
        val euPidDocType = EUPersonalID.getDocumentType()

        suspend fun buildFlatPidHarness(keyless: Boolean): DocumentStoreTestHarness {
            val harness = DocumentStoreTestHarness()
            harness.initialize()
            harness.documentTypeRepository.addDocumentType(euPidDocType)
            provisionSdJwtFromMetadata(
                harness = harness,
                vct = EUPersonalID.EUPID_VCT,
                keyless = keyless,
                claimsWithMetadata = buildJsonObject {
                    put("iss", "https://example-issuer.com")
                    put("vct", EUPersonalID.EUPID_VCT)
                    put("nbf", harness.validFrom.epochSeconds)
                    put("given_name", "Erika")
                    putJsonObject("address") {
                        put("formatted", "Heidestraße 17, 10115 Berlin")
                        put("street_address", "Heidestraße 17")
                        put("house_number", "17")
                        put("locality", "Berlin")
                        put("region", "Berlin")
                        put("postal_code", "10115")
                        put("country", "DE")
                    }
                    put("_sd", DisclosureMetadata(claimNames = listOf("given_name", "address")).toJsonObject())
                },
            )
            return harness
        }

        val keyBoundDcql = Json.parseToJsonElement(
            """
            {
              "credentials": [{
                "id": "pid",
                "format": "dc+sd-jwt",
                "meta": { "vct_values": ["${EUPersonalID.EUPID_VCT}"] },
                "claims": [{ "path": ["address", "country"] }]
              }]
            }
            """.trimIndent()
        ).jsonObject

        val keylessDcql = Json.parseToJsonElement(
            """
            {
              "credentials": [{
                "id": "pid",
                "format": "dc+sd-jwt",
                "require_cryptographic_holder_binding": false,
                "meta": { "vct_values": ["${EUPersonalID.EUPID_VCT}"] },
                "claims": [{ "path": ["address", "country"] }]
              }]
            }
            """.trimIndent()
        ).jsonObject

        data class Case(
            val protocol: String,
            val encrypt: Boolean,
            val keyless: Boolean,
            val wrapMultisigned: Boolean = false,
        )

        val cases = listOf(
            Case("openid4vp", encrypt = false, keyless = false),
            Case("openid4vp-v1-unsigned", encrypt = false, keyless = false),
            Case("openid4vp-v1-signed", encrypt = true, keyless = false),
            Case("openid4vp-v1-signed", encrypt = true, keyless = true),
            Case("openid4vp-v1-multisigned", encrypt = true, keyless = false, wrapMultisigned = false),
            Case("openid4vp-v1-multisigned", encrypt = true, keyless = false, wrapMultisigned = true),
        )

        for (case in cases) {
            val harness = buildFlatPidHarness(keyless = case.keyless)
            val (wireToken, consentMatch, eventDoc) = executeDcApiOpenId4Vp(
                harness = harness,
                protocol = case.protocol,
                dcql = if (case.keyless) keylessDcql else keyBoundDcql,
                encryptResponse = case.encrypt,
                wrapMultisignedInRequest = case.wrapMultisigned,
            )
            assertEquals(1, consentMatch.claims.size)
            assertEquals(6, consentMatch.additionalDisclosedClaims.size)
            verifyParity(wireToken, consentMatch, eventDoc, harness.documentTypeRepository)
        }
    }

    /**
     * Verifies flat `age_equal_or_over` disclosure widening over OpenID4VP URI scheme
     * (`direct_post` and encrypted `direct_post.jwt`).
     *
     * Requesting only `age_equal_or_over.18` keeps the whole flat `age_equal_or_over` disclosure,
     * revealing sibling `21` and `65` claims on the wire and in consent/event logs.
     */
    @Test
    fun openId4VpUriScheme_parity() = runTest {
        val vct = "https://example.bmi.bund.de/credential/pid/1.0"
        val docType = DocumentType.Builder("German PID")
            .addJsonDocumentType(type = vct, keyBound = true)
            .addJsonAttribute(
                type = DocumentAttributeType.ComplexType,
                identifier = "age_equal_or_over",
                displayName = "Age Equal or Over",
                description = "Age thresholds",
            )
            .addJsonAttribute(
                type = DocumentAttributeType.Boolean,
                identifier = "age_equal_or_over.18",
                displayName = "Age 18+",
                description = "18+",
                sensitivity = DocumentAttributeSensitivity.AGE_INFORMATION,
            )
            .addJsonAttribute(
                type = DocumentAttributeType.Boolean,
                identifier = "age_equal_or_over.21",
                displayName = "Age 21+",
                description = "21+",
                sensitivity = DocumentAttributeSensitivity.AGE_INFORMATION,
            )
            .addJsonAttribute(
                type = DocumentAttributeType.Boolean,
                identifier = "age_equal_or_over.65",
                displayName = "Age 65+",
                description = "65+",
                sensitivity = DocumentAttributeSensitivity.AGE_INFORMATION,
            )
            .build()

        val dcql = Json.parseToJsonElement(
            """
            {
              "credentials": [{
                "id": "age",
                "format": "dc+sd-jwt",
                "meta": { "vct_values": ["$vct"] },
                "claims": [{ "path": ["age_equal_or_over", "18"] }]
              }]
            }
            """.trimIndent()
        ).jsonObject

        for (encryptResponse in listOf(false, true)) {
            val harness = DocumentStoreTestHarness()
            harness.initialize()
            harness.documentTypeRepository.addDocumentType(docType)
            provisionSdJwtFromMetadata(
                harness = harness,
                vct = vct,
                claimsWithMetadata = buildJsonObject {
                    put("iss", "https://example-issuer.com")
                    put("vct", vct)
                    put("nbf", harness.validFrom.epochSeconds)
                    putJsonObject("age_equal_or_over") {
                        put("18", true)
                        put("21", true)
                        put("65", false)
                    }
                    put("_sd", DisclosureMetadata(claimNames = listOf("age_equal_or_over")).toJsonObject())
                },
            )

            val paritySource = createParitySource(harness)
            val encKey = if (encryptResponse) Crypto.createEcPrivateKey(EcCurve.P256) else null
            val verifier = makeVerifierIdentity(harness)
            val generated = OpenID4VP.generateRequest(
                version = OpenID4VP.Version.DRAFT_29,
                origin = ORIGIN,
                nonce = "uri-nonce-1",
                responseEncryptionKey = encKey?.publicKey,
                verifierIdentities = listOf(verifier),
                responseMode = OpenID4VP.ResponseMode.DIRECT_POST,
                responseUri = RESPONSE_URI,
                dcqlQuery = dcql,
            )
            val jws = generated["request"]!!.jsonPrimitive.content
            val jwsInfo = JsonWebSignature.getInfo(jws)
            val requesterId = OpenID4VPRequesterIdentity.fromSignedRequest(jwsInfo.x5c!!, CLIENT_ID)

            val response = OpenID4VP.generateResponse(
                version = OpenID4VP.Version.DRAFT_29,
                preselectedDocuments = emptyList(),
                source = paritySource.source,
                appId = null,
                origin = ORIGIN,
                request = jwsInfo.claimsSet,
                requesterIdentities = listOf(requesterId),
                expectedResponseMode = OpenID4VP.ResponseMode.DIRECT_POST,
            )
            val payload = if (encKey != null) {
                JsonWebEncryption.decrypt(
                    encryptedJwt = response.response["response"]!!.jsonPrimitive.content,
                    recipientKey = AsymmetricKey.anonymous(encKey, encKey.curve.defaultKeyAgreementAlgorithm),
                )
            } else {
                response.response
            }
            val wireToken = payload["vp_token"]!!.jsonObject["age"]!!.jsonArray[0].jsonPrimitive.content
            val consentMatch = paritySource.consentSelections.single().matches.single()
            val eventDoc = response.eventData.requestedDocuments.single()
            assertEquals(1, consentMatch.claims.size)
            assertEquals(2, consentMatch.additionalDisclosedClaims.size)
            verifyParity(wireToken, consentMatch, eventDoc, harness.documentTypeRepository)
        }
    }

    /**
     * Verifies SD-JWT VCs carried inside ISO/IEC 18013-5 `OtherDocument` (`dc+sd-jwt`, zlib
     * compressed) across three transport and retention configurations:
     * 1. W3C DC API `org-iso-mdoc` (Annex C HPKE-encrypted response, key-bound).
     * 2. Direct [mdocPresentment] with mixed `intentToRetain`: requesting `address.country` with
     *    `intentToRetain = true` propagates retention to unrequested `address` siblings, while
     *    `place_of_birth.country` (`intentToRetain = false`) keeps `place_of_birth` non-retained.
     * 3. Direct [mdocPresentment] using `docResponseEncryption` and a keyless SD-JWT VC.
     */
    @Test
    fun iso18013Presentment_dcApiAndMdocPresentment_parity() = runTest {
        val euPidDocType = EUPersonalID.getDocumentType()

        suspend fun createIsoPidHarness(keyless: Boolean): DocumentStoreTestHarness {
            val harness = DocumentStoreTestHarness()
            harness.initialize()
            harness.documentTypeRepository.addDocumentType(euPidDocType)
            provisionSdJwtFromMetadata(
                harness = harness,
                vct = EUPersonalID.EUPID_VCT,
                keyless = keyless,
                claimsWithMetadata = buildJsonObject {
                    put("iss", "https://example-issuer.com")
                    put("vct", EUPersonalID.EUPID_VCT)
                    put("nbf", harness.validFrom.epochSeconds)
                    putJsonObject("address") {
                        put("country", "DE")
                        put("locality", "Berlin")
                        put("street_address", "Heidestraße 17")
                    }
                    putJsonObject("place_of_birth") {
                        put("country", "DE")
                        put("region", "BE")
                        put("locality", "Berlin")
                    }
                    put(
                        "_sd",
                        DisclosureMetadata(claimNames = listOf("address", "place_of_birth")).toJsonObject(),
                    )
                },
            )
            return harness
        }

        fun singleDocDeviceRequestInfo() = DeviceRequestInfo.fromValues(
            useCases = listOf(
                UseCase(
                    mandatory = true,
                    documentSets = listOf(DocumentSet(listOf(0))),
                    purposeHints = emptyMap(),
                )
            )
        )

        // 1. W3C DC API "org-iso-mdoc" (Annex C encrypted response, KeyBound)
        run {
            val harness = createIsoPidHarness(keyless = false)
            val paritySource = createParitySource(harness)
            val encKey = Crypto.createEcPrivateKey(EcCurve.P256)
            val encInfo = Cbor.encode(
                buildCborArray {
                    add("dcapi")
                    add(
                        buildCborMap {
                            put("nonce", ByteArray(16) { 7 })
                            put("recipientPublicKey", encKey.publicKey.toCoseKey().toDataItem())
                        }
                    )
                }
            ).toBase64Url()
            val dcapiInfoDigest = Crypto.digest(
                Algorithm.SHA256,
                Cbor.encode(buildCborArray { add(encInfo); add(ORIGIN) }),
            )
            val sessionTranscript = buildCborArray {
                add(Simple.NULL)
                add(Simple.NULL)
                addCborArray { add("dcapi"); add(dcapiInfoDigest) }
            }
            val deviceRequest = buildDeviceRequest(
                sessionTranscript = sessionTranscript,
                deviceRequestInfo = singleDocDeviceRequestInfo(),
            ) {
                addDocRequest(
                    docType = EUPersonalID.EUPID_VCT,
                    nameSpaces = mapOf("_" to mapOf("sdjwtvc_address_country" to false)),
                    docRequestInfo = DocRequestInfo(
                        docFormat = "dc+sd-jwt",
                        dataElementIdentifierMapping = mapOf(
                            "sdjwtvc_address_country" to buildJsonArray { add("address"); add("country") }
                        ),
                    ),
                )
            }
            val dcResponse = digitalCredentialsPresentment(
                protocol = "org-iso-mdoc",
                data = buildJsonObject {
                    put("deviceRequest", Cbor.encode(deviceRequest.toDataItem()).toBase64Url())
                    put("encryptionInfo", encInfo)
                },
                appId = APP_ID,
                origin = ORIGIN,
                preselectedDocuments = emptyList(),
                source = paritySource.source,
            )
            val encryptedResp = Cbor.decode(
                dcResponse["data"]!!.jsonObject["response"]!!.jsonPrimitive.content.fromBase64Url()
            ).asArray
            val cipherMap = encryptedResp[1].asMap
            val plaintext = Hpke.getDecrypter(
                cipherSuite = Hpke.CipherSuite.DHKEM_P256_HKDF_SHA256_HKDF_SHA256_AES_128_GCM,
                receiverPrivateKey = AsymmetricKey.AnonymousExplicit(encKey),
                encapsulatedKey = cipherMap[Tstr("enc")]!!.asBstr,
                info = Cbor.encode(sessionTranscript),
            ).decrypt(
                ciphertext = cipherMap[Tstr("cipherText")]!!.asBstr,
                aad = byteArrayOf(),
            )
            val dr = DeviceResponse.fromDataItem(Cbor.decode(plaintext))
            val otherDoc = dr.otherDocuments.single()
            assertEquals("dc+sd-jwt", otherDoc.docFormat)
            val wireToken = otherDoc.data.toByteArray().zlibInflate().decodeToString()
            val consentMatch = paritySource.consentSelections.single().matches.single()
            val loggedEvent = assertIs<EventPresentmentDigitalCredentialsMdocApi>(
                paritySource.eventLogger.events.single()
            )
            val eventDoc = loggedEvent.presentmentData!!.requestedDocuments.single()
            verifyParity(wireToken, consentMatch, eventDoc, harness.documentTypeRepository)
        }

        // 2. Direct mdocPresentment with mixed intentToRetain (KeyBound, clear OtherDocument)
        run {
            val harness = createIsoPidHarness(keyless = false)
            val paritySource = createParitySource(harness)
            val sessionTranscript = buildCborArray { add(Simple.NULL); add(Simple.NULL); add(byteArrayOf(1, 2, 3)) }
            val deviceRequest = buildDeviceRequest(
                sessionTranscript = sessionTranscript,
                deviceRequestInfo = singleDocDeviceRequestInfo(),
            ) {
                addDocRequest(
                    docType = EUPersonalID.EUPID_VCT,
                    nameSpaces = mapOf(
                        "_" to mapOf(
                            "sdjwtvc_address_country" to true,
                            "sdjwtvc_pob_country" to false,
                        )
                    ),
                    docRequestInfo = DocRequestInfo(
                        docFormat = "dc+sd-jwt",
                        dataElementIdentifierMapping = mapOf(
                            "sdjwtvc_address_country" to buildJsonArray { add("address"); add("country") },
                            "sdjwtvc_pob_country" to buildJsonArray { add("place_of_birth"); add("country") },
                        ),
                    ),
                )
            }
            val result = mdocPresentment(
                deviceRequest = deviceRequest,
                eReaderKey = null,
                sessionTranscript = sessionTranscript,
                source = paritySource.source,
                keyAgreementPossible = emptyList(),
                requesterAppId = null,
                requesterOrigin = ORIGIN,
                preselectedDocuments = emptyList(),
                onWaitingForUserInput = {},
                onDocumentsInFocus = {},
            )
            val otherDoc = result.deviceResponse.otherDocuments.single()
            val wireToken = otherDoc.data.toByteArray().zlibInflate().decodeToString()
            val consentMatch = paritySource.consentSelections.single().matches.single()
            val eventDoc = result.eventData.requestedDocuments.single()
            verifyParity(wireToken, consentMatch, eventDoc, harness.documentTypeRepository)

            val retainedPaths = consentMatch.retainedDisclosedClaims
                .map { (it as JsonClaim).claimPath.map { c -> c.jsonPrimitive.content } }
                .toSet()
            val nonRetainedPaths = consentMatch.nonRetainedDisclosedClaims
                .map { (it as JsonClaim).claimPath.map { c -> c.jsonPrimitive.content } }
                .toSet()
            assertEquals(
                setOf(
                    listOf("address", "country"),
                    listOf("address", "locality"),
                    listOf("address", "street_address"),
                ),
                retainedPaths,
            )
            assertEquals(
                setOf(
                    listOf("place_of_birth", "country"),
                    listOf("place_of_birth", "region"),
                    listOf("place_of_birth", "locality"),
                ),
                nonRetainedPaths,
            )
        }

        // 3. Direct mdocPresentment with docResponseEncryption + KeylessSdJwtVcCredential
        run {
            val harness = createIsoPidHarness(keyless = true)
            val paritySource = createParitySource(harness)
            val sessionTranscript = buildCborArray { add(Simple.NULL); add(Simple.NULL); add(byteArrayOf(4, 5, 6)) }
            val now = Clock.System.now()
            val recipientKey = Crypto.createEcPrivateKey(EcCurve.P256)
            val recipientCert = buildX509Cert(
                publicKey = recipientKey.publicKey,
                signingKey = AsymmetricKey.anonymous(recipientKey, recipientKey.curve.defaultSigningAlgorithm),
                serialNumber = ASN1Integer(1L),
                subject = X500Name.fromName("CN=Encrypted Receiver"),
                issuer = X500Name.fromName("CN=Encrypted Receiver"),
                validFrom = (now - 1.hours).truncateToWholeSeconds(),
                validUntil = (now + 1.hours).truncateToWholeSeconds(),
            ) {
                includeSubjectKeyIdentifier()
                setKeyUsage(setOf(X509KeyUsage.KEY_CERT_SIGN))
                setBasicConstraints(true, null)
            }
            val encParams = EncryptionParameters.fromValues(
                recipientPublicKey = recipientKey.publicKey,
                recipientCertificates = listOf(recipientCert),
            )
            val deviceRequest = buildDeviceRequest(
                sessionTranscript = sessionTranscript,
                deviceRequestInfo = singleDocDeviceRequestInfo(),
            ) {
                addDocRequest(
                    docType = EUPersonalID.EUPID_VCT,
                    nameSpaces = mapOf("_" to mapOf("sdjwtvc_address_country" to false)),
                    docRequestInfo = DocRequestInfo(
                        docFormat = "dc+sd-jwt",
                        docResponseEncryption = encParams,
                        nonKeyBoundSupported = true,
                        dataElementIdentifierMapping = mapOf(
                            "sdjwtvc_address_country" to buildJsonArray { add("address"); add("country") }
                        ),
                    ),
                )
            }
            val result = mdocPresentment(
                deviceRequest = deviceRequest,
                eReaderKey = null,
                sessionTranscript = sessionTranscript,
                source = paritySource.source,
                keyAgreementPossible = emptyList(),
                requesterAppId = null,
                requesterOrigin = ORIGIN,
                preselectedDocuments = emptyList(),
                onWaitingForUserInput = {},
                onDocumentsInFocus = {},
            )
            val decrypted = result.deviceResponse.encryptedDocuments.single().decrypt(
                recipientPrivateKey = AsymmetricKey.AnonymousExplicit(recipientKey, Algorithm.ECDH_P256),
                encryptionParameters = encParams,
                sessionTranscript = sessionTranscript,
                deviceRequest = deviceRequest,
            )
            val otherDoc = decrypted.otherDocuments.single()
            val wireToken = otherDoc.data.toByteArray().zlibInflate().decodeToString()
            val consentMatch = paritySource.consentSelections.single().matches.single()
            val eventDoc = result.eventData.requestedDocuments.single()
            assertEquals(true, consentMatch.encryptionRequested)
            verifyParity(wireToken, consentMatch, eventDoc, harness.documentTypeRepository)
        }
    }

    /**
     * Exercises all RFC 9901 SD-JWT layout shapes end-to-end through DCQL and OpenID4VP:
     * 1. Recursive layout (positive control: no extra claims disclosed).
     * 2. Structured layout (clear wrapper holding withheld `_sd` digests produces no false empty
     *    container claim).
     * 3. Hybrid parent (disclosed parent has plain `country` plus nested `_sd` siblings, leaking only
     *    the plain sibling while keeping withheld `_sd` siblings hidden).
     * 4. Multi-level nested flat disclosure (both known schema attributes and deeper unknown paths).
     * 5. Flat array disclosure (requesting element `0` keeps the whole array disclosure).
     * 6. Array of flat objects queried via `null` wildcard (revealing unrequested fields per element).
     * 7. Non-protocol clear user claim in `jwtBody` (surfaced while envelope claims like `iss`, `vct`,
     *    `sub`, `aud`, `jti`, `cnf`, and `status` are excluded).
     * 8. Whole-object request (`["address"]` already covers every nested leaf).
     */
    @Test
    fun allSdJwtLayouts_dcqlParity() = runTest {
        val customVct = "urn:example:layouts:1"
        val customDocType = DocumentType.Builder("Layout Test Doc")
            .addJsonDocumentType(type = customVct, keyBound = true)
            .addJsonAttribute(
                type = DocumentAttributeType.String,
                identifier = "given_name",
                displayName = "Given Name",
                description = "Given Name",
            )
            .addJsonAttribute(
                type = DocumentAttributeType.String,
                identifier = "clear_note",
                displayName = "Clear Note",
                description = "Non-SD user note",
            )
            .addJsonAttribute(
                type = DocumentAttributeType.ComplexType,
                identifier = "address",
                displayName = "Address",
                description = "Address",
            )
            .addJsonAttribute(
                type = DocumentAttributeType.String,
                identifier = "address.country",
                displayName = "Country",
                description = "Country",
            )
            .addJsonAttribute(
                type = DocumentAttributeType.String,
                identifier = "address.locality",
                displayName = "City",
                description = "City",
            )
            .addJsonAttribute(
                type = DocumentAttributeType.String,
                identifier = "address.street_address",
                displayName = "Street",
                description = "Street",
            )
            .build()

        suspend fun runDcApiCheck(
            claimsWithMetadata: JsonObject,
            dcql: JsonObject,
            expectedAdditionalCount: Int? = null,
            checkMatch: ((PresentmentCredentialMatch) -> Unit)? = null,
        ) {
            val harness = DocumentStoreTestHarness()
            harness.initialize()
            harness.documentTypeRepository.addDocumentType(customDocType)
            provisionSdJwtFromMetadata(
                harness = harness,
                vct = customVct,
                claimsWithMetadata = claimsWithMetadata,
            )
            val (wireToken, consentMatch, eventDoc) = executeDcApiOpenId4Vp(
                harness = harness,
                protocol = "openid4vp-v1-unsigned",
                dcql = dcql,
                encryptResponse = false,
            )
            if (expectedAdditionalCount != null) {
                assertEquals(expectedAdditionalCount, consentMatch.additionalDisclosedClaims.size)
            }
            checkMatch?.invoke(consentMatch)
            verifyParity(wireToken, consentMatch, eventDoc, harness.documentTypeRepository)
        }

        fun dcqlFor(vararg paths: List<Any?>): JsonObject = buildJsonObject {
            putJsonArray("credentials") {
                add(
                    buildJsonObject {
                        put("id", "cred")
                        put("format", "dc+sd-jwt")
                        putJsonObject("meta") { putJsonArray("vct_values") { add(customVct) } }
                        putJsonArray("claims") {
                            for (path in paths) {
                                add(
                                    buildJsonObject {
                                        putJsonArray("path") {
                                            for (part in path) {
                                                when (part) {
                                                    null -> add(JsonNull)
                                                    is String -> add(part)
                                                    is Int -> add(part)
                                                }
                                            }
                                        }
                                    }
                                )
                            }
                        }
                    }
                )
            }
        }

        val dummyHarness = DocumentStoreTestHarness()
        dummyHarness.initialize()
        val nbf = dummyHarness.validFrom.epochSeconds

        // 1. Recursive positive control -> additionalDisclosedClaims empty.
        runDcApiCheck(
            claimsWithMetadata = buildJsonObject {
                put("iss", "https://example-issuer.com")
                put("vct", customVct)
                put("nbf", nbf)
                putJsonObject("address") {
                    put("country", "DE")
                    put("locality", "Berlin")
                    put("_sd", DisclosureMetadata.All.toJsonObject())
                }
                put("_sd", DisclosureMetadata(claimNames = listOf("address")).toJsonObject())
            },
            dcql = dcqlFor(listOf("address", "country")),
            expectedAdditionalCount = 0,
        )

        // 2. Structured layout: clear `address` holding undisclosed `_sd` children -> no empty false positive.
        runDcApiCheck(
            claimsWithMetadata = buildJsonObject {
                put("iss", "https://example-issuer.com")
                put("vct", customVct)
                put("nbf", nbf)
                put("given_name", "Erika")
                putJsonObject("address") {
                    put("country", "DE")
                    put("locality", "Berlin")
                    put("_sd", DisclosureMetadata.All.toJsonObject())
                }
                put("_sd", DisclosureMetadata(claimNames = listOf("given_name")).toJsonObject())
            },
            dcql = dcqlFor(listOf("given_name")),
            expectedAdditionalCount = 0,
        )

        // 3. Hybrid parent disclosure: `address` disclosure has plain `country` + nested `_sd` children.
        runDcApiCheck(
            claimsWithMetadata = buildJsonObject {
                put("iss", "https://example-issuer.com")
                put("vct", customVct)
                put("nbf", nbf)
                putJsonObject("address") {
                    put("country", "DE")
                    put("street_address", "Heidestraße 17")
                    put("locality", "Berlin")
                    put("_sd", DisclosureMetadata(claimNames = listOf("street_address", "locality")).toJsonObject())
                }
                put("_sd", DisclosureMetadata(claimNames = listOf("address")).toJsonObject())
            },
            dcql = dcqlFor(listOf("address", "street_address")),
            expectedAdditionalCount = 1,
            checkMatch = { match ->
                val extra = assertIs<JsonClaim>(match.additionalDisclosedClaims.single())
                assertEquals(buildJsonArray { add("address"); add("country") }, extra.claimPath)
            },
        )

        // 4. Multi-level nested flat disclosure (3-level `address.geo.lon` + schema-resolved `address.country`).
        runDcApiCheck(
            claimsWithMetadata = buildJsonObject {
                put("iss", "https://example-issuer.com")
                put("vct", customVct)
                put("nbf", nbf)
                putJsonObject("address") {
                    put("country", "DE")
                    putJsonObject("geo") {
                        put("lat", 52.52)
                        put("lon", 13.405)
                    }
                }
                put("_sd", DisclosureMetadata(claimNames = listOf("address")).toJsonObject())
            },
            dcql = dcqlFor(listOf("address", "geo", "lat")),
            expectedAdditionalCount = 2,
            checkMatch = { match ->
                val extras = match.additionalDisclosedClaims.filterIsInstance<JsonClaim>()
                val countryClaim = extras.single {
                    it.claimPath == buildJsonArray { add("address"); add("country") }
                }
                assertNotNull(countryClaim.attribute, "Expected address.country JsonAttribute to resolve")
                val lonClaim = extras.single {
                    it.claimPath == buildJsonArray { add("address"); add("geo"); add("lon") }
                }
                assertEquals("address.geo.lon", lonClaim.displayName)
            },
        )

        // 5. Flat array disclosure (`["nationalities", 0]`) reveals indices 0, 1, 2.
        runDcApiCheck(
            claimsWithMetadata = buildJsonObject {
                put("iss", "https://example-issuer.com")
                put("vct", customVct)
                put("nbf", nbf)
                putJsonArray("nationalities") { add("DE"); add("US"); add("DK") }
                put("_sd", DisclosureMetadata(claimNames = listOf("nationalities")).toJsonObject())
            },
            dcql = dcqlFor(listOf("nationalities", 0)),
            expectedAdditionalCount = 2,
        )

        // 6. Array of flat objects with `null` wildcard (`["degrees", null, "type"]`) reveals `uni` siblings.
        runDcApiCheck(
            claimsWithMetadata = buildJsonObject {
                put("iss", "https://example-issuer.com")
                put("vct", customVct)
                put("nbf", nbf)
                putJsonArray("degrees") {
                    add(buildJsonObject { put("type", "BSc"); put("uni", "Utopia U") })
                    add(buildJsonObject { put("type", "MSc"); put("uni", "Gotham U") })
                }
                put("_sd", DisclosureMetadata(arrayDisclosures = listOfArrayDisclosures("degrees")).toJsonObject())
            },
            dcql = dcqlFor(listOf("degrees", null, "type")),
            expectedAdditionalCount = 2,
        )

        // 7. Clear non-SD user claim surfaced while protocol envelope claims are excluded.
        runDcApiCheck(
            claimsWithMetadata = buildJsonObject {
                put("iss", "https://example-issuer.com")
                put("vct", customVct)
                put("vct#integrity", "sha256-dummy")
                put("sub", "subject-123")
                put("aud", "https://aud.example")
                put("jti", "jti-123")
                put("nbf", nbf)
                putJsonObject("status") {
                    putJsonObject("status_list") {
                        put("idx", 1)
                        put("uri", "https://status.example")
                    }
                }
                put("clear_note", "visible-to-verifier")
                put("given_name", "Erika")
                put("_sd", DisclosureMetadata(claimNames = listOf("given_name")).toJsonObject())
            },
            dcql = dcqlFor(listOf("given_name")),
            expectedAdditionalCount = 1,
            checkMatch = { match ->
                val note = assertIs<JsonClaim>(match.additionalDisclosedClaims.single())
                assertEquals(buildJsonArray { add("clear_note") }, note.claimPath)
            },
        )

        // 8. Whole-object request (`["address"]`) covers every leaf -> additionalDisclosedClaims empty.
        runDcApiCheck(
            claimsWithMetadata = buildJsonObject {
                put("iss", "https://example-issuer.com")
                put("vct", customVct)
                put("nbf", nbf)
                putJsonObject("address") {
                    put("country", "DE")
                    put("locality", "Berlin")
                    put("street_address", "Heidestraße 17")
                }
                put("_sd", DisclosureMetadata(claimNames = listOf("address")).toJsonObject())
            },
            dcql = dcqlFor(listOf("address")),
            expectedAdditionalCount = 0,
        )
    }

    /**
     * Verifies that DCQL `claim_sets` computes `additionalDisclosedClaims` strictly from the
     * matched claim set rather than unrelated sets in the query.
     *
     * When the preferred non-flat `age_over_18` set matches, flat `address` stays undisclosed; when
     * `age_over_18` is absent and selection falls back to `address.country`, `address` siblings widen.
     */
    @Test
    fun dcqlClaimSets_flatVsNonFlat_parity() = runTest {
        val euPidDocType = EUPersonalID.getDocumentType()
        val dcqlWithClaimSets = Json.parseToJsonElement(
            """
            {
              "credentials": [{
                "id": "pid",
                "format": "dc+sd-jwt",
                "meta": { "vct_values": ["${EUPersonalID.EUPID_VCT}"] },
                "claims": [
                  { "id": "age", "path": ["age_over_18"] },
                  { "id": "addr_country", "path": ["address", "country"] }
                ],
                "claim_sets": [["age"], ["addr_country"]]
              }]
            }
            """.trimIndent()
        ).jsonObject

        // 1. Primary non-flat set matches -> no widening, additionalDisclosedClaims empty.
        val preferredHarness = DocumentStoreTestHarness()
        preferredHarness.initialize()
        preferredHarness.documentTypeRepository.addDocumentType(euPidDocType)
        provisionSdJwtFromMetadata(
            harness = preferredHarness,
            vct = EUPersonalID.EUPID_VCT,
            claimsWithMetadata = buildJsonObject {
                put("iss", "https://example-issuer.com")
                put("vct", EUPersonalID.EUPID_VCT)
                put("nbf", preferredHarness.validFrom.epochSeconds)
                put("age_over_18", true)
                putJsonObject("address") {
                    put("country", "DE")
                    put("locality", "Berlin")
                    put("street_address", "Heidestraße 17")
                }
                put("_sd", DisclosureMetadata(claimNames = listOf("age_over_18", "address")).toJsonObject())
            },
        )
        val (prefWire, prefConsent, prefEvent) = executeDcApiOpenId4Vp(
            harness = preferredHarness,
            protocol = "openid4vp-v1-unsigned",
            dcql = dcqlWithClaimSets,
            encryptResponse = false,
        )
        assertTrue(prefConsent.additionalDisclosedClaims.isEmpty())
        verifyParity(prefWire, prefConsent, prefEvent, preferredHarness.documentTypeRepository)

        // 2. Fallback flat set matches when `age_over_18` is absent -> flat `address` widens on the wire.
        val fallbackHarness = DocumentStoreTestHarness()
        fallbackHarness.initialize()
        fallbackHarness.documentTypeRepository.addDocumentType(euPidDocType)
        provisionSdJwtFromMetadata(
            harness = fallbackHarness,
            vct = EUPersonalID.EUPID_VCT,
            claimsWithMetadata = buildJsonObject {
                put("iss", "https://example-issuer.com")
                put("vct", EUPersonalID.EUPID_VCT)
                put("nbf", fallbackHarness.validFrom.epochSeconds)
                putJsonObject("address") {
                    put("country", "DE")
                    put("locality", "Berlin")
                    put("street_address", "Heidestraße 17")
                }
                put("_sd", DisclosureMetadata(claimNames = listOf("address")).toJsonObject())
            },
        )
        val (fbWire, fbConsent, fbEvent) = executeDcApiOpenId4Vp(
            harness = fallbackHarness,
            protocol = "openid4vp-v1-unsigned",
            dcql = dcqlWithClaimSets,
            encryptResponse = false,
        )
        assertEquals(2, fbConsent.additionalDisclosedClaims.size)
        verifyParity(fbWire, fbConsent, fbEvent, fallbackHarness.documentTypeRepository)
    }
}
