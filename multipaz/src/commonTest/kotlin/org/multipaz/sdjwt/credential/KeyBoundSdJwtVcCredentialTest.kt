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
package org.multipaz.sdjwt.credential

import kotlinx.coroutines.test.runTest
import kotlinx.io.bytestring.ByteString
import kotlinx.io.bytestring.encodeToByteString
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import org.multipaz.credential.CredentialLoader
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.document.DocumentStore
import org.multipaz.document.buildDocumentStore
import org.multipaz.documenttype.DocumentType
import org.multipaz.documenttype.DocumentTypeRepository
import org.multipaz.documenttype.knowntypes.EUPersonalID
import org.multipaz.sdjwt.SdJwt
import org.multipaz.securearea.BatchCreateKeyResult
import org.multipaz.securearea.CreateKeySettings
import org.multipaz.securearea.SecureArea
import org.multipaz.securearea.SecureAreaRepository
import org.multipaz.securearea.software.SoftwareCreateKeySettings
import org.multipaz.securearea.software.SoftwareSecureArea
import org.multipaz.storage.Storage
import org.multipaz.storage.StorageTable
import org.multipaz.storage.StorageTableSpec
import org.multipaz.storage.ephemeral.EphemeralStorage
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Clock
import kotlin.time.Duration.Companion.days
import kotlin.time.Instant

class KeyBoundSdJwtVcCredentialTest {
    private lateinit var credentialLoader: CredentialLoader
    private lateinit var documentStore: DocumentStore
    private lateinit var secureAreaRepository: SecureAreaRepository
    private lateinit var storage: EphemeralStorage
    private lateinit var secureArea: TestSecureArea

    @BeforeTest
    fun setup() = runTest {
        storage = EphemeralStorage()
        secureArea = TestSecureArea(
            delegate = SoftwareSecureArea.create(storage)
        )
        secureAreaRepository = SecureAreaRepository.Builder()
            .add(secureArea)
            .build()
        documentStore = buildDocumentStore(storage = storage, secureAreaRepository = secureAreaRepository) {}
    }

    @Test
    fun testCreateBatch() = runTest {
        val document = documentStore.createDocument()

        // Create a key with a specific alias
        val createKeySettings = SoftwareCreateKeySettings.Builder()
            .setAlgorithm(Algorithm.ESP256)
            .setPassphraseRequired(false, null, null)
            .build()

        // Create first MdocCredential with this key
        val vct = "the_vct"
        val (originalCredentials, openid4vciKeyAttestation) = KeyBoundSdJwtVcCredential.createBatch(
            numberOfCredentials = 2,
            document = document,
            domain = "domain",
            secureArea = secureArea,
            vct = vct,
            createKeySettings = createKeySettings
        )

        // Assert that the SecureArea.batchCreateKey method was called with the correct parameters
        assertTrue(secureArea.batchCreateKeyCalled)
        assertEquals(2, secureArea.keyCount)
        assertEquals(createKeySettings, secureArea.createKeySettings)

        // Assert that the credentials were created correctly

        assertEquals(2, originalCredentials.size)
        assertNull(openid4vciKeyAttestation)

        // assert that credential is added to document
        val credentials = document.getCredentials()
        // assert that document credentials contain all original credentials
        assertTrue(credentials.containsAll(originalCredentials))
    }

    @Test
    fun noX5C() = runTest {
        val document = documentStore.createDocument()
        // Uncertified issuer key
        val issuerKey = AsymmetricKey.NamedExplicit(
            keyId = "foobar",
            privateKey = Crypto.createEcPrivateKey(EcCurve.P256)
        )
        val credential = KeyBoundSdJwtVcCredential.create(
            document = document,
            asReplacementForIdentifier = null,
            domain = "domain",
            secureArea = secureArea,
            vct = EUPersonalID.EUPID_VCT,
            createKeySettings = CreateKeySettings()
        )
        val documentTypeRepository = DocumentTypeRepository()
        documentTypeRepository.addDocumentType(EUPersonalID.getDocumentType())
        val now = Clock.System.now()
        val sdJwt = SdJwt.create(
            issuerKey = issuerKey,
            kbKey = secureArea.getKeyInfo(credential.alias).publicKey,
            claims = buildJsonObject {
                put("given_name", "John")
                put("family_name", "Dow")
            },
            nonSdClaims = buildJsonObject {
                put("iss", "http://issuer.example.org")
                put("vct", credential.vct)
                put("iat", now.epochSeconds)
                put("nbf", now.epochSeconds)
                put("exp", (now + 30.days).epochSeconds)
            }
        )
        credential.certify(sdJwt.compactSerialization.encodeToByteString())
        assertFailsWith(IllegalStateException::class) {
            credential.getClaims(documentTypeRepository)
        }
    }

    @Test
    fun testOtherVctsSerialization() = runTest {
        val document = documentStore.createDocument()
        val kbCred = KeyBoundSdJwtVcCredential.create(
            document = document,
            asReplacementForIdentifier = null,
            domain = "kb_domain",
            secureArea = secureArea,
            vct = "urn:eudi:pid:de:1",
            createKeySettings = CreateKeySettings(),
            otherVcts = listOf("urn:eudi:pid:1", "urn:eudi:pid:0"),
        )
        val keylessCred = KeylessSdJwtVcCredential.create(
            document = document,
            asReplacementForIdentifier = null,
            domain = "keyless_domain",
            vct = "urn:eudi:pid:de:1",
            otherVcts = listOf("urn:eudi:pid:1"),
        )
        assertEquals("urn:eudi:pid:de:1", kbCred.vct)
        assertEquals(listOf("urn:eudi:pid:1", "urn:eudi:pid:0"), kbCred.otherVcts)
        assertEquals("urn:eudi:pid:de:1", keylessCred.vct)
        assertEquals(listOf("urn:eudi:pid:1"), keylessCred.otherVcts)

        // Re-open DocumentStore against the same storage to verify CBOR deserialization
        val reloadedStore = buildDocumentStore(storage = storage, secureAreaRepository = secureAreaRepository) {}
        val reloadedDoc = reloadedStore.lookupDocument(document.identifier)!!
        val reloadedKbCred = reloadedDoc.getCredentials().filterIsInstance<KeyBoundSdJwtVcCredential>().single()
        val reloadedKeylessCred = reloadedDoc.getCredentials().filterIsInstance<KeylessSdJwtVcCredential>().single()

        assertEquals("urn:eudi:pid:de:1", reloadedKbCred.vct)
        assertEquals(listOf("urn:eudi:pid:1", "urn:eudi:pid:0"), reloadedKbCred.otherVcts)
        assertEquals("urn:eudi:pid:de:1", reloadedKeylessCred.vct)
        assertEquals(listOf("urn:eudi:pid:1"), reloadedKeylessCred.otherVcts)
    }

    private class FailOnNthCredentialInsertStorage(
        private val delegate: Storage,
        private val failOnInsertNumber: Int,
    ) : Storage by delegate {
        private var credentialInsertCount = 0
        var keyTable: StorageTable? = null
            private set

        override suspend fun getTable(spec: StorageTableSpec): StorageTable {
            val table = delegate.getTable(spec)
            if (spec.name == "SoftwareSecureArea") {
                keyTable = table
            }
            if (spec.name != "Credentials") {
                return table
            }
            return object : StorageTable by table {
                override suspend fun insert(
                    key: String?,
                    data: ByteString,
                    partitionId: String?,
                    expiration: Instant
                ): String {
                    credentialInsertCount += 1
                    if (credentialInsertCount == failOnInsertNumber) {
                        throw IllegalStateException("Simulated credential storage failure")
                    }
                    return table.insert(key, data, partitionId, expiration)
                }
            }
        }
    }

    @Test
    fun testCreateAndCreateBatchRollBackKeysOnFailure() = runTest {
        // Single credential create() rollback when addToDocument() fails.
        val singleFailStorage = FailOnNthCredentialInsertStorage(EphemeralStorage(), failOnInsertNumber = 1)
        val singleSa = SoftwareSecureArea.create(singleFailStorage)
        val singleStore = buildDocumentStore(
            storage = singleFailStorage,
            secureAreaRepository = SecureAreaRepository.Builder().add(singleSa).build(),
        ) {}
        val singleDoc = singleStore.createDocument()
        assertFailsWith<IllegalStateException> {
            KeyBoundSdJwtVcCredential.create(
                document = singleDoc,
                asReplacementForIdentifier = null,
                domain = "domain",
                secureArea = singleSa,
                vct = "urn:eudi:pid:1",
                createKeySettings = CreateKeySettings(),
            )
        }
        assertTrue(singleDoc.getCredentials().isEmpty())
        assertTrue(singleFailStorage.keyTable!!.enumerate().isEmpty())

        // Batch createBatch() rollback when attaching the 2nd of 3 credentials fails.
        val batchFailStorage = FailOnNthCredentialInsertStorage(EphemeralStorage(), failOnInsertNumber = 2)
        val batchSa = SoftwareSecureArea.create(batchFailStorage)
        val batchStore = buildDocumentStore(
            storage = batchFailStorage,
            secureAreaRepository = SecureAreaRepository.Builder().add(batchSa).build(),
        ) {}
        val batchDoc = batchStore.createDocument()
        assertFailsWith<IllegalStateException> {
            KeyBoundSdJwtVcCredential.createBatch(
                numberOfCredentials = 3,
                document = batchDoc,
                domain = "domain",
                secureArea = batchSa,
                vct = "urn:eudi:pid:1",
                createKeySettings = CreateKeySettings(),
            )
        }
        assertTrue(batchDoc.getCredentials().isEmpty())
        assertTrue(batchFailStorage.keyTable!!.enumerate().isEmpty())
    }

    /**
     * A test implementation of [SecureArea] that records the parameters passed to
     * [SecureArea.batchCreateKey].
     */
    class TestSecureArea(
        private val delegate: SecureArea
    ) : SecureArea by delegate {

        var batchCreateKeyCalled = false
            private set
        var keyCount = 0
            private set
        var createKeySettings: SoftwareCreateKeySettings? = null
            private set

        override suspend fun batchCreateKey(
            numKeys: Int,
            createKeySettings: CreateKeySettings
        ): BatchCreateKeyResult {
            batchCreateKeyCalled = true
            keyCount = numKeys
            this.createKeySettings = createKeySettings as SoftwareCreateKeySettings
            return super.batchCreateKey(numKeys, createKeySettings)
        }
    }
}