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
package org.multipaz.document

import org.multipaz.claim.Claim
import org.multipaz.credential.Credential
import org.multipaz.credential.SecureAreaBoundCredential
import org.multipaz.documenttype.DocumentTypeRepository
import org.multipaz.securearea.CreateKeySettings
import org.multipaz.securearea.SecureArea
import org.multipaz.securearea.SecureAreaRepository
import org.multipaz.securearea.software.SoftwareSecureArea
import org.multipaz.storage.ephemeral.EphemeralStorage
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.yield
import kotlin.time.Instant
import kotlinx.io.bytestring.ByteString
import kotlinx.io.bytestring.encodeToByteString
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.add
import kotlinx.serialization.json.buildJsonArray
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.buildCborMap
import org.multipaz.cbor.toDataItemDateTimeString
import org.multipaz.claim.JsonClaim
import org.multipaz.documenttype.DocumentAttributeGroup
import org.multipaz.documenttype.DocumentAttributeSensitivity
import org.multipaz.documenttype.Icon
import org.multipaz.documenttype.MdocPortraitEquivalenceData
import org.multipaz.documenttype.knowntypes.DrivingLicense
import org.multipaz.documenttype.knowntypes.EUPersonalID
import org.multipaz.mdoc.credential.KeyBoundMdocCredential
import org.multipaz.mdoc.credential.KeylessMdocCredential
import org.multipaz.mdoc.credential.MdocCredential
import org.multipaz.mpzpass.MpzPassClaimMetadata
import org.multipaz.mpzpass.MpzPassGroupMetadata
import org.multipaz.mpzpass.MpzPassMetadata
import org.multipaz.openid.claim.OpenID4VCIClaimDescription
import org.multipaz.openid.claim.OpenID4VCIClaimDisplay
import org.multipaz.presentment.DocumentStoreTestHarness
import org.multipaz.sdjwt.credential.KeyBoundSdJwtVcCredential
import org.multipaz.storage.Storage
import org.multipaz.storage.StorageTable
import org.multipaz.storage.StorageTableSpec
import org.multipaz.utopia.knowntypes.UtopiaMovieTicket
import kotlin.random.Random
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNotSame
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue
import kotlin.time.Clock
import kotlin.time.Duration.Companion.seconds

class DocumentStoreTest {
    private lateinit var storage: EphemeralStorage
    private lateinit var secureAreaRepository: SecureAreaRepository

    @BeforeTest
    fun setup() = runTest {
        Document.customSchema0_97_0_MigrationFn = null
        storage = EphemeralStorage()
        secureAreaRepository = SecureAreaRepository.Builder()
            .add(SoftwareSecureArea.create(storage))
            .build()
    }

    private fun runDocumentTest(testBody: suspend TestScope.(docStore: DocumentStore) -> Unit) {
        runTest {
            val documentStore = buildDocumentStore(
                storage = storage,
                secureAreaRepository = secureAreaRepository
            ) {
                addCredentialImplementation(TestSecureAreaBoundCredential.CREDENTIAL_TYPE) { document ->
                    TestSecureAreaBoundCredential(document)
                }
                addCredentialImplementation(TestCredential.CREDENTIAL_TYPE) { document ->
                    TestCredential(document)
                }
            }
            testBody(documentStore)
        }
    }

    @Test
    fun testListDocumentIds() = runDocumentTest { documentStore ->
        assertEquals(0, documentStore.listDocumentIds().size.toLong())
        val documents = (0..9).map { documentStore.createDocument() }
        assertEquals(10, documentStore.listDocumentIds().size.toLong())
        val deletedId = documents[1].identifier
        documentStore.deleteDocument(deletedId)
        val remainingIds = documents.map { it.identifier }.filter { it != deletedId }.toSet()
        assertEquals(remainingIds, documentStore.listDocumentIds().toSet())
    }

    @Test
    fun testListDocuments() = runDocumentTest { documentStore ->
        assertTrue(documentStore.listDocuments().isEmpty())
        var time = Instant.parse("2026-01-12T12:30:00Z")
        val documents = (0..9).map { index ->
            time -= 1.seconds
            documentStore.createDocument(
                displayName = "doc $index",
                created = time
            )
        }

        // Expect reverse order, since creation time was decreasing
        assertEquals(documents.reversed(), documentStore.listDocuments())
    }


    @OptIn(ExperimentalCoroutinesApi::class)
    @Test
    fun testTags() = runTest {
        val documentStore = buildDocumentStore(
            storage = storage,
            secureAreaRepository = secureAreaRepository
        ) {
            addCredentialImplementation(TestCredential.CREDENTIAL_TYPE) { document ->
                TestCredential(document)
            }
        }

        assertTrue(documentStore.getTags().keys.isEmpty())
        documentStore.getTags().edit {
            set("com.example.name", "Alice")
        }
        assertEquals("Alice", documentStore.getTags().get<String>("com.example.name"))
        documentStore.getTags().edit {
            set("com.example.name", "Bob")
        }
        assertEquals("Bob", documentStore.getTags().get<String>("com.example.name"))

        val doc1 = documentStore.createDocument()
        assertTrue(doc1.tags.keys.isEmpty())
        doc1.tags.edit {
            set("com.example.name", "Carol")
        }
        assertEquals("Carol", doc1.tags.get<String>("com.example.name"))
        doc1.tags.edit {
            set("com.example.name", "Carlos")
        }
        assertEquals("Carlos", doc1.tags.get<String>("com.example.name"))

        val doc2 = documentStore.createDocument()
        assertTrue(doc2.tags.keys.isEmpty())
        doc2.tags.edit {
            set("com.example.name", "Dan")
        }
        assertEquals("Dan", doc2.tags.get<String>("com.example.name"))

        val cred = TestCredential(
            doc2,
            null,
            CREDENTIAL_DOMAIN
        )
        cred.addToDocument()
        assertTrue(cred.tags.keys.isEmpty())
        cred.tags.edit {
            set("com.example.name", "Eve")
        }
        assertEquals("Eve", cred.tags.get<String>("com.example.name"))
        cred.tags.edit {
            set("com.example.name", "Yves")
        }
        assertEquals("Yves", cred.tags.get<String>("com.example.name"))


        // Check that the tags are persisted
        runCurrent()
        val documentStore2 = buildDocumentStore(
            storage = storage,
            secureAreaRepository = secureAreaRepository
        ) {
            addCredentialImplementation(TestCredential.CREDENTIAL_TYPE) { document ->
                TestCredential(document)
            }
        }
        assertEquals("Bob", documentStore2.getTags().get<String>("com.example.name"))

        assertEquals(
            "Carlos",
            documentStore2.lookupDocument(doc1.identifier)!!.tags.get<String>("com.example.name")
        )
        assertEquals(
            "Dan",
            documentStore2.lookupDocument(doc2.identifier)!!.tags.get<String>("com.example.name")
        )
        assertEquals(
            "Yves",
            documentStore2.lookupDocument(doc2.identifier)!!
                .getPendingCredentials().first().tags.get<String>("com.example.name")
        )
    }

    @OptIn(ExperimentalCoroutinesApi::class)
    @Test
    fun testIosTags() = runTest {
        val documentStore = buildDocumentStore(
            storage = storage,
            secureAreaRepository = secureAreaRepository
        ) {
            addCredentialImplementation(TestCredential.CREDENTIAL_TYPE) { document ->
                TestCredential(document)
            }
        }

        // Test DocumentStore iOS mdoc doctypes and SD-JWT VC types tags
        assertNull(documentStore.getIosMdocDoctypes())
        assertNull(documentStore.getIosSdJwtVcTypes())
        documentStore.setIosMdocDoctypes(listOf("org.iso.18013.5.1.mDL", "eu.europa.ec.eudi.pid.1"))
        documentStore.setIosSdJwtVcTypes(listOf("urn:eudi:pid:1"))
        assertEquals(
            listOf("org.iso.18013.5.1.mDL", "eu.europa.ec.eudi.pid.1"),
            documentStore.getIosMdocDoctypes()
        )
        assertEquals(
            listOf("urn:eudi:pid:1"),
            documentStore.getIosSdJwtVcTypes()
        )

        // Check persistence across reload
        runCurrent()
        val documentStore2 = buildDocumentStore(
            storage = storage,
            secureAreaRepository = secureAreaRepository
        ) {
            addCredentialImplementation(TestCredential.CREDENTIAL_TYPE) { document ->
                TestCredential(document)
            }
        }
        assertEquals(
            listOf("org.iso.18013.5.1.mDL", "eu.europa.ec.eudi.pid.1"),
            documentStore2.getIosMdocDoctypes()
        )
        assertEquals(
            listOf("urn:eudi:pid:1"),
            documentStore2.getIosSdJwtVcTypes()
        )

        // Test clearing tags
        documentStore2.setIosMdocDoctypes(null)
        documentStore2.setIosSdJwtVcTypes(null)
        assertNull(documentStore2.getIosMdocDoctypes())
        assertNull(documentStore2.getIosSdJwtVcTypes())
    }

    @OptIn(ExperimentalCoroutinesApi::class)
    @Test
    fun testAppData() = runTest {
        val documentStore = buildDocumentStore(
            storage = storage,
            secureAreaRepository = secureAreaRepository
        ) {
            addCredentialImplementation(TestCredential.CREDENTIAL_TYPE) { document ->
                TestCredential(document)
            }
        }

        val testData1 = ByteString(1, 2, 3)
        val testData2 = ByteString(4, 5, 6, 7)

        val doc1 = documentStore.createDocument()
        assertNull(doc1.appData)

        val doc2 = documentStore.createDocument(appData = testData1)
        assertEquals(testData1, doc2.appData)

        doc2.edit {
            appData = testData2
        }
        assertEquals(testData2, doc2.appData)

        // Check persistence
        runCurrent()
        val documentStore2 = buildDocumentStore(
            storage = storage,
            secureAreaRepository = secureAreaRepository
        ) {
            addCredentialImplementation(TestCredential.CREDENTIAL_TYPE) { document ->
                TestCredential(document)
            }
        }
        assertNull(documentStore2.lookupDocument(doc1.identifier)!!.appData)
        assertEquals(testData2, documentStore2.lookupDocument(doc2.identifier)!!.appData)

        val doc2Reloaded = documentStore2.lookupDocument(doc2.identifier)!!
        doc2Reloaded.edit {
            appData = null
        }
        assertNull(doc2Reloaded.appData)

        val documentStore3 = buildDocumentStore(
            storage = storage,
            secureAreaRepository = secureAreaRepository
        ) {
            addCredentialImplementation(TestCredential.CREDENTIAL_TYPE) { document ->
                TestCredential(document)
            }
        }
        assertNull(documentStore3.lookupDocument(doc2.identifier)!!.appData)
    }


    @OptIn(ExperimentalCoroutinesApi::class)
    @Test
    fun testEventFlow() = runTest {
        val documentStore = buildDocumentStore(
            storage = storage,
            secureAreaRepository = secureAreaRepository
        ) {
            addCredentialImplementation(TestCredential.CREDENTIAL_TYPE) { document ->
                TestCredential(document)
            }
        }

        val events = mutableListOf<DocumentEvent>()
        backgroundScope.launch(UnconfinedTestDispatcher(testScheduler)) {
            documentStore.eventFlow.toList(events)
        }

        val doc0 = documentStore.createDocument()
        runCurrent()
        assertEquals(DocumentAdded(doc0.identifier), events.last())

        val doc1 = documentStore.createDocument()
        runCurrent()
        assertEquals(DocumentAdded(doc1.identifier), events.last())

        val doc2 = documentStore.createDocument()
        runCurrent()
        assertEquals(DocumentAdded(doc2.identifier), events.last())

        doc2.edit { provisioned = true }
        runCurrent()
        assertEquals(DocumentUpdated(doc2.identifier), events.last())

        doc1.edit {
            displayName = "foo"
            typeDisplayName = "bar"
            tags.set("com.example.something", "foobar")
        }
        runCurrent()
        assertEquals(DocumentUpdated(doc1.identifier), events.last())

        doc2.tags.edit {
            set("com.example.something", "foobar")
        }
        runCurrent()
        assertEquals(DocumentUpdated(doc2.identifier), events.last())

        // Make sure we only emit events if something actually changed
        doc1.edit {}
        assertEquals(DocumentUpdated(doc2.identifier), events.last())
        doc1.edit {
            displayName = "foo"  // no change, value is the same
        }
        assertEquals(DocumentUpdated(doc2.identifier), events.last())
        doc1.tags.edit {
            set("com.example.something", "foobar") // no change, value is the same
        }
        assertEquals(DocumentUpdated(doc2.identifier), events.last())
        doc1.edit {
            tags.set("com.example.something", "foobar") // no change, value is the same
        }
        assertEquals(DocumentUpdated(doc2.identifier), events.last())

        // Check we get DocumentUpdated when changing an underlying credential
        val credDoc1 = TestCredential(
            doc1,
            null,
            CREDENTIAL_DOMAIN
        )
        credDoc1.addToDocument()
        assertEquals(DocumentUpdated(doc1.identifier), events.last())

        val credDoc2 = TestCredential(
            doc2,
            null,
            CREDENTIAL_DOMAIN
        )
        credDoc2.addToDocument()
        assertEquals(DocumentUpdated(doc2.identifier), events.last())

        assertTrue(credDoc1.tags.keys.isEmpty())
        credDoc1.tags.edit {
            set("com.example.name", "Alice")
        }
        assertEquals(DocumentUpdated(doc1.identifier), events.last())

        assertTrue(credDoc2.tags.keys.isEmpty())
        credDoc2.tags.edit {
            set("com.example.name", "Bob")
        }
        assertEquals(DocumentUpdated(doc2.identifier), events.last())

        credDoc1.tags.edit {
            set("com.example.name", "Alice")  // no change, value is the same
        }
        assertEquals(DocumentUpdated(doc2.identifier), events.last())

        credDoc1.tags.edit {
            set("com.example.name", "Alex")  // different value, should cause a change
        }
        assertEquals(DocumentUpdated(doc1.identifier), events.last())

        documentStore.deleteDocument(doc0.identifier)
        runCurrent()
        assertEquals(DocumentDeleted(doc0.identifier), events.last())

        documentStore.deleteDocument(doc2.identifier)
        runCurrent()
        assertEquals(DocumentDeleted(doc2.identifier), events.last())

        documentStore.deleteDocument(doc1.identifier)
        runCurrent()
        assertEquals(DocumentDeleted(doc1.identifier), events.last())
    }

    @Test
    fun testCreationDeletion() = runDocumentTest { documentStore ->
        val document = documentStore.createDocument()

        val document2 = documentStore.lookupDocument(document.identifier)
        assertSame(document, document2)

        assertNull(documentStore.lookupDocument("nonExistingDocument"))

        documentStore.deleteDocument(document.identifier)
        assertNull(documentStore.lookupDocument(document.identifier))
    }

    /* Validates that the same instance is returned for the same document name. This
     * relies on Document.equals() not being overridden.
     */
    @Test
    fun testCaching() = runDocumentTest { documentStore ->
        val a = documentStore.createDocument()
        val b = documentStore.createDocument()
        assertNotSame(a, b)
        assertNotEquals(a.identifier, b.identifier)
        assertSame(a, documentStore.lookupDocument(a.identifier))
        assertSame(b, documentStore.lookupDocument(b.identifier))
        documentStore.deleteDocument(a.identifier)
        assertNull(documentStore.lookupDocument(a.identifier))
        assertEquals(b, documentStore.lookupDocument(b.identifier))
    }

    @Test
    fun testCredentialUsage() = runDocumentTest { documentStore ->
        val document = documentStore.createDocument()
        val timeBeforeValidity = Instant.fromEpochMilliseconds(40)
        val timeValidityBegin = Instant.fromEpochMilliseconds(50)
        val timeDuringValidity = Instant.fromEpochMilliseconds(100)
        val timeValidityEnd = Instant.fromEpochMilliseconds(150)
        val timeAfterValidity = Instant.fromEpochMilliseconds(200)

        // By default, we don't have any credentials nor any pending credentials.
        assertEquals(0, document.getCertifiedCredentials().size.toLong())
        assertEquals(0, document.getPendingCredentials().size.toLong())

        // Since none are certified or even pending yet, we can't present anything.
        assertNull(document.findCredential(CREDENTIAL_DOMAIN, timeDuringValidity))

        // Create ten credentials...
        repeat(10) {
            TestCredential(
                document,
                null,
                CREDENTIAL_DOMAIN
            ).addToDocument()
        }
        assertEquals(0, document.getCertifiedCredentials().size.toLong())
        assertEquals(10, document.getPendingCredentials().size.toLong())

        // ... and certify all of them
        for ((n, pendingCredential) in document.getPendingCredentials().withIndex()) {
            val issuerProvidedAuthenticationData = TestIssuerData(
                validFrom = timeValidityBegin,
                validUntil = timeValidityEnd,
                identifier = n
            ).serialize()
            pendingCredential.certify(issuerProvidedAuthenticationData)
        }
        assertEquals(10, document.getCertifiedCredentials().size.toLong())
        assertEquals(0, document.getPendingCredentials().size.toLong())

        // If at a time before anything is valid, should not be able to present
        assertNull(document.findCredential(CREDENTIAL_DOMAIN, timeBeforeValidity))

        // Ditto for right after
        assertNull(document.findCredential(CREDENTIAL_DOMAIN, timeAfterValidity))

        // Check we're able to present at a time when the credentials are valid
        var credential = document.findCredential(CREDENTIAL_DOMAIN, timeDuringValidity)
        assertNotNull(credential)
        assertEquals(0, credential.usageCount.toLong())

        // B/c of how findCredential(CREDENTIAL_DOMAIN) we know we get the first credential. Match
        // up with expected issuer signed as per above.
        val data = TestIssuerData.parse(credential.issuerProvidedData)
        assertEquals(0, data.identifier)
        assertEquals(0, credential.usageCount.toLong())
        credential.increaseUsageCount()
        assertEquals(1, credential.usageCount.toLong())

        // Simulate nine more presentations, all of them should now be used up
        repeat(9) { n ->
            credential = document.findCredential(CREDENTIAL_DOMAIN, timeDuringValidity)
            assertNotNull(credential)

            // B/c of how findCredential(CREDENTIAL_DOMAIN) we know we get the credentials after
            // the first one in order. Match up with expected issuer data as per above.
            val data = TestIssuerData.parse(credential.issuerProvidedData)
            assertEquals(n + 1, data.identifier)
            credential.increaseUsageCount()
        }

        // All ten credentials should now have a use count of 1.
        for (credential in document.getCertifiedCredentials()) {
            assertEquals(1, credential.usageCount.toLong())
        }

        // Simulate ten more presentations
        repeat(10) {
            credential = document.findCredential(CREDENTIAL_DOMAIN, timeDuringValidity)
            assertNotNull(credential)
            credential.increaseUsageCount()
        }

        // All ten credentials should now have a use count of 2.
        for (credential in document.getCertifiedCredentials()) {
            assertEquals(2, credential.usageCount.toLong())
        }

        val secureArea = secureAreaRepository.getImplementation(SoftwareSecureArea.IDENTIFIER)!!

        // Create and certify five replacements
        repeat (5) {
            TestSecureAreaBoundCredential.create(
                document,
                null,
                CREDENTIAL_DOMAIN,
                secureArea,
                CreateKeySettings()
            )
        }
        assertEquals(10, document.getCertifiedCredentials().size.toLong())
        assertEquals(5, document.getPendingCredentials().size.toLong())
        for (pendingCredential in document.getPendingCredentials()) {
            val issuerProvidedAuthenticationData = TestIssuerData(
                validFrom = timeValidityBegin,
                validUntil = timeValidityEnd,
                identifier = -1
            ).serialize()
            pendingCredential.certify(issuerProvidedAuthenticationData)
        }
        assertEquals(15, document.getCertifiedCredentials().size.toLong())
        assertEquals(0, document.getPendingCredentials().size.toLong())

        // Simulate ten presentations and check we get the newly created ones
        repeat(10) {
            credential = document.findCredential(CREDENTIAL_DOMAIN, timeDuringValidity)
            assertNotNull(credential)
            val data = TestIssuerData.parse(credential.issuerProvidedData)
            assertEquals(-1, data.identifier)
            credential.increaseUsageCount()
        }

        // All fifteen credentials should now have a use count of 2.
        for (credential in document.getCertifiedCredentials()) {
            assertEquals(2, credential.usageCount.toLong())
        }

        // Simulate 15 more presentations
        repeat(15) {
            credential = document.findCredential(CREDENTIAL_DOMAIN, timeDuringValidity)
            assertNotNull(credential)
            credential.increaseUsageCount()
        }

        // All fifteen credentials should now have a use count of 3. This shows that
        // we're hitting the credentials evenly (both old and new).
        for (credential in document.getCertifiedCredentials()) {
            assertEquals(3, credential.usageCount.toLong())
        }
    }

    @OptIn(ExperimentalCoroutinesApi::class)
    @Test
    fun testCredentialPersistence() = runTest {
        val documentStore = buildDocumentStore(
            storage = storage,
            secureAreaRepository = secureAreaRepository
        ) {
            addCredentialImplementation(TestSecureAreaBoundCredential.CREDENTIAL_TYPE) { document ->
                TestSecureAreaBoundCredential(document)
            }
        }
        val timeValidityBegin = Instant.fromEpochMilliseconds(50)
        val timeValidityEnd = Instant.fromEpochMilliseconds(150)
        val document = documentStore.createDocument()
        assertEquals(0, document.getCertifiedCredentials().size.toLong())
        assertEquals(0, document.getPendingCredentials().size.toLong())

        val secureArea = secureAreaRepository.getImplementation(SoftwareSecureArea.IDENTIFIER)!!

        // Create ten pending credentials and certify four of them
        var n = 0
        while (n < 4) {
            TestSecureAreaBoundCredential.create(
                document,
                null,
                CREDENTIAL_DOMAIN,
                secureArea,
                CreateKeySettings()
            )
            n++
        }
        assertEquals(0, document.getCertifiedCredentials().size.toLong())
        assertEquals(4, document.getPendingCredentials().size.toLong())
        n = 0
        for (credential in document.getPendingCredentials()) {
            // Because we check that we serialize things correctly below, make sure
            // the data and validity times vary for each credential...
            val issuerProvidedAuthenticationData = TestIssuerData(
                validFrom = Instant.fromEpochMilliseconds(timeValidityBegin.toEpochMilliseconds() + n),
                validUntil = Instant.fromEpochMilliseconds(timeValidityEnd.toEpochMilliseconds() + 2 * n),
                identifier = n
            ).serialize()
            credential.certify(issuerProvidedAuthenticationData)
            repeat(n) {
                credential.increaseUsageCount()
            }
            assertEquals(n.toLong(), credential.usageCount.toLong())
            n++
        }
        assertEquals(4, document.getCertifiedCredentials().size.toLong())
        assertEquals(0, document.getPendingCredentials().size.toLong())
        n = 0
        while (n < 6) {
            TestSecureAreaBoundCredential.create(
                document,
                null,
                CREDENTIAL_DOMAIN,
                secureArea,
                CreateKeySettings()
            )
            n++
        }
        val pending = document.getPendingCredentials()
        val certified = document.getCertifiedCredentials()
        assertEquals(4, certified.size.toLong())
        assertEquals(6, pending.size.toLong())

        runCurrent()
        val documentStore2 = buildDocumentStore(
            storage = storage,
            secureAreaRepository = secureAreaRepository
        ) {
            addCredentialImplementation(TestSecureAreaBoundCredential.CREDENTIAL_TYPE) { document ->
                TestSecureAreaBoundCredential(document)
            }
        }

        val document2 = documentStore2.lookupDocument(document.identifier)
        assertNotNull(document2)
        val certified2 = document2.getCertifiedCredentials()
        val pending2 = document2.getPendingCredentials()

        assertEquals(4, certified2.size.toLong())
        assertEquals(6, pending2.size.toLong())

        // Now check that what we loaded matches what we created in-memory just above. We
        // use the fact that the order of the credentials are preserved across save/load.
        val it1 = certified.sortedBy { it.identifier }.iterator()
        val it2 = certified2.sortedBy { it.identifier }.iterator()
        n = 0
        while (n < 4) {
            val doc1 = it1.next() as TestSecureAreaBoundCredential
            val doc2 = it2.next() as TestSecureAreaBoundCredential
            assertEquals(doc1.identifier, doc2.identifier)
            assertEquals(doc1.alias, doc2.alias)
            assertEquals(doc1.validFrom, doc2.validFrom)
            assertEquals(doc1.validUntil, doc2.validUntil)
            assertEquals(doc1.usageCount.toLong(), doc2.usageCount.toLong())
            assertEquals(doc1.issuerProvidedData, doc2.issuerProvidedData)
            assertEquals(doc1.getAttestation(), doc2.getAttestation())
            n++
        }
        val itp1 = pending.sortedBy { it.identifier }.iterator()
        val itp2 = pending2.sortedBy { it.identifier }.iterator()
        n = 0
        while (n < 6) {
            val doc1 = itp1.next() as TestSecureAreaBoundCredential
            val doc2 = itp2.next() as TestSecureAreaBoundCredential
            assertEquals(doc1.identifier, doc2.identifier)
            assertEquals(doc1.alias, doc2.alias)
            assertEquals(doc1.getAttestation(), doc2.getAttestation())
            n++
        }
    }

    @Test
    fun testDocumentMetadata() = runTest {
        val documentStore = buildDocumentStore(
            storage = storage,
            secureAreaRepository = secureAreaRepository
        ) {
            addCredentialImplementation(TestSecureAreaBoundCredential.CREDENTIAL_TYPE) { document ->
                TestSecureAreaBoundCredential(document)
            }
        }
        val document = documentStore.createDocument(
            displayName = "init",
            typeDisplayName = ""
        )
        assertFalse(document.provisioned)
        assertEquals("init", document.displayName)
        assertEquals(emptyList(), document.readerIdentifiers)
        document.edit { provisioned = true }
        assertTrue(document.provisioned)
        val testReaderIds = listOf(ByteString(1, 2, 3), ByteString(4, 5, 6))
        document.edit {
            displayName = "foo"
            typeDisplayName = "bar"
            cardArt = ByteString(1, 2, 3)
            tags.set("com.example.foo", "bar")
            tags.set("com.example.bar", 42L)
            readerIdentifiers = testReaderIds
        }
        assertEquals("foo", document.displayName)
        assertEquals(ByteString(1, 2, 3), document.cardArt)
        assertEquals(testReaderIds, document.readerIdentifiers)
        assertEquals("bar", document.tags.get("com.example.foo"))
        assertEquals(42L, document.tags.get("com.example.bar"))

        val documentStore2 = buildDocumentStore(
            storage = storage,
            secureAreaRepository = secureAreaRepository
        ) {
            addCredentialImplementation(TestSecureAreaBoundCredential.CREDENTIAL_TYPE) { document ->
                TestSecureAreaBoundCredential(document)
            }
        }
        val document2 = documentStore2.lookupDocument(document.identifier)
        assertNotNull(document2)
        assertTrue(document2.provisioned)
        assertEquals("foo", document2.displayName)
        assertEquals(ByteString(1, 2, 3), document2.cardArt)
        assertEquals(testReaderIds, document2.readerIdentifiers)
        assertEquals("bar", document2.tags.get("com.example.foo"))
        assertEquals(42L, document2.tags.get("com.example.bar"))
        assertEquals(setOf("com.example.foo", "com.example.bar"), document2.tags.keys)
        document2.edit {
            tags.remove("com.example.bar")
        }
        assertEquals(setOf("com.example.foo"), document2.tags.keys)

        val documentWithReaderIds = documentStore.createDocument(
            displayName = "readerAuthDoc",
            readerIdentifiers = testReaderIds
        )
        assertEquals(testReaderIds, documentWithReaderIds.readerIdentifiers)
        val loadedDoc = documentStore2.lookupDocument(documentWithReaderIds.identifier)
        assertNotNull(loadedDoc)
        assertEquals(testReaderIds, loadedDoc.readerIdentifiers)
    }

    @OptIn(ExperimentalCoroutinesApi::class)
    @Test
    fun testCredentialValidity() = runDocumentTest { documentStore ->
        val document = documentStore.createDocument()

        // We want to check the behavior for when the holder has a birthday and the issuer
        // carefully sends half the MSOs to be used before the birthday (with age_in_years set to
        // 17) and half the MSOs for after the birthday (with age_in_years set to 18).
        //
        // The validity periods are carefully set so the MSOs for 17 are have validUntil set to
        // to the holders birthday and the MSOs for 18 are set so validFrom starts at the birthday.
        //
        val timeValidityBegin = Instant.fromEpochMilliseconds(50)
        val timeOfUseBeforeBirthday = Instant.fromEpochMilliseconds(80)
        val timeOfBirthday = Instant.fromEpochMilliseconds(100)
        val timeOfUseAfterBirthday = Instant.fromEpochMilliseconds(120)
        val timeValidityEnd = Instant.fromEpochMilliseconds(150)

        val secureArea = secureAreaRepository.getImplementation(SoftwareSecureArea.IDENTIFIER)!!

        // Create and certify ten credentials. Put age_in_years as the issuer provided data (as
        // identifier) so we can check it below.
        var n = 0
        while (n < 10) {
            TestSecureAreaBoundCredential.create(
                document,
                null,
                CREDENTIAL_DOMAIN,
                secureArea,
                CreateKeySettings(),
            )
            n++
        }
        runCurrent()
        val pendingCredentials = document.getPendingCredentials()
        assertEquals(10, pendingCredentials.size.toLong())
        n = 0
        for (pendingCredential in pendingCredentials) {
            val issuerProvidedAuthenticationData = if (n < 5) {
                TestIssuerData(
                    validFrom = timeValidityBegin,
                    validUntil = timeOfBirthday,
                    identifier = 17
                )
            } else {
                TestIssuerData(
                    validFrom = timeOfBirthday,
                    validUntil = timeValidityEnd,
                    identifier = 18
                )
            }
            pendingCredential.certify(issuerProvidedAuthenticationData.serialize())
            n++
        }

        // Simulate ten presentations before the birthday
        n = 0
        while (n < 10) {
            val credential =
                document.findCredential(CREDENTIAL_DOMAIN, timeOfUseBeforeBirthday)
            assertNotNull(credential)
            // Check we got a credential with age 17.
            val data = TestIssuerData.parse(credential.issuerProvidedData)
            assertEquals(17, data.identifier)
            credential.increaseUsageCount()
            n++
        }

        // Simulate twenty presentations after the birthday
        n = 0
        while (n < 20) {
            val credential =
                document.findCredential(CREDENTIAL_DOMAIN, timeOfUseAfterBirthday)
            assertNotNull(credential)
            // Check we got a credential with age 18.
            val data = TestIssuerData.parse(credential.issuerProvidedData)
            assertEquals(18, data.identifier)
            credential.increaseUsageCount()
            n++
        }

        // Examine the credentials. The first five should have use count 2, the
        // latter five use count 4.
        n = 0
        for (credential in document.getCertifiedCredentials()) {
            if (n++ < 5) {
                assertEquals(2, credential.usageCount.toLong())
            } else {
                assertEquals(4, credential.usageCount.toLong())
            }
        }
    }

    @Test
    fun testCredentialReplacement() = runDocumentTest { documentStore ->
        val document = documentStore.createDocument()
        assertEquals(0, document.getCertifiedCredentials().size.toLong())
        assertEquals(0, document.getPendingCredentials().size.toLong())
        val secureArea = secureAreaRepository.getImplementation(SoftwareSecureArea.IDENTIFIER)!!
        repeat(10) { n ->
            val pendingCredential = TestSecureAreaBoundCredential.create(
                document,
                null,
                CREDENTIAL_DOMAIN,
                secureArea,
                CreateKeySettings()
            )
            val issuerProvidedData = TestIssuerData(
                validFrom = Instant.fromEpochMilliseconds(100),
                validUntil = Instant.fromEpochMilliseconds(200),
                identifier = n
            )
            pendingCredential.certify(issuerProvidedData.serialize())
        }
        assertEquals(0, document.getPendingCredentials().size.toLong())
        assertEquals(10, document.getCertifiedCredentials().size.toLong())

        // Now replace the fifth credential
        val credToReplace = document.getCertifiedCredentials()[5] as SecureAreaBoundCredential
        val data = TestIssuerData.parse(credToReplace.issuerProvidedData)
        assertEquals(5, data.identifier)
        val pendingCredential = TestSecureAreaBoundCredential.create(
            document,
            credToReplace.identifier,
            CREDENTIAL_DOMAIN,
            secureArea,
            CreateKeySettings()
        )
        // ... it's not replaced until certify() is called
        assertEquals(1, document.getPendingCredentials().size.toLong())
        assertEquals(10, document.getCertifiedCredentials().size.toLong())

        pendingCredential.certify(TestIssuerData(
                validFrom = Instant.fromEpochMilliseconds(100),
                validUntil = Instant.fromEpochMilliseconds(200),
                identifier = 10
            ).serialize())
        // ... now it should be gone.
        assertEquals(0, document.getPendingCredentials().size.toLong())
        assertEquals(10, document.getCertifiedCredentials().size.toLong())

        // Check that it was indeed the fifth credential that was replaced inspecting issuer-provided data.
        // We rely on some implementation details on how ordering works... also cross-reference
        // with data passed into certify() functions above.
        var count = 0
        val expectedData = arrayOf(0, 1, 2, 3, 4, 6, 7, 8, 9, 10)
        for (credential in document.getCertifiedCredentials()) {
            val data = TestIssuerData.parse(credential.issuerProvidedData)
            assertEquals(expectedData[count++], data.identifier)
        }

        // Test the case where the replacement credential is prematurely deleted. The credential
        // being replaced should no longer reference it has a replacement...
        val toBeReplaced = document.getCertifiedCredentials()[0]
        var replacement = TestSecureAreaBoundCredential.create(
            document,
            toBeReplaced.identifier,
            CREDENTIAL_DOMAIN,
            secureArea,
            CreateKeySettings()
        )
        assertEquals(toBeReplaced.identifier, replacement.replacementForIdentifier)
        assertSame(replacement, document.getReplacementCredentialFor(toBeReplaced.identifier))
        document.deleteCredential(replacement.identifier)
        assertNull(document.getReplacementCredentialFor(toBeReplaced.identifier))

        // Similarly, test the case where the credential to be replaced is prematurely deleted.
        // The replacement credential should no longer indicate it's a replacement credential.
        replacement = TestSecureAreaBoundCredential.create(
            document,
            toBeReplaced.identifier,
            CREDENTIAL_DOMAIN,
            secureArea,
            CreateKeySettings()
        )
        assertEquals(toBeReplaced.identifier, replacement.replacementForIdentifier)
        assertEquals(replacement, document.getReplacementCredentialFor(toBeReplaced.identifier))
        document.deleteCredential(toBeReplaced.identifier)
        assertNull(replacement.replacementForIdentifier)
    }

    @Test
    fun concurrentRead() = runDocumentTest { documentStore ->
        // One coroutine repeatedly reads documents and credentials from the store
        // (imitating UI) and another repeatedly adds and deletes a document
        val frontEndJob = CoroutineScope(Dispatchers.Default).launch {
            while (true) {
                for (documentId in documentStore.listDocumentIds()) {
                    // May be deleted before we load it
                    val document = documentStore.lookupDocument(documentId) ?: continue
                    if (Random.nextBoolean()) {
                        document.deleteCache()
                    }
                    document.getCredentials()
                }
                yield()  // so that this coroutine does not spin without a chance to be cancelled
            }
        }
        // this imitates back-end
        repeat(301) {
            val document = documentStore.createDocument()
            repeat(10) {
                TestCredential(
                    document,
                    null,
                    CREDENTIAL_DOMAIN
                ).addToDocument()
                yield()
            }
            if (Random.nextBoolean()) {
                documentStore.deleteDocument(document.identifier)
            }
        }
        frontEndJob.cancelAndJoin()
    }

    @Test
    fun documentSchemaChangeDefault() = runTest {
        // Tests the case when AbstractDocumentMetadata was implemented using
        // the default implementation (DocumentMetadata) or in a way which is compatible to it.
        val documentTable = storage.getTable(documentTable)
        val testCardArt = "cardArt".encodeToByteString()
        val testIssuerLogo = "issuerLogo".encodeToByteString()
        val testOther = "other".encodeToByteString()
        val testAuthorizationData = "authorization".encodeToByteString()
        // Metadata as it was stored before schema change
        val metadata = buildCborMap {
            put("provisioned", true)
            put("displayName", "foo")
            put("typeDisplayName", "foobar")
            put("cardArt", testCardArt.toByteArray())
            put("issuerLogo", testIssuerLogo.toByteArray())
            put("authorizationData", testAuthorizationData.toByteArray())
            put("other", testOther.toByteArray())
        }
        documentTable.insert("foo", ByteString(Cbor.encode(metadata)))
        val newStorage = EphemeralStorage.deserialize(storage.serialize())
        // Document schema will be upgraded here.
        val documentStore = buildDocumentStore(
            storage = newStorage,
            secureAreaRepository = secureAreaRepository
        ) {
            setDocumentMetadataFactory { _, data -> TestMetadata(data) }
        }
        val document = documentStore.lookupDocument("foo")!!
        assertTrue(document.provisioned)
        assertEquals("foo", document.displayName)
        assertEquals("foobar", document.typeDisplayName)
        assertEquals(testCardArt, document.cardArt)
        assertEquals(testIssuerLogo, document.issuerLogo)
        assertEquals(testAuthorizationData, document.authorizationData)
        assertEquals(testOther, document.metadata!!.serialize())
    }

    @Test
    fun documentSchemaChangeCustomSerialization() = runTest {
        // Tests the case when AbstractDocumentMetadata was implemented in some custom
        // manner, not serialized in a way that is compatible with the default implementation
        // (DocumentMetadata).
        val documentTable = storage.getTable(documentTable)
        val metadata = buildCborMap {  // Note "provisioned" field is missing
            put("provisioningId", "foo")
            put("accountId", "bar")
        }
        documentTable.insert("foo", ByteString(Cbor.encode(metadata)))
        val newStorage = EphemeralStorage.deserialize(storage.serialize())
        // Document schema will be upgraded here.
        val documentStore = buildDocumentStore(
            storage = newStorage,
            secureAreaRepository = secureAreaRepository
        ) {
            setDocumentMetadataFactory { _, data -> TestMetadata(data) }
        }
        val document = documentStore.lookupDocument("foo")!!
        assertFalse(document.provisioned)
        assertNull(document.displayName)
        assertNull(document.typeDisplayName)
        assertNull(document.cardArt)
        assertNull(document.issuerLogo)
        assertNull(document.authorizationData)
        val migratedMetadata = Cbor.decode(document.metadata!!.serialize().toByteArray())
        assertEquals("foo", migratedMetadata["provisioningId"].asTstr)
        assertEquals("bar", migratedMetadata["accountId"].asTstr)
    }

    @Test
    fun documentSchemaChangeCustomCborSerialization() = runTest {
        // Tests the case when AbstractDocumentMetadata was implemented using CBOR serialization,
        // but not in a way that can be confused with the default implementation (DocumentMetadata).
        val documentTable = storage.getTable(documentTable)
        val customData = "foobar".encodeToByteString()
        documentTable.insert("foo", customData)
        val newStorage = EphemeralStorage.deserialize(storage.serialize())
        // Document schema will be upgraded here.
        val documentStore = buildDocumentStore(
            storage = newStorage,
            secureAreaRepository = secureAreaRepository
        ) {
            setDocumentMetadataFactory { _, data -> TestMetadata(data) }
        }
        val document = documentStore.lookupDocument("foo")!!
        assertFalse(document.provisioned)
        assertNull(document.displayName)
        assertNull(document.typeDisplayName)
        assertNull(document.cardArt)
        assertNull(document.issuerLogo)
        assertNull(document.authorizationData)
        assertEquals(customData, document.metadata!!.serialize())
    }

    @Test
    fun documentSchemaChangeCustomMigration() = runTest {
        // Tests the case when AbstractDocumentMetadata was implemented in some custom
        // manner, not serialized in a way that is compatible with the default implementation
        // (DocumentMetadata).
        val customData = "foobar".encodeToByteString()
        Document.customSchema0_97_0_MigrationFn = { _, data ->
            ByteString(Cbor.encode(buildCborMap {
                put("provisioned", true)
                put("created", Clock.System.now().toDataItemDateTimeString())
                put("displayName", "Custom")
                put("metadata", data.toByteArray())
            }))
        }
        val documentTable = storage.getTable(documentTable)
        documentTable.insert("foo", customData)
        val newStorage = EphemeralStorage.deserialize(storage.serialize())
        // Document schema will be upgraded here.
        val documentStore = buildDocumentStore(
            storage = newStorage,
            secureAreaRepository = secureAreaRepository
        ) {
            setDocumentMetadataFactory { _, data -> TestMetadata(data) }
        }
        val document = documentStore.lookupDocument("foo")!!
        assertTrue(document.provisioned)
        assertEquals("Custom", document.displayName)
        assertNull(document.typeDisplayName)
        assertNull(document.cardArt)
        assertNull(document.issuerLogo)
        assertNull(document.authorizationData)
        assertEquals(customData, document.metadata!!.serialize())
    }

    @Test
    fun testGetDocumentTypeFromMpzPassMetadata() = runTest {
        val harness = DocumentStoreTestHarness()
        harness.initialize()

        val doc = harness.documentStore.createDocument(
            displayName = "Driving license specimen",
            typeDisplayName = "Utopia driving license",
        )
        DrivingLicense.getDocumentType().createMdocCredentialWithSampleData(
            document = doc,
            secureArea = harness.softwareSecureArea,
            createKeySettings = CreateKeySettings(),
            dsKey = harness.dsKey,
            signedAt = harness.signedAt,
            validFrom = harness.validFrom,
            validUntil = harness.validUntil,
            expectedUpdate = null,
            domain = "mdoc",
        )
        EUPersonalID.getDocumentType().createKeyBoundSdJwtVcCredentialWithSampleData(
            document = doc,
            secureArea = harness.softwareSecureArea,
            createKeySettings = CreateKeySettings(),
            dsKey = harness.dsKey,
            signedAt = harness.signedAt,
            validFrom = harness.validFrom,
            validUntil = harness.validUntil,
            domain = "sdjwt_kb",
        )
        assertNull(doc.getDocumentType())

        val nameGroupMetadata = MpzPassGroupMetadata(
            displayName = mapOf("en-US" to "Name", "ja-JP" to "氏名"),
            description = mapOf("en-US" to "Full name", "ja-JP" to "フルネーム"),
            icon = Icon.PERSON,
            sensitivity = DocumentAttributeSensitivity.PII,
            minClaimsToGroup = 2
        )
        val addressGroupMetadata = MpzPassGroupMetadata(
            displayName = mapOf("en-US" to "Residential Address"),
            icon = Icon.PLACE,
            minClaimsToGroup = 1
        )
        val familyNameMetadata = MpzPassClaimMetadata(
            displayName = mapOf("en-US" to "Family Name", "ja-JP" to "氏"),
            description = mapOf("en-US" to "Last name or surname", "ja-JP" to "姓"),
            icon = Icon.PERSON,
            sensitivity = DocumentAttributeSensitivity.PII,
            groupId = "name"
        )
        val ageOver18Metadata = MpzPassClaimMetadata(
            displayName = mapOf("en" to "Older Than 18", "da" to "Over 18 år"),
            description = null,
            icon = null,
            sensitivity = DocumentAttributeSensitivity.AGE_INFORMATION
        )
        val streetAddressMetadata = MpzPassClaimMetadata(
            displayName = mapOf("en-US" to "Street Address"),
            description = mapOf("en-US" to "Street and house number"),
            icon = Icon.HOUSE,
            groupId = "residential_address"
        )
        val portraitEquivalenceData = MdocPortraitEquivalenceData(
            namespace = DrivingLicense.MDL_NAMESPACE,
            dataElementName = "portrait"
        )
        val metadata = MpzPassMetadata(
            claimGroupsMetadata = mapOf(
                "name" to nameGroupMetadata,
                "residential_address" to addressGroupMetadata
            ),
            isoMdocClaimsMetadata = mapOf(
                DrivingLicense.MDL_NAMESPACE to mapOf(
                    "family_name" to familyNameMetadata,
                    "age_over_18" to ageOver18Metadata
                )
            ),
            isoMdocPortraitEquivalenceData = portraitEquivalenceData,
            sdJwtVcClaimsMetadata = mapOf(
                buildJsonArray { add("given_name") } to MpzPassClaimMetadata(
                    displayName = mapOf("en" to "Given Name", "ja" to "名"),
                    icon = Icon.PERSON,
                    groupId = "name"
                ),
                buildJsonArray {
                    add("address")
                    add("street_address")
                } to streetAddressMetadata
            )
        )

        doc.edit { mpzPassMetadata = metadata }

        val expectedNameGroup = DocumentAttributeGroup(
            identifier = "name",
            displayName = "Name",
            description = "Full name",
            icon = Icon.PERSON,
            sensitivity = DocumentAttributeSensitivity.PII,
            minClaimsToGroup = 2
        )
        val expectedAddressGroup = DocumentAttributeGroup(
            identifier = "residential_address",
            displayName = "Residential Address",
            description = "",
            icon = Icon.PLACE,
            sensitivity = DocumentAttributeSensitivity.PII,
            minClaimsToGroup = 1
        )

        val synthesizedDt = assertNotNull(doc.getDocumentType())
        // Verify lazy caching returns same instance when data/credentials haven't changed
        assertSame(synthesizedDt, doc.getDocumentType())
        assertEquals("Utopia driving license", synthesizedDt.displayName)
        assertEquals(DrivingLicense.MDL_DOCTYPE, synthesizedDt.mdocDocumentType?.docType)
        assertEquals(portraitEquivalenceData, synthesizedDt.mdocDocumentType?.supportsPortraitImageEquivalence)
        val mdocFamilyName = synthesizedDt.mdocDocumentType?.namespaces?.get(DrivingLicense.MDL_NAMESPACE)
            ?.dataElements?.get("family_name")?.attribute
        assertNotNull(mdocFamilyName)
        assertEquals("Family Name", mdocFamilyName.displayName)
        assertEquals("Last name or surname", mdocFamilyName.description)
        assertEquals(Icon.PERSON, mdocFamilyName.icon)
        assertEquals(DocumentAttributeSensitivity.PII, mdocFamilyName.sensitivity)
        assertEquals(expectedNameGroup, mdocFamilyName.group)

        val mdocAge = synthesizedDt.mdocDocumentType?.namespaces?.get(DrivingLicense.MDL_NAMESPACE)
            ?.dataElements?.get("age_over_18")?.attribute
        assertNotNull(mdocAge)
        assertEquals(DocumentAttributeSensitivity.AGE_INFORMATION, mdocAge.sensitivity)
        assertNull(mdocAge.group)

        assertEquals(EUPersonalID.EUPID_VCT, synthesizedDt.jsonDocumentType?.vct)
        assertEquals(true, synthesizedDt.jsonDocumentType?.keyBound)
        val jsonGivenName = synthesizedDt.jsonDocumentType?.getDocumentAttribute("given_name")
        assertNotNull(jsonGivenName)
        assertEquals("Given Name", jsonGivenName.displayName)
        assertEquals(Icon.PERSON, jsonGivenName.icon)
        assertEquals(expectedNameGroup, jsonGivenName.group)

        val jsonStreet = synthesizedDt.jsonDocumentType?.getDocumentAttribute("address.street_address")
        assertNotNull(jsonStreet)
        assertEquals("Street Address", jsonStreet.displayName)
        assertEquals("Street and house number", jsonStreet.description)
        assertEquals(Icon.HOUSE, jsonStreet.icon)
        assertEquals(expectedAddressGroup, jsonStreet.group)

        // Updating mpzPassMetadata invalidates cache and recalculates documentType
        doc.edit {
            mpzPassMetadata = MpzPassMetadata(
                claimGroupsMetadata = mapOf("name" to nameGroupMetadata),
                isoMdocClaimsMetadata = mapOf(
                    DrivingLicense.MDL_NAMESPACE to mapOf(
                        "family_name" to familyNameMetadata
                    )
                )
            )
        }
        assertNull(doc.getDocumentType()?.mdocDocumentType?.supportsPortraitImageEquivalence)
        assertNull(doc.getDocumentType()?.jsonDocumentType)
    }

    @Test
    fun testGetDocumentTypeFromOpenID4VCIClaimDescriptionsAndPortraitEquivalence() = runTest {
        val harness = DocumentStoreTestHarness()
        harness.initialize()

        val peData = MdocPortraitEquivalenceData(DrivingLicense.MDL_NAMESPACE, "portrait")
        val claimDescriptions = listOf(
            OpenID4VCIClaimDescription(
                path = buildJsonArray {
                    add(DrivingLicense.MDL_NAMESPACE)
                    add("family_name")
                },
                display = listOf(OpenID4VCIClaimDisplay("Family Name (OID4VCI)", "en")),
                mandatory = true
            ),
            OpenID4VCIClaimDescription(
                path = buildJsonArray {
                    add(DrivingLicense.MDL_NAMESPACE)
                    add("given_name")
                },
                display = listOf(OpenID4VCIClaimDisplay("Given Name (OID4VCI)", "en"))
            ),
            OpenID4VCIClaimDescription(
                path = buildJsonArray { add("given_name") },
                display = listOf(OpenID4VCIClaimDisplay("Given Name (OID4VCI)", "en"))
            ),
            OpenID4VCIClaimDescription(
                path = buildJsonArray {
                    add("address")
                    add("locality")
                },
                display = listOf(OpenID4VCIClaimDisplay("City (OID4VCI)", "en"))
            )
        )

        val doc = harness.documentStore.createDocument(
            displayName = "My Doc",
            typeDisplayName = "Custom Type",
            openID4VCIClaimDescriptions = claimDescriptions
        )
        doc.edit { portraitEquivalenceData = peData }
        DrivingLicense.getDocumentType().createMdocCredentialWithSampleData(
            document = doc,
            secureArea = harness.softwareSecureArea,
            createKeySettings = CreateKeySettings(),
            dsKey = harness.dsKey,
            signedAt = harness.signedAt,
            validFrom = harness.validFrom,
            validUntil = harness.validUntil,
            expectedUpdate = null,
            domain = "mdoc",
        )
        UtopiaMovieTicket.getDocumentType().createKeylessSdJwtVcCredentialWithSampleData(
            document = doc,
            dsKey = harness.dsKey,
            signedAt = harness.signedAt,
            validFrom = harness.validFrom,
            validUntil = harness.validUntil,
            domain = "sdjwt_keyless",
        )

        val dt = assertNotNull(doc.getDocumentType())
        assertEquals("Custom Type", dt.displayName)
        assertEquals(DrivingLicense.MDL_DOCTYPE, dt.mdocDocumentType?.docType)
        assertEquals(peData, dt.mdocDocumentType?.supportsPortraitImageEquivalence)
        assertEquals(
            "Family Name (OID4VCI)",
            dt.mdocDocumentType?.namespaces?.get(DrivingLicense.MDL_NAMESPACE)
                ?.dataElements?.get("family_name")?.attribute?.displayName
        )
        // Whether a data element is mandatory is taken from the claims descriptions, defaulting to not mandatory.
        val mdlDataElements = dt.mdocDocumentType?.namespaces?.get(DrivingLicense.MDL_NAMESPACE)?.dataElements
        assertEquals(true, mdlDataElements?.get("family_name")?.mandatory)
        assertEquals(false, mdlDataElements?.get("given_name")?.mandatory)
        assertEquals(UtopiaMovieTicket.MOVIE_TICKET_VCT, dt.jsonDocumentType?.vct)
        assertEquals(false, dt.jsonDocumentType?.keyBound)
        assertEquals(
            "Given Name (OID4VCI)",
            dt.jsonDocumentType?.getDocumentAttribute("given_name")?.displayName
        )
        assertEquals(
            "City (OID4VCI)",
            dt.jsonDocumentType?.getDocumentAttribute("address.locality")?.displayName
        )

        // Verify MdocCredential.getClaims() and SdJwtVcCredential.getClaims() fall back to Document.getDocumentType()
        val emptyRepo = DocumentTypeRepository()
        val mdocClaims = doc.getCredentials().filterIsInstance<MdocCredential>().single()
            .getClaimsImpl(emptyRepo)
        val familyNameMdocClaim = mdocClaims.first { it.dataElementName == "family_name" }
        assertEquals("Family Name (OID4VCI)", familyNameMdocClaim.displayName)
        assertEquals("Family Name (OID4VCI)", familyNameMdocClaim.attribute?.displayName)

        val sdJwtClaims = doc.getCredentials().filter { it !is MdocCredential }.single()
            .getClaims(emptyRepo)
        val addressClaim = sdJwtClaims.firstOrNull { (it as? JsonClaim)?.claimPath?.firstOrNull()?.let { el -> (el as? JsonPrimitive)?.content } == "address" }
        if (addressClaim != null) {
            assertNotNull(addressClaim.attribute)
        }
    }

    private class CountingStorage(private val delegate: Storage) : Storage {
        val enumerateCallsByTable = mutableMapOf<String, Int>()

        override suspend fun getTable(spec: StorageTableSpec): StorageTable {
            val baseTable = delegate.getTable(spec)
            return object : StorageTable by baseTable {
                override val storage: Storage get() = this@CountingStorage

                override suspend fun enumerate(
                    partitionId: String?,
                    afterKey: String?,
                    limit: Int,
                ): List<String> {
                    enumerateCallsByTable[spec.name] = (enumerateCallsByTable[spec.name] ?: 0) + 1
                    return baseTable.enumerate(partitionId, afterKey, limit)
                }
            }
        }

        override suspend fun purgeExpired() {
            delegate.purgeExpired()
        }
    }

    @Test
    fun testListDocumentIdsCachedAndConsistent() = runTest {
        val rawStorage = EphemeralStorage()
        val countingStorage = CountingStorage(rawStorage)
        val softwareSecureArea = SoftwareSecureArea.create(countingStorage)
        val secureAreaRepository = SecureAreaRepository.Builder().add(softwareSecureArea).build()
        val store = buildDocumentStore(countingStorage, secureAreaRepository) {}

        val docA = store.createDocument(displayName = "Doc A")
        val docB = store.createDocument(displayName = "Doc B")

        // First listDocumentIds() enumerates from storage once
        val ids1 = store.listDocumentIds()
        assertEquals(listOf(docA.identifier, docB.identifier).sorted(), ids1)
        assertEquals(1, countingStorage.enumerateCallsByTable["Documents"])

        // Subsequent listDocumentIds() and listDocuments() use the in-memory cache
        val ids2 = store.listDocumentIds()
        assertEquals(ids1, ids2)
        val docs = store.listDocuments()
        assertEquals(2, docs.size)
        assertEquals(1, countingStorage.enumerateCallsByTable["Documents"])

        // Creating and deleting documents updates the cached sorted IDs without re-enumerating storage
        val docC = store.createDocument(displayName = "Doc C")
        assertEquals(
            listOf(docA.identifier, docB.identifier, docC.identifier).sorted(),
            store.listDocumentIds()
        )
        store.deleteDocument(docA.identifier)
        val idsAfterDelete = store.listDocumentIds()
        assertEquals(listOf(docB.identifier, docC.identifier).sorted(), idsAfterDelete)
        assertEquals(1, countingStorage.enumerateCallsByTable["Documents"])

        // Verify parity with a freshly opened DocumentStore backed by the same storage
        val reopenedStore = buildDocumentStore(rawStorage, secureAreaRepository) {}
        assertEquals(reopenedStore.listDocumentIds(), idsAfterDelete)
    }

    @OptIn(ExperimentalCoroutinesApi::class)
    @Test
    fun testIncreaseUsageCountEmitsDocumentCredentialUsageUpdated() = runTest {
        val storage = EphemeralStorage()
        val softwareSecureArea = SoftwareSecureArea.create(storage)
        val secureAreaRepository = SecureAreaRepository.Builder().add(softwareSecureArea).build()
        val store = buildDocumentStore(storage, secureAreaRepository) {
            addCredentialImplementation(TestCredential.CREDENTIAL_TYPE) { doc -> TestCredential(doc) }
        }
        val events = mutableListOf<DocumentEvent>()
        val collectJob = backgroundScope.launch(UnconfinedTestDispatcher(testScheduler)) {
            store.eventFlow.toList(events)
        }

        val doc = store.createDocument(displayName = "Usage Doc")
        assertEquals(DocumentAdded(doc.identifier), events.last())

        val cred = TestCredential(doc, null, CREDENTIAL_DOMAIN)
        cred.addToDocument()
        assertEquals(DocumentUpdated(doc.identifier), events.last())

        cred.increaseUsageCount()
        assertEquals(1, cred.usageCount)
        assertEquals(
            DocumentCredentialUsageUpdated(doc.identifier, cred.identifier),
            events.last()
        )
        collectJob.cancel()
    }

    @Test
    fun testCertifiedCredentialClaimsCached() = runTest {
        val harness = DocumentStoreTestHarness()
        harness.initialize()
        harness.provisionStandardDocuments()

        val mdocCred = harness.docMdl.getCertifiedCredentials().filterIsInstance<KeyBoundMdocCredential>().first()
        val mdocClaimsWithRepo1 = mdocCred.getClaims(harness.documentTypeRepository)
        val mdocClaimsWithRepo2 = mdocCred.getClaims(harness.documentTypeRepository)
        assertSame(mdocClaimsWithRepo1, mdocClaimsWithRepo2)

        val mdocClaimsWithoutRepo = mdocCred.getClaims(null)
        assertNotSame(mdocClaimsWithRepo1, mdocClaimsWithoutRepo)
        assertSame(mdocClaimsWithoutRepo, mdocCred.getClaims(null))

        val sdJwtCred = harness.docEuPid.getCertifiedCredentials().filterIsInstance<KeyBoundSdJwtVcCredential>().first()
        val sdJwtClaimsWithRepo1 = sdJwtCred.getClaims(harness.documentTypeRepository)
        val sdJwtClaimsWithRepo2 = sdJwtCred.getClaims(harness.documentTypeRepository)
        assertSame(sdJwtClaimsWithRepo1, sdJwtClaimsWithRepo2)

        val sdJwtClaimsWithoutRepo = sdJwtCred.getClaims(null)
        assertNotSame(sdJwtClaimsWithRepo1, sdJwtClaimsWithoutRepo)
        assertSame(sdJwtClaimsWithoutRepo, sdJwtCred.getClaims(null))
    }

    @Test
    fun testKeylessMdocCredentialPersistenceAndDocumentType() = runTest {
        val harness = DocumentStoreTestHarness()
        harness.initialize()

        val storage = EphemeralStorage()
        val softwareSecureArea = SoftwareSecureArea.create(storage)
        val secureAreaRepository = SecureAreaRepository.Builder().add(softwareSecureArea).build()
        val store = buildDocumentStore(storage, secureAreaRepository) {}

        val doc = store.createDocument(
            displayName = "The Last Utopian",
            typeDisplayName = "Movie Ticket",
            openID4VCIClaimDescriptions = listOf(
                OpenID4VCIClaimDescription(
                    path = buildJsonArray {
                        add(UtopiaMovieTicket.MOVIE_TICKET_NAMESPACE)
                        add("ticket_id")
                    },
                    display = listOf(OpenID4VCIClaimDisplay("Ticket Number", "en"))
                )
            )
        )
        val keylessMdoc = UtopiaMovieTicket.getDocumentType().createKeylessMdocCredentialWithSampleData(
            document = doc,
            dsKey = harness.dsKey,
            signedAt = harness.signedAt,
            validFrom = harness.validFrom,
            validUntil = harness.validUntil,
            domain = "mdoc_keyless"
        )
        assertEquals(UtopiaMovieTicket.MOVIE_TICKET_DOCTYPE, keylessMdoc.docType)
        assertEquals(null, keylessMdoc.mso.deviceKey)

        // Document.getDocumentType() synthesizes mdocDocumentType with keyBound = false
        val synthesizedDocType = doc.getDocumentType()
        assertNotNull(synthesizedDocType?.mdocDocumentType)
        assertEquals(UtopiaMovieTicket.MOVIE_TICKET_DOCTYPE, synthesizedDocType.mdocDocumentType.docType)
        assertEquals(false, synthesizedDocType.mdocDocumentType.keyBound)

        // Reopen DocumentStore on the same storage and verify persistence + claim caching
        val reopenedStore = buildDocumentStore(storage, secureAreaRepository) {}
        val reloadedDoc = reopenedStore.lookupDocument(doc.identifier)!!
        val reloadedCred = reloadedDoc.getCertifiedCredentials().single()
        assertTrue(reloadedCred is KeylessMdocCredential)
        assertEquals(UtopiaMovieTicket.MOVIE_TICKET_DOCTYPE, reloadedCred.docType)
        assertEquals(null, reloadedCred.mso.deviceKey)

        val claims1 = reloadedCred.getClaims(harness.documentTypeRepository)
        val claims2 = reloadedCred.getClaims(harness.documentTypeRepository)
        assertSame(claims1, claims2)
        assertTrue(claims1.any { it.dataElementName == "ticket_id" })
    }

    @Test
    fun testLegacyMdocCredentialTypeLoadsAsKeyBound() = runTest {
        val harness = DocumentStoreTestHarness()
        harness.initialize()

        val storage = EphemeralStorage()
        val softwareSecureArea = SoftwareSecureArea.create(storage)
        val secureAreaRepository = SecureAreaRepository.Builder().add(softwareSecureArea).build()
        val store = buildDocumentStore(storage, secureAreaRepository) {}

        val doc = store.createDocument(displayName = "Legacy mDL")
         val keyBoundCred = DrivingLicense.getDocumentType().createMdocCredentialWithSampleData(
             document = doc,
             secureArea = softwareSecureArea,
             createKeySettings = CreateKeySettings(),
             dsKey = harness.dsKey,
            signedAt = harness.signedAt,
            validFrom = harness.validFrom,
            validUntil = harness.validUntil,
            domain = "mdoc"
        )

        // Rewrite stored credentialType from "KeyBoundMdocCredential" to legacy "MdocCredential"
        val credTable = storage.getTable(Credential.credentialTableSpec)
        val storedBytes = credTable.get(partitionId = doc.identifier, key = keyBoundCred.identifier)!!
        val decodedMap = Cbor.decode(storedBytes.toByteArray()).asMap
        val legacyEncoded = Cbor.encode(
            buildCborMap {
                for ((k, v) in decodedMap) {
                    if (k.asTstr == "credentialType") {
                        put("credentialType", "MdocCredential")
                    } else {
                        put(k.asTstr, v)
                    }
                }
            }
        )
        credTable.update(
            partitionId = doc.identifier,
            key = keyBoundCred.identifier,
            data = ByteString(legacyEncoded)
        )

        val reopenedStore = buildDocumentStore(storage, secureAreaRepository) {}
        val reloadedDoc = reopenedStore.lookupDocument(doc.identifier)!!
        val reloadedCred = reloadedDoc.getCertifiedCredentials().single()
        assertTrue(reloadedCred is KeyBoundMdocCredential)
        assertEquals(DrivingLicense.MDL_DOCTYPE, reloadedCred.docType)
    }

    data class TestIssuerData(
        val validFrom: Instant,
        val validUntil: Instant,
        val identifier: Int = 0
    ) {
        fun serialize(): ByteString = ByteString(Cbor.encode(buildCborMap {
            put("from", validFrom.toDataItemDateTimeString())
            put("until", validUntil.toDataItemDateTimeString())
            put("id", identifier)
        }))

        companion object {
            fun parse(data: ByteString): TestIssuerData {
                val map = Cbor.decode(data.toByteArray())
                return TestIssuerData(
                    validFrom = map["from"].asDateTimeString,
                    validUntil = map["until"].asDateTimeString,
                    identifier = map["id"].asNumber.toInt(),
                )
            }
        }
    }

    class TestCredential: Credential {
        constructor(document: Document, asReplacementFor: String?, domain: String)
            : super(document, asReplacementFor, domain)

        constructor(document: Document) : super(document)

        override val credentialType: String
            get() = CREDENTIAL_TYPE

        override suspend fun extractValidityFromIssuerData(): Pair<Instant, Instant> {
            val parsed = TestIssuerData.parse(issuerProvidedData)
            return Pair(parsed.validFrom, parsed.validUntil)
        }

        override suspend fun getClaims(
            documentTypeRepository: DocumentTypeRepository?,
            locales: List<String>
        ): List<Claim> {
            throw NotImplementedError()
        }

        companion object {
            const val CREDENTIAL_TYPE = "keyless"
        }
    }

    class TestSecureAreaBoundCredential : SecureAreaBoundCredential {
        companion object {
            const val CREDENTIAL_TYPE = "key-bound"

            suspend fun create(
                document: Document,
                asReplacementForIdentifier: String?,
                domain: String,
                secureArea: SecureArea,
                createKeySettings: CreateKeySettings
            ): TestSecureAreaBoundCredential {
                return TestSecureAreaBoundCredential(
                    document,
                    asReplacementForIdentifier,
                    domain,
                    secureArea,
                ).apply {
                    generateKey(createKeySettings)
                }
            }
        }

        private constructor(
            document: Document,
            asReplacementForIdentifier: String?,
            domain: String,
            secureArea: SecureArea,
        ) : super(document, asReplacementForIdentifier, domain, secureArea)

        constructor(
            document: Document
        ) : super(document)

        override val credentialType: String
            get() = CREDENTIAL_TYPE

        override suspend fun getClaims(
            documentTypeRepository: DocumentTypeRepository?,
            locales: List<String>
        ): List<Claim> {
            throw NotImplementedError()
        }

        override suspend fun extractValidityFromIssuerData(): Pair<Instant, Instant> {
            val parsed = TestIssuerData.parse(issuerProvidedData)
            return Pair(parsed.validFrom, parsed.validUntil)
        }
    }

    class TestMetadata(val data: ByteString): AbstractDocumentMetadata {
        override fun serialize(): ByteString = data
    }

    companion object {
        // This isn't really used, we only use a single domain.
        private const val CREDENTIAL_DOMAIN = "domain"

        val documentTable = StorageTableSpec(
            name = "Documents",  // Intentionally named to match Document.defaultTableSpec
            supportPartitions = false,
            supportExpiration = false,
            schemaVersion = 0
        )
    }
}
