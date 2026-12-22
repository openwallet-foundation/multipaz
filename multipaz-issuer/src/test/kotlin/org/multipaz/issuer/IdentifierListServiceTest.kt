package org.multipaz.issuer

import kotlinx.coroutines.test.runTest
import kotlinx.io.bytestring.ByteString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.multipaz.asn1.ASN1Integer
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.X500Name
import org.multipaz.crypto.X509CertChain
import org.multipaz.issuer.identifierlist.IdentifierAllocationRequest
import org.multipaz.issuer.identifierlist.IdentifierListEntry
import org.multipaz.issuer.identifierlist.IdentifierListHttpResult
import org.multipaz.issuer.identifierlist.IdentifierListService
import org.multipaz.issuer.identifierlist.StorageIdentifierListStore
import org.multipaz.issuer.statuslist.StatusListService
import org.multipaz.issuer.statuslist.StatusListTokenFormat
import org.multipaz.issuer.statuslist.StatusSlotAllocationRequest
import org.multipaz.issuer.statuslist.StorageStatusListStore
import org.multipaz.mdoc.util.MdocUtil
import org.multipaz.revocation.IdentifierList
import org.multipaz.storage.ephemeral.EphemeralStorage
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.days
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Instant

class IdentifierListServiceTest {

    @Test
    fun allocationRolloverRevocationNegotiationCachingAndUnifiedAggregation() = runTest {
        ensureBc()
        val clock = MutableTestClock(Instant.fromEpochSeconds(1_760_000_000L))
        val storage = EphemeralStorage(clock = clock)
        val iacaPriv = Crypto.createEcPrivateKey(EcCurve.P384)
        val iacaCert = MdocUtil.generateIacaCertificate(
            iacaKey = AsymmetricKey.anonymous(iacaPriv, Algorithm.ESP384),
            subject = X500Name.fromName("CN=Test ID IACA,O=Test,C=US"),
            serial = ASN1Integer.fromRandom(128),
            validFrom = clock.current - 1.days,
            validUntil = clock.current + 365.days,
            issuerAltNameUrl = "https://issuer.example.com",
        )
        val iacaKey = AsymmetricKey.X509CertifiedExplicit(X509CertChain(listOf(iacaCert)), iacaPriv, Algorithm.ESP384)
        val dsPriv = Crypto.createEcPrivateKey(EcCurve.P256)
        val dsCert = MdocUtil.generateDsCertificate(
            iacaKey = iacaKey,
            dsKey = dsPriv.publicKey,
            subject = X500Name.fromName("CN=Test ID DS,O=Test,C=US"),
            serial = ASN1Integer.fromRandom(128),
            validFrom = clock.current - 1.days,
            validUntil = clock.current + 90.days,
        )
        val dsKey = AsymmetricKey.X509CertifiedExplicit(X509CertChain(listOf(dsCert, iacaCert)), dsPriv, Algorithm.ESP256)

        // listCapacity=2 => rollover occurs on the third allocation.
        val store = StorageIdentifierListStore.create(storage, listCapacity = 2, clock = clock)
        val entries = store.allocateIdentifiers(
            listOf(
                IdentifierAllocationRequest("default"),
                IdentifierAllocationRequest("default"),
                IdentifierAllocationRequest("default"),
            )
        )
        assertEquals(3, entries.size)
        assertEquals("default-mdoc-0", entries[0].listId)
        assertEquals("default-mdoc-0", entries[1].listId)
        assertEquals("default-mdoc-1", entries[2].listId)
        assertEquals(StorageIdentifierListStore.DEFAULT_IDENTIFIER_BYTES, entries[0].identifier.size)
        assertNotEquals(entries[0].identifier, entries[1].identifier)
        assertEquals(3, entries.map { it.identifier }.toSet().size)

        val statusStore = StorageStatusListStore.create(storage, listCapacity = 4, clock = clock)
        statusStore.allocateSlots(listOf(StatusSlotAllocationRequest("default", StatusListTokenFormat.CWT)))

        val service = IdentifierListService(
            baseUrl = "https://issuer.example.com",
            signer = { dsKey },
            store = store,
            clock = clock,
            ttl = 10.minutes,
            aggregationUriProvider = { groupKey -> "https://issuer.example.com/status-list/aggregation/$groupKey" },
        )
        val statusService = StatusListService(
            baseUrl = "https://issuer.example.com",
            signer = { dsKey },
            store = statusStore,
            clock = clock,
            ttl = 10.minutes,
            extraListUrisProvider = { groupKey -> service.listIdentifierListUrisForGroup(groupKey) },
        )

        // Standalone IdentifierList aggregation manifest.
        val idManifest = Json.parseToJsonElement(service.buildAggregationManifestJson("default"))
            .jsonObject["status_lists"]!!.jsonArray.map { it.jsonPrimitive.content }
        assertEquals(
            listOf(
                "https://issuer.example.com/identifier-list/default-mdoc-0",
                "https://issuer.example.com/identifier-list/default-mdoc-1",
            ),
            idManifest,
        )

        // Unified StatusListService aggregation manifest includes both status-list and identifier-list URIs.
        val unifiedManifest = Json.parseToJsonElement(statusService.buildAggregationManifestJson("default"))
            .jsonObject["status_lists"]!!.jsonArray.map { it.jsonPrimitive.content }
        assertEquals(
            listOf(
                "https://issuer.example.com/status-list/default-cwt-0",
                "https://issuer.example.com/identifier-list/default-mdoc-0",
                "https://issuer.example.com/identifier-list/default-mdoc-1",
            ),
            unifiedManifest,
        )

        // Accept negotiation.
        for (accepted in listOf(null, "application/identifierlist+cwt", "application/*", "*/*")) {
            val res = service.getIdentifierList("default-mdoc-0", acceptHeader = accepted, ifNoneMatchHeader = null)
            assertTrue(res is IdentifierListHttpResult.Ok, "Expected Ok for Accept=$accepted, got $res")
            assertEquals("application/identifierlist+cwt", res.mediaType)
        }
        for (rejected in listOf("application/identifierlist+cwt;q=0", "text/plain", "application/statuslist+jwt")) {
            assertEquals(
                IdentifierListHttpResult.NotAcceptable,
                service.getIdentifierList("default-mdoc-0", acceptHeader = rejected, ifNoneMatchHeader = null),
                "Expected NotAcceptable for Accept=$rejected",
            )
        }
        assertEquals(
            IdentifierListHttpResult.NotFound,
            service.getIdentifierList("missing-list", acceptHeader = null, ifNoneMatchHeader = null),
        )

        val okCwt = service.getIdentifierList("default-mdoc-0", acceptHeader = null, ifNoneMatchHeader = null)
        assertTrue(okCwt is IdentifierListHttpResult.Ok)
        val parsed = IdentifierList.fromCwt(okCwt.bytes, trustedRootCert = iacaCert, atTime = clock.current)
        assertFalse(parsed.contains(entries[0].identifier))
        assertEquals(
            "https://issuer.example.com/status-list/aggregation/default",
            parsed.aggregationUri,
        )

        // Conditional If-None-Match (strong and weak) returns 304 within half TTL.
        assertTrue(
            service.getIdentifierList("default-mdoc-0", null, okCwt.etag) is IdentifierListHttpResult.NotModified
        )
        assertTrue(
            service.getIdentifierList("default-mdoc-0", null, "W/${okCwt.etag}") is IdentifierListHttpResult.NotModified
        )

        // Advancing past half TTL re-signs and rotates ETag.
        clock.advance(6.minutes)
        val refreshed = service.getIdentifierList("default-mdoc-0", null, okCwt.etag)
        assertTrue(refreshed is IdentifierListHttpResult.Ok)
        assertNotEquals(okCwt.etag, refreshed.etag)

        // Revoking an identifier is permanent, one-way, and idempotent.
        assertEquals(1, store.revokeIdentifiers(listOf(entries[0])))
        assertEquals(0, store.revokeIdentifiers(listOf(entries[0])))
        val afterRevoke = service.getIdentifierList("default-mdoc-0", null, refreshed.etag)
        assertTrue(afterRevoke is IdentifierListHttpResult.Ok)
        assertNotEquals(refreshed.etag, afterRevoke.etag)
        val revokedList = IdentifierList.fromCwt(afterRevoke.bytes, trustedRootCert = iacaCert, atTime = clock.current)
        assertTrue(revokedList.contains(entries[0].identifier))
        assertFalse(revokedList.contains(entries[1].identifier))

        // Unknown list ID throws IllegalStateException.
        assertFailsWith<IllegalStateException> {
            store.revokeIdentifiers(listOf(IdentifierListEntry("nonexistent-0", ByteString(1, 2, 3, 4, 5, 6, 7, 8))))
        }
    }

    @Test
    fun persistenceAcrossReloadAndInvalidBatchIsAtomic() = runTest {
        val clock = MutableTestClock(Instant.fromEpochSeconds(1_760_000_000L))
        val storage = EphemeralStorage(clock = clock)
        val store1 = StorageIdentifierListStore.create(storage, listCapacity = 8, clock = clock)

        // Invalid second element rejects the entire batch without mutating state.
        assertFailsWith<IllegalArgumentException> {
            store1.allocateIdentifiers(
                listOf(
                    IdentifierAllocationRequest("p384", listKeySuffix = "mdoc"),
                    IdentifierAllocationRequest("p384", listKeySuffix = "bad-suffix"),
                )
            )
        }
        assertEquals(emptyList(), store1.listIdentifierListIdsForGroup("p384"))

        // Allocations and revocations persist across reload.
        val allocated = store1.allocateIdentifiers(
            listOf(
                IdentifierAllocationRequest("p384", listKeySuffix = "mdoc"),
                IdentifierAllocationRequest("p384", listKeySuffix = "custom"),
            )
        )
        assertEquals("p384-mdoc-0", allocated[0].listId)
        assertEquals("p384-custom-0", allocated[1].listId)
        assertEquals(1, store1.revokeIdentifiers(listOf(allocated[0])))

        val store2 = StorageIdentifierListStore.create(storage, listCapacity = 8, clock = clock)
        val mdocSnap = store2.getIdentifierListSnapshot("p384-mdoc-0")
        val customSnap = store2.getIdentifierListSnapshot("p384-custom-0")
        assertEquals(listOf(allocated[0].identifier), mdocSnap?.revokedIdentifiers)
        assertEquals(emptyList(), customSnap?.revokedIdentifiers)
    }
}
