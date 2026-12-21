package org.multipaz.issuer

import kotlinx.coroutines.test.runTest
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
import org.multipaz.issuer.statuslist.StatusListHttpResult
import org.multipaz.issuer.statuslist.StatusListService
import org.multipaz.issuer.statuslist.StatusListSlot
import org.multipaz.issuer.statuslist.StatusListTokenFormat
import org.multipaz.issuer.statuslist.StatusSlotAllocationRequest
import org.multipaz.issuer.statuslist.StorageStatusListStore
import org.multipaz.mdoc.util.MdocUtil
import org.multipaz.revocation.CompressedStatusList
import org.multipaz.storage.ephemeral.EphemeralStorage
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.days
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Instant

class StatusListServiceTest {

    @Test
    fun allocationRolloverRevocationNegotiationAndCaching() = runTest {
        ensureBc()
        val clock = MutableTestClock(Instant.fromEpochSeconds(1_760_000_000L))
        val storage = EphemeralStorage(clock = clock)
        val iacaPriv = Crypto.createEcPrivateKey(EcCurve.P384)
        val iacaCert = MdocUtil.generateIacaCertificate(
            iacaKey = AsymmetricKey.anonymous(iacaPriv, Algorithm.ESP384),
            subject = X500Name.fromName("CN=Test IACA,O=Test,C=US"),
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
            subject = X500Name.fromName("CN=Test DS,O=Test,C=US"),
            serial = ASN1Integer.fromRandom(128),
            validFrom = clock.current - 1.days,
            validUntil = clock.current + 90.days,
        )
        val dsKey = AsymmetricKey.X509CertifiedExplicit(X509CertChain(listOf(dsCert, iacaCert)), dsPriv, Algorithm.ESP256)

        // listCapacity=4 => rollover occurs after 2 allocations!
        val store = StorageStatusListStore.create(storage, listCapacity = 4, clock = clock)
        val slots = store.allocateSlots(
            listOf(
                StatusSlotAllocationRequest("default", StatusListTokenFormat.CWT),
                StatusSlotAllocationRequest("default", StatusListTokenFormat.CWT),
                StatusSlotAllocationRequest("default", StatusListTokenFormat.CWT),
            )
        )
        assertEquals(3, slots.size)
        assertEquals("default-cwt-0", slots[0].listId)
        assertEquals("default-cwt-0", slots[1].listId)
        assertEquals("default-cwt-1", slots[2].listId)
        assertNotEquals(slots[0].index, slots[1].index)

        val service = StatusListService(
            baseUrl = "https://issuer.example.com",
            signer = { dsKey },
            store = store,
            clock = clock,
            ttl = 10.minutes,
        )

        // Aggregation manifest lists both chunks deterministically.
        val manifest = Json.parseToJsonElement(service.buildAggregationManifestJson("default"))
            .jsonObject["status_lists"]!!.jsonArray.map { it.jsonPrimitive.content }
        assertEquals(
            listOf(
                "https://issuer.example.com/status-list/default-cwt-0",
                "https://issuer.example.com/status-list/default-cwt-1",
            ),
            manifest,
        )

        // Default Accept returns CWT; explicit JWT returns JWT; excluding both returns 406.
        val okCwt = service.getStatusList("default-cwt-0", acceptHeader = null, ifNoneMatchHeader = null)
        assertTrue(okCwt is StatusListHttpResult.Ok)
        assertEquals("application/statuslist+cwt", okCwt.mediaType)
        val parsedCwt = CompressedStatusList.fromCwt(okCwt.bytes, trustedRootCert = iacaCert, atTime = clock.current)
        assertEquals(0, parsedCwt.decompress()[slots[0].index])

        val okJwt = service.getStatusList(
            "default-cwt-0",
            acceptHeader = "application/statuslist+jwt",
            ifNoneMatchHeader = null,
        )
        assertTrue(okJwt is StatusListHttpResult.Ok)
        assertEquals("application/statuslist+jwt", okJwt.mediaType)
        val parsedJwt = CompressedStatusList.fromJwt(
            okJwt.bytes.toByteArray().decodeToString(),
            trustedRootCert = iacaCert,
            atTime = clock.current,
        )
        assertEquals(0, parsedJwt.decompress()[slots[0].index])

        assertEquals(
            StatusListHttpResult.NotAcceptable,
            service.getStatusList("default-cwt-0", acceptHeader = "text/plain", ifNoneMatchHeader = null),
        )
        assertEquals(
            StatusListHttpResult.NotFound,
            service.getStatusList("missing-list", acceptHeader = null, ifNoneMatchHeader = null),
        )

        // Conditional If-None-Match (strong and weak) returns 304 within half TTL.
        assertTrue(
            service.getStatusList("default-cwt-0", null, "W/${okCwt.etag}") is StatusListHttpResult.NotModified
        )

        // Advancing past half TTL re-signs and rotates ETag.
        clock.advance(6.minutes)
        val refreshed = service.getStatusList("default-cwt-0", null, okCwt.etag)
        assertTrue(refreshed is StatusListHttpResult.Ok)
        assertNotEquals(okCwt.etag, refreshed.etag)

        // Revoking a slot is permanent, one-way, and idempotent.
        assertEquals(1, store.revokeSlots(listOf(slots[0])))
        assertEquals(0, store.revokeSlots(listOf(slots[0])))
        val afterRevoke = service.getStatusList("default-cwt-0", null, refreshed.etag)
        assertTrue(afterRevoke is StatusListHttpResult.Ok)
        assertNotEquals(refreshed.etag, afterRevoke.etag)
        val revokedStatus = CompressedStatusList.fromCwt(
            afterRevoke.bytes,
            trustedRootCert = iacaCert,
            atTime = clock.current,
        ).decompress()
        assertEquals(1, revokedStatus[slots[0].index])
        assertEquals(0, revokedStatus[slots[1].index])

        // Unknown list ID throws IllegalStateException.
        assertFailsWith<IllegalStateException> {
            store.revokeSlots(listOf(StatusListSlot("nonexistent-0", 0)))
        }
    }

    @Test
    fun customListKeySuffixPersistsAcrossReloadAndInvalidBatchIsAtomic() = runTest {
        val clock = MutableTestClock(Instant.fromEpochSeconds(1_760_000_000L))
        val storage = EphemeralStorage(clock = clock)
        val store1 = StorageStatusListStore.create(storage, listCapacity = 8, clock = clock)

        // Invalid second element rejects the entire batch without mutating state.
        assertFailsWith<IllegalArgumentException> {
            store1.allocateSlots(
                listOf(
                    StatusSlotAllocationRequest("p384", StatusListTokenFormat.CWT, listKeySuffix = "mdl"),
                    StatusSlotAllocationRequest("p384", StatusListTokenFormat.CWT, listKeySuffix = "bad-suffix"),
                )
            )
        }
        assertEquals(emptyList(), store1.listStatusListIdsForGroup("p384"))

        // Custom listKeySuffix preserves revocations and defaultFormat across restart.
        val allocated = store1.allocateSlots(
            listOf(
                StatusSlotAllocationRequest("p384", StatusListTokenFormat.CWT, listKeySuffix = "mdl"),
                StatusSlotAllocationRequest("p384", StatusListTokenFormat.JWT, listKeySuffix = "pid"),
            )
        )
        assertEquals("p384-mdl-0", allocated[0].listId)
        assertEquals("p384-pid-0", allocated[1].listId)
        assertEquals(1, store1.revokeSlots(listOf(allocated[0])))

        val store2 = StorageStatusListStore.create(storage, listCapacity = 8, clock = clock)
        val mdlSnap = store2.getStatusListSnapshot("p384-mdl-0")
        val pidSnap = store2.getStatusListSnapshot("p384-pid-0")
        assertEquals(StatusListTokenFormat.CWT, mdlSnap?.defaultFormat)
        assertEquals(listOf(allocated[0].index), mdlSnap?.revokedIndices)
        assertEquals(StatusListTokenFormat.JWT, pidSnap?.defaultFormat)
        assertEquals(emptyList(), pidSnap?.revokedIndices)
    }
}
