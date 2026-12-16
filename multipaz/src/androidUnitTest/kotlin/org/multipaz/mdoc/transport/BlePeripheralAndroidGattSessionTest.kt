package org.multipaz.mdoc.transport

import android.bluetooth.BluetoothGatt
import android.bluetooth.BluetoothProfile
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.async
import kotlinx.coroutines.test.runTest
import kotlinx.io.bytestring.ByteString
import org.multipaz.util.UUID
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class BlePeripheralAndroidGattSessionTest {

    private data class FakePeer(val address: String)

    private data class ResponseRecord(
        val peer: FakePeer,
        val requestId: Int,
        val status: Int,
        val value: ByteString?,
    )

    private class Harness(
        val stateUuid: UUID = UUID.fromString("00000001-a123-48ce-896b-4c76973373e6"),
        val c2sUuid: UUID = UUID.fromString("00000002-a123-48ce-896b-4c76973373e6"),
        val s2cUuid: UUID = UUID.fromString("00000003-a123-48ce-896b-4c76973373e6"),
        val identUuid: UUID = UUID.fromString("00000008-a123-48ce-896b-4c76973373e6"),
    ) {
        val responses = mutableListOf<ResponseRecord>()
        val mtuEvents = mutableListOf<Int>()
        val readRequests = mutableListOf<Pair<Int, UUID>>()
        val writeRequests = mutableListOf<Pair<UUID, ByteArray>>()
        val notificationSentErrors = mutableListOf<Throwable?>()
        var disconnectCount = 0
        val closeCoordinatorMtus = mutableListOf<String>()
        val closeCoordinatorActivities = mutableListOf<String>()
        val closeCoordinatorDisconnects = mutableListOf<String>()

        val session = AndroidBlePeripheralGattSession<FakePeer>(
            addressOf = { it.address },
            sendResponse = { peer, requestId, status, value ->
                responses.add(ResponseRecord(peer, requestId, status, value?.let { ByteString(it) }))
            },
            onMtuChangedCallback = { mtu -> mtuEvents.add(mtu) },
            onCharacteristicReadRequestCallback = { requestId, uuid ->
                readRequests.add(requestId to uuid)
            },
            onCharacteristicWriteRequestCallback = { uuid, value ->
                writeRequests.add(uuid to value)
            },
            onNotificationSentCallback = { error ->
                notificationSentErrors.add(error)
            },
            onCentralDisconnectedCallback = {
                disconnectCount += 1
            },
            onPeerMtuForCloseCoordinator = { closeCoordinatorMtus.add(it) },
            onPeerActivityForCloseCoordinator = { closeCoordinatorActivities.add(it) },
            onPeerDisconnectedForCloseCoordinator = { closeCoordinatorDisconnects.add(it) },
        ).apply {
            reset(stateCharacteristicUuid = stateUuid)
        }
    }

    @Test
    fun alreadyConnectedPeerDoesNotHijackReaderSession() {
        val harness = Harness()
        val smartwatch = FakePeer("AA:BB:CC:DD:EE:01")
        val reader = FakePeer("F7:31:41:60:19:BD")

        // Exact Issue #2315 logcat sequence:
        // 1. Pre-connected smartwatch is reported by Android when GattServer opens.
        harness.session.onConnectionStateChange(
            smartwatch,
            BluetoothGatt.GATT_SUCCESS,
            BluetoothProfile.STATE_CONNECTED
        )
        assertNull(harness.session.connectedPeer)

        // 2. Mdoc reader connects and negotiates MTU 517.
        harness.session.onConnectionStateChange(
            reader,
            BluetoothGatt.GATT_SUCCESS,
            BluetoothProfile.STATE_CONNECTED
        )
        harness.session.onMtuChanged(reader, 517)
        assertNull(harness.session.connectedPeer)
        assertTrue(harness.mtuEvents.isEmpty())

        // 3. Reader writes CCC descriptors on State and Server2Client.
        harness.session.onDescriptorWriteRequest(reader, requestId = 1, responseNeeded = true)
        harness.session.onDescriptorWriteRequest(reader, requestId = 2, responseNeeded = true)
        assertNull(harness.session.connectedPeer)
        assertEquals(2, harness.responses.size)
        assertTrue(harness.responses.all { it.peer == reader && it.status == BluetoothGatt.GATT_SUCCESS })

        // 4. Reader writes Start (0x01) on State characteristic -> binds reader and replays cached MTU 517.
        harness.session.onCharacteristicWriteRequest(
            peer = reader,
            requestId = 3,
            characteristicUuid = harness.stateUuid,
            responseNeeded = false,
            value = byteArrayOf(0x01)
        )
        assertEquals(reader, harness.session.connectedPeer)
        assertEquals(listOf(517), harness.mtuEvents)
        assertEquals(1, harness.writeRequests.size)
        assertEquals(harness.stateUuid, harness.writeRequests[0].first)
        assertContentEquals(byteArrayOf(0x01), harness.writeRequests[0].second)

        // 5. Reader writes request chunks on Client2Server.
        val requestChunk = byteArrayOf(0x00, 0x01, 0x02)
        harness.session.onCharacteristicWriteRequest(
            peer = reader,
            requestId = 4,
            characteristicUuid = harness.c2sUuid,
            responseNeeded = false,
            value = requestChunk
        )
        assertEquals(2, harness.writeRequests.size)
        assertEquals(harness.c2sUuid, harness.writeRequests[1].first)
        assertContentEquals(requestChunk, harness.writeRequests[1].second)

        // 6. Unrelated onNotificationSent for smartwatch is ignored; reader's onNotificationSent succeeds.
        harness.session.onNotificationSent(smartwatch, BluetoothGatt.GATT_SUCCESS)
        assertTrue(harness.notificationSentErrors.isEmpty())
        harness.session.onNotificationSent(reader, BluetoothGatt.GATT_SUCCESS)
        assertEquals(listOf<Throwable?>(null), harness.notificationSentErrors)
    }

    @Test
    fun unrelatedPeerMtuAndDisconnectDoNotInterfereWithReader() {
        val harness = Harness()
        val earbuds = FakePeer("AA:BB:CC:DD:EE:02")
        val reader = FakePeer("F7:31:41:60:19:BD")

        harness.session.onConnectionStateChange(
            earbuds,
            BluetoothGatt.GATT_SUCCESS,
            BluetoothProfile.STATE_CONNECTED
        )
        harness.session.onMtuChanged(earbuds, 128)
        assertTrue(harness.mtuEvents.isEmpty())

        harness.session.onConnectionStateChange(
            reader,
            BluetoothGatt.GATT_SUCCESS,
            BluetoothProfile.STATE_CONNECTED
        )
        harness.session.onMtuChanged(reader, 517)
        harness.session.onCharacteristicWriteRequest(
            peer = reader,
            requestId = 1,
            characteristicUuid = harness.stateUuid,
            responseNeeded = false,
            value = byteArrayOf(0x01)
        )
        assertEquals(reader, harness.session.connectedPeer)
        assertEquals(listOf(517), harness.mtuEvents)

        // Unrelated peer changing MTU and disconnecting mid-session must not alter reader MTU or disconnect it.
        harness.session.onMtuChanged(earbuds, 64)
        harness.session.onConnectionStateChange(
            earbuds,
            BluetoothGatt.GATT_SUCCESS,
            BluetoothProfile.STATE_DISCONNECTED
        )
        assertEquals(listOf(517), harness.mtuEvents)
        assertEquals(0, harness.disconnectCount)
        assertEquals(reader, harness.session.connectedPeer)

        // Live MTU update and disconnect from the bound reader are forwarded.
        harness.session.onMtuChanged(reader, 512)
        assertEquals(listOf(517, 512), harness.mtuEvents)

        harness.session.onConnectionStateChange(
            reader,
            BluetoothGatt.GATT_SUCCESS,
            BluetoothProfile.STATE_DISCONNECTED
        )
        assertNull(harness.session.connectedPeer)
        assertEquals(1, harness.disconnectCount)
    }

    @Test
    fun preBindReadAndDescriptorWritesDoNotHijackSession() {
        val peerA = FakePeer("11:11:11:11:11:11")
        val peerB = FakePeer("22:22:22:22:22:22")

        // Case 1: Peer A negotiates MTU 247, reads Ident, writes CCCD, stays idle;
        // Peer B reads Ident, writes CCCD, and starts session WITHOUT negotiating MTU.
        val harnessNoMtu = Harness()
        harnessNoMtu.session.onMtuChanged(peerA, 247)
        harnessNoMtu.session.onCharacteristicReadRequest(
            peer = peerA,
            requestId = 10,
            characteristicUuid = harnessNoMtu.identUuid
        )
        harnessNoMtu.session.sendReadResponse(requestId = 10, statusSuccess = true, value = byteArrayOf(0xAA.toByte()))
        harnessNoMtu.session.onDescriptorWriteRequest(peerA, requestId = 11, responseNeeded = true)
        assertNull(harnessNoMtu.session.connectedPeer)
        assertEquals(peerA, harnessNoMtu.responses[0].peer)
        assertEquals(BluetoothGatt.GATT_SUCCESS, harnessNoMtu.responses[0].status)
        assertEquals(ByteString(0xAA.toByte()), harnessNoMtu.responses[0].value)

        harnessNoMtu.session.onCharacteristicReadRequest(
            peer = peerB,
            requestId = 12,
            characteristicUuid = harnessNoMtu.identUuid
        )
        harnessNoMtu.session.sendReadResponse(requestId = 12, statusSuccess = true, value = byteArrayOf(0xBB.toByte()))
        harnessNoMtu.session.onDescriptorWriteRequest(peerB, requestId = 13, responseNeeded = true)
        harnessNoMtu.session.onCharacteristicWriteRequest(
            peer = peerB,
            requestId = 14,
            characteristicUuid = harnessNoMtu.stateUuid,
            responseNeeded = false,
            value = byteArrayOf(0x01)
        )

        assertEquals(peerB, harnessNoMtu.session.connectedPeer)
        // Peer A's MTU (247) must never leak into Peer B's session.
        assertTrue(harnessNoMtu.mtuEvents.isEmpty())
        assertEquals(peerB, harnessNoMtu.responses[2].peer)
        assertEquals(ByteString(0xBB.toByte()), harnessNoMtu.responses[2].value)

        // Case 2: Peer A negotiates MTU 247 and reads Ident; Peer B negotiates MTU 517 and binds.
        val harnessWithMtu = Harness()
        harnessWithMtu.session.onMtuChanged(peerA, 247)
        harnessWithMtu.session.onCharacteristicReadRequest(
            peer = peerA,
            requestId = 20,
            characteristicUuid = harnessWithMtu.identUuid
        )
        harnessWithMtu.session.sendReadResponse(
            requestId = 20,
            statusSuccess = true,
            value = byteArrayOf(0xAA.toByte())
        )
        harnessWithMtu.session.onDescriptorWriteRequest(peerA, requestId = 21, responseNeeded = true)

        harnessWithMtu.session.onMtuChanged(peerB, 517)
        harnessWithMtu.session.onCharacteristicReadRequest(
            peer = peerB,
            requestId = 22,
            characteristicUuid = harnessWithMtu.identUuid
        )
        harnessWithMtu.session.sendReadResponse(
            requestId = 22,
            statusSuccess = true,
            value = byteArrayOf(0xBB.toByte())
        )
        harnessWithMtu.session.onDescriptorWriteRequest(peerB, requestId = 23, responseNeeded = true)
        harnessWithMtu.session.onCharacteristicWriteRequest(
            peer = peerB,
            requestId = 24,
            characteristicUuid = harnessWithMtu.stateUuid,
            responseNeeded = false,
            value = byteArrayOf(0x01)
        )

        assertEquals(peerB, harnessWithMtu.session.connectedPeer)
        assertEquals(listOf(517), harnessWithMtu.mtuEvents)
    }

    @Test
    fun midHandshakeDisconnectClearsCachedMtuAndPendingReads() {
        val harness = Harness()
        val reader = FakePeer("F7:31:41:60:19:BD")

        harness.session.onMtuChanged(reader, 517)
        harness.session.onCharacteristicReadRequest(reader, requestId = 20, characteristicUuid = harness.identUuid)
        harness.session.onConnectionStateChange(
            reader,
            BluetoothGatt.GATT_SUCCESS,
            BluetoothProfile.STATE_DISCONNECTED
        )

        // Stale read response after disconnect must be dropped rather than sent.
        harness.session.sendReadResponse(requestId = 20, statusSuccess = true, value = byteArrayOf(0x01, 0x02))
        assertTrue(harness.responses.isEmpty())

        // Reconnect without MTU negotiation: stale 517 MTU must not be delivered on bind.
        harness.session.onConnectionStateChange(
            reader,
            BluetoothGatt.GATT_SUCCESS,
            BluetoothProfile.STATE_CONNECTED
        )
        harness.session.onCharacteristicWriteRequest(
            peer = reader,
            requestId = 21,
            characteristicUuid = harness.stateUuid,
            responseNeeded = false,
            value = byteArrayOf(0x01)
        )
        assertEquals(reader, harness.session.connectedPeer)
        assertTrue(harness.mtuEvents.isEmpty())
    }

    @Test
    fun preBindNonStartWritesAreRejected() {
        val harness = Harness()
        val strayPeer = FakePeer("AA:BB:CC:DD:EE:03")

        // State=0x02 (End), malformed State payload, and Client2Server writes before Start=0x01.
        harness.session.onCharacteristicWriteRequest(
            peer = strayPeer,
            requestId = 30,
            characteristicUuid = harness.stateUuid,
            responseNeeded = true,
            value = byteArrayOf(0x02)
        )
        harness.session.onCharacteristicWriteRequest(
            peer = strayPeer,
            requestId = 31,
            characteristicUuid = harness.stateUuid,
            responseNeeded = true,
            value = byteArrayOf(0x7F)
        )
        harness.session.onCharacteristicWriteRequest(
            peer = strayPeer,
            requestId = 32,
            characteristicUuid = harness.c2sUuid,
            responseNeeded = true,
            value = byteArrayOf(0x00, 0x01)
        )

        assertNull(harness.session.connectedPeer)
        assertTrue(harness.writeRequests.isEmpty())
        assertEquals(3, harness.responses.size)
        assertTrue(harness.responses.all { it.peer == strayPeer && it.status == BluetoothGatt.GATT_FAILURE })
    }

    @Test
    fun postBindWritesReadsDescriptorsNotificationsAndL2capFromOtherPeerAreRejected() {
        val harness = Harness()
        val peerA = FakePeer("11:11:11:11:11:11")
        val peerB = FakePeer("22:22:22:22:22:22")

        harness.session.onCharacteristicWriteRequest(
            peer = peerA,
            requestId = 1,
            characteristicUuid = harness.stateUuid,
            responseNeeded = true,
            value = byteArrayOf(0x01)
        )
        assertEquals(peerA, harness.session.connectedPeer)
        assertEquals(BluetoothGatt.GATT_SUCCESS, harness.responses.last().status)

        // All GATT operations and L2CAP binding from Peer B must be rejected without disturbing Peer A.
        harness.session.onCharacteristicWriteRequest(
            peer = peerB,
            requestId = 2,
            characteristicUuid = harness.stateUuid,
            responseNeeded = true,
            value = byteArrayOf(0x01)
        )
        harness.session.onCharacteristicWriteRequest(
            peer = peerB,
            requestId = 3,
            characteristicUuid = harness.stateUuid,
            responseNeeded = true,
            value = byteArrayOf(0x02)
        )
        harness.session.onCharacteristicWriteRequest(
            peer = peerB,
            requestId = 4,
            characteristicUuid = harness.c2sUuid,
            responseNeeded = true,
            value = byteArrayOf(0x00, 0x42)
        )
        harness.session.onCharacteristicReadRequest(peerB, requestId = 5, characteristicUuid = harness.identUuid)
        harness.session.sendReadResponse(requestId = 5, statusSuccess = true, value = byteArrayOf(0x01))
        harness.session.onDescriptorWriteRequest(peerB, requestId = 6, responseNeeded = true)
        harness.session.onNotificationSent(peerB, BluetoothGatt.GATT_SUCCESS)
        assertFalse(harness.session.bindL2capPeer(peerB))

        assertEquals(peerA, harness.session.connectedPeer)
        assertEquals(1, harness.writeRequests.size)
        assertTrue(harness.readRequests.isEmpty())
        assertTrue(harness.notificationSentErrors.isEmpty())
        // 5 rejected requests from Peer B (requests 2..6) all received GATT_FAILURE.
        val peerBResponses = harness.responses.drop(1)
        assertEquals(5, peerBResponses.size)
        assertTrue(peerBResponses.all { it.peer == peerB && it.status == BluetoothGatt.GATT_FAILURE })
    }

    @Test
    fun l2capBindBlocksSubsequentGattAndDuplicateL2cap() {
        val harness = Harness()
        val peerA = FakePeer("11:11:11:11:11:11")
        val peerB = FakePeer("22:22:22:22:22:22")

        assertTrue(harness.session.bindL2capPeer(peerA))
        assertEquals(peerA, harness.session.connectedPeer)
        assertFalse(harness.session.bindL2capPeer(peerB))

        // GATT activity from both Peer A and Peer B is rejected after L2CAP binding.
        harness.session.onCharacteristicReadRequest(peerA, requestId = 1, characteristicUuid = harness.identUuid)
        harness.session.onDescriptorWriteRequest(peerB, requestId = 2, responseNeeded = true)
        harness.session.onCharacteristicWriteRequest(
            peer = peerA,
            requestId = 3,
            characteristicUuid = harness.stateUuid,
            responseNeeded = true,
            value = byteArrayOf(0x01)
        )
        harness.session.onNotificationSent(peerA, BluetoothGatt.GATT_SUCCESS)
        assertTrue(harness.readRequests.isEmpty())
        assertTrue(harness.writeRequests.isEmpty())
        assertTrue(harness.notificationSentErrors.isEmpty())
        assertEquals(3, harness.responses.size)
        assertTrue(harness.responses.all { it.status == BluetoothGatt.GATT_FAILURE })

        // Unrelated Peer B disconnect is ignored; Peer A disconnect triggers onCentralDisconnected.
        harness.session.onConnectionStateChange(
            peerB,
            BluetoothGatt.GATT_SUCCESS,
            BluetoothProfile.STATE_DISCONNECTED
        )
        assertEquals(0, harness.disconnectCount)

        harness.session.onConnectionStateChange(
            peerA,
            BluetoothGatt.GATT_SUCCESS,
            BluetoothProfile.STATE_DISCONNECTED
        )
        assertEquals(1, harness.disconnectCount)
        assertNull(harness.session.connectedPeer)
    }

    @Test
    fun secondPeerCannotRebindAfterBoundPeerDisconnects() {
        val peerA = FakePeer("11:11:11:11:11:11")
        val peerB = FakePeer("22:22:22:22:22:22")

        // Case 1: GATT-bound Peer A disconnects; neither Peer B nor reconnecting Peer A can bind
        // until reset() explicitly starts a new server session.
        val gattHarness = Harness()
        gattHarness.session.onCharacteristicWriteRequest(
            peer = peerA,
            requestId = 1,
            characteristicUuid = gattHarness.stateUuid,
            responseNeeded = true,
            value = byteArrayOf(0x01)
        )
        assertEquals(peerA, gattHarness.session.connectedPeer)
        assertEquals(1, gattHarness.writeRequests.size)

        gattHarness.session.onConnectionStateChange(
            peerA,
            BluetoothGatt.GATT_SUCCESS,
            BluetoothProfile.STATE_DISCONNECTED
        )
        assertEquals(1, gattHarness.disconnectCount)
        assertNull(gattHarness.session.connectedPeer)

        gattHarness.responses.clear()
        gattHarness.session.onCharacteristicWriteRequest(
            peer = peerB,
            requestId = 2,
            characteristicUuid = gattHarness.stateUuid,
            responseNeeded = true,
            value = byteArrayOf(0x01)
        )
        gattHarness.session.onCharacteristicWriteRequest(
            peer = peerB,
            requestId = 3,
            characteristicUuid = gattHarness.c2sUuid,
            responseNeeded = true,
            value = byteArrayOf(0x00, 0x01)
        )
        gattHarness.session.onCharacteristicWriteRequest(
            peer = peerA,
            requestId = 4,
            characteristicUuid = gattHarness.stateUuid,
            responseNeeded = true,
            value = byteArrayOf(0x01)
        )
        gattHarness.session.onCharacteristicReadRequest(
            peer = peerB,
            requestId = 5,
            characteristicUuid = gattHarness.identUuid
        )
        gattHarness.session.onDescriptorWriteRequest(peerB, requestId = 6, responseNeeded = true)
        gattHarness.session.onNotificationSent(peerB, BluetoothGatt.GATT_SUCCESS)
        assertFalse(gattHarness.session.bindL2capPeer(peerB))

        assertNull(gattHarness.session.connectedPeer)
        assertEquals(1, gattHarness.writeRequests.size)
        assertTrue(gattHarness.readRequests.isEmpty())
        assertTrue(gattHarness.notificationSentErrors.isEmpty())
        assertEquals(5, gattHarness.responses.size)
        assertTrue(gattHarness.responses.all { it.status == BluetoothGatt.GATT_FAILURE })

        // Resetting clears sessionEnded so a fresh session can bind Peer B.
        gattHarness.session.reset(stateCharacteristicUuid = gattHarness.stateUuid)
        gattHarness.session.onCharacteristicWriteRequest(
            peer = peerB,
            requestId = 7,
            characteristicUuid = gattHarness.stateUuid,
            responseNeeded = true,
            value = byteArrayOf(0x01)
        )
        assertEquals(peerB, gattHarness.session.connectedPeer)
        assertEquals(2, gattHarness.writeRequests.size)

        // Case 2: L2CAP-bound Peer A disconnects -> sessionEnded blocks subsequent GATT and L2CAP binds.
        val l2capHarness = Harness()
        assertTrue(l2capHarness.session.bindL2capPeer(peerA))
        l2capHarness.session.onConnectionStateChange(
            peerA,
            BluetoothGatt.GATT_SUCCESS,
            BluetoothProfile.STATE_DISCONNECTED
        )
        assertEquals(1, l2capHarness.disconnectCount)
        l2capHarness.session.onCharacteristicWriteRequest(
            peer = peerB,
            requestId = 1,
            characteristicUuid = l2capHarness.stateUuid,
            responseNeeded = true,
            value = byteArrayOf(0x01)
        )
        assertFalse(l2capHarness.session.bindL2capPeer(peerB))
        assertNull(l2capHarness.session.connectedPeer)
        assertTrue(l2capHarness.writeRequests.isEmpty())
        assertEquals(1, l2capHarness.responses.size)
        assertEquals(BluetoothGatt.GATT_FAILURE, l2capHarness.responses[0].status)
    }

    @Test
    fun endToEndWithBlePeripheralManagerImplRoutesNotificationsToReaderWithNegotiatedMtu() = runTest {
        val smartwatch = FakePeer("AA:BB:CC:DD:EE:01")
        val reader = FakePeer("F7:31:41:60:19:BD")
        val serviceUuid = UUID.fromString("c3b5ef9d-1f79-e679-1581-ba1ec4a476aa")
        val stateUuid = UUID.fromString("00000001-a123-48ce-896b-4c76973373e6")
        val c2sUuid = UUID.fromString("00000002-a123-48ce-896b-4c76973373e6")
        val s2cUuid = UUID.fromString("00000003-a123-48ce-896b-4c76973373e6")

        val sentNotifications = mutableListOf<Triple<FakePeer, UUID, ByteArray>>()
        lateinit var halCallback: BlePeripheralHal.Callback
        lateinit var gattSession: AndroidBlePeripheralGattSession<FakePeer>

        val hal = object : BlePeripheralHal {
            override fun setCallback(callback: BlePeripheralHal.Callback) {
                halCallback = callback
                gattSession = AndroidBlePeripheralGattSession(
                    addressOf = { it.address },
                    sendResponse = { _, _, _, _ -> },
                    onMtuChangedCallback = { mtu -> halCallback.onMtuChanged(mtu) },
                    onCharacteristicReadRequestCallback = { requestId, uuid ->
                        halCallback.onCharacteristicReadRequest(requestId, uuid)
                    },
                    onCharacteristicWriteRequestCallback = { uuid, value ->
                        halCallback.onCharacteristicWriteRequest(
                            uuid = uuid,
                            value = value,
                            maxWriteSizeForCentral = null
                        )
                    },
                    onNotificationSentCallback = { error ->
                        halCallback.onNotificationSent(UUID(0UL, 0UL), error)
                    },
                    onCentralDisconnectedCallback = {
                        halCallback.onCentralDisconnected()
                    },
                )
            }

            override fun waitForPowerOn() {
                halCallback.onPowerOn(null)
            }

            override fun publishL2capChannel() {
                halCallback.onL2capPublished(null, null)
            }

            override fun closeL2capServer() {}

            override fun setupGattServerAndAddService(
                serviceUuid: UUID,
                stateCharacteristicUuid: UUID,
                client2ServerCharacteristicUuid: UUID,
                server2ClientCharacteristicUuid: UUID,
                identCharacteristicUuid: UUID?,
                l2capCharacteristicUuid: UUID?,
                encodedL2capPsm: ByteArray?
            ) {
                gattSession.reset(stateCharacteristicUuid = stateCharacteristicUuid)
                halCallback.onServiceAdded(null)
            }

            override fun startAdvertising(serviceUuid: UUID) {
                halCallback.onAdvertisingStarted(null)
            }

            override fun stopAdvertising() {}

            override fun sendReadResponse(requestId: Int, statusSuccess: Boolean, value: ByteArray) {
                gattSession.sendReadResponse(requestId, statusSuccess, value)
            }

            override fun notifyCharacteristicChanged(uuid: UUID, value: ByteArray) {
                val peer = checkNotNull(gattSession.connectedPeer) { "connectedPeer is null" }
                sentNotifications.add(Triple(peer, uuid, value.copyOf()))
                gattSession.onNotificationSent(peer, BluetoothGatt.GATT_SUCCESS)
            }

            override fun close() {
                gattSession.reset(null)
            }
        }

        val manager = BlePeripheralManagerImpl(hal = hal)
        var managerError: Throwable? = null
        manager.setCallbacks(onError = { managerError = it }, onClosed = {})
        manager.setUuids(
            stateCharacteristicUuid = stateUuid,
            client2ServerCharacteristicUuid = c2sUuid,
            server2ClientCharacteristicUuid = s2cUuid,
            identCharacteristicUuid = null,
            l2capCharacteristicUuid = null,
            startL2capServer = false,
        )
        manager.waitForPowerOn()
        manager.advertiseService(serviceUuid)
        manager.setESenderKeyBytes(ByteString(ByteArray(16) { it.toByte() }))

        val waitJob = async(start = CoroutineStart.UNDISPATCHED) {
            manager.waitForStateCharacteristicWriteOrL2CAPClient()
        }

        // Unrelated smartwatch reports STATE_CONNECTED first, then reader connects, negotiates MTU 517,
        // writes CCCDs, writes Start (0x01), and sends request.
        gattSession.onConnectionStateChange(smartwatch, BluetoothGatt.GATT_SUCCESS, BluetoothProfile.STATE_CONNECTED)
        gattSession.onConnectionStateChange(reader, BluetoothGatt.GATT_SUCCESS, BluetoothProfile.STATE_CONNECTED)
        gattSession.onMtuChanged(reader, 517)
        gattSession.onDescriptorWriteRequest(reader, requestId = 1, responseNeeded = true)
        gattSession.onDescriptorWriteRequest(reader, requestId = 2, responseNeeded = true)
        gattSession.onCharacteristicWriteRequest(reader, 3, stateUuid, false, byteArrayOf(0x01))
        waitJob.await()

        val requestPayload = ByteArray(128) { (it + 1).toByte() }
        gattSession.onCharacteristicWriteRequest(reader, 4, c2sUuid, false, byteArrayOf(0x00) + requestPayload)
        val received = manager.incomingMessages.receive()
        assertNotNull(received)
        assertContentEquals(requestPayload, received)

        // Send 9002-byte response like in Issue #2315 (511 payload bytes per chunk -> 18 chunks).
        val responsePayload = ByteArray(9002) { (it * 3).toByte() }
        manager.sendMessage(responsePayload)

        assertNull(managerError)
        assertEquals(517, manager.negotiatedMtu)
        assertEquals(512, manager.maxCharacteristicSize)
        assertEquals(18, sentNotifications.size)
        assertTrue(sentNotifications.all { it.first == reader && it.second == s2cUuid })
        assertTrue(sentNotifications.none { it.first == smartwatch })

        manager.close()
    }
}
