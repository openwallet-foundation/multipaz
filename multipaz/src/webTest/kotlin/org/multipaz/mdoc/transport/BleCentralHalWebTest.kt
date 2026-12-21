@file:OptIn(ExperimentalWasmJsInterop::class, ExperimentalCoroutinesApi::class)

package org.multipaz.mdoc.transport

import js.typedarrays.Uint8Array
import js.typedarrays.toByteArray
import js.typedarrays.toUint8Array
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlinx.io.bytestring.ByteString
import org.multipaz.cbor.Bstr
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.Simple
import org.multipaz.cbor.Tagged
import org.multipaz.cbor.buildCborArray
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.mdoc.connectionmethod.MdocConnectionMethod
import org.multipaz.mdoc.connectionmethod.MdocEngagementType
import org.multipaz.mdoc.connectionmethod.BlePeripheralAddress
import org.multipaz.mdoc.engagement.DeviceEngagement
import org.multipaz.mdoc.engagement.buildDeviceEngagement
import org.multipaz.mdoc.role.MdocRole
import org.multipaz.mdoc.sessionencryption.SessionEncryption
import org.multipaz.util.fromBase64Url
import org.multipaz.util.fromHex
import org.multipaz.util.toBase64Url
import kotlin.js.ExperimentalWasmJsInterop
import kotlin.js.JsAny
import kotlin.js.JsString
import kotlin.js.js
import kotlin.js.toJsString
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds
import kotlin.uuid.Uuid

private external interface MockWebBleHarness : JsAny {
    val bluetooth: JsBluetooth
    val requestDeviceCallCount: Int
    val requestedUuid: String?
    val connectCallCount: Int
    val disconnectCallCount: Int
    val stopNotificationsCallCount: Int
    val stateNotificationsEnabledBeforeStartWrite: Boolean
    val server2ClientNotificationsEnabledBeforeStartWrite: Boolean
    val identReadCount: Int
    val stateWriteCount: Int
    val clientWriteCount: Int
    fun getStateWriteAt(index: Int): Uint8Array<*>
    fun getClientWriteAt(index: Int): Uint8Array<*>
    fun emitServer2ClientNotification(payload: Uint8Array<*>)
    fun emitStateNotification(payload: Uint8Array<*>)
    fun simulateRemoteDisconnect()
}

private fun jsCreateMockWebBleHarness(
    serviceUuidLower: JsString,
    centralClientMode: Boolean = false,
    identBytes: Uint8Array<*>? = null,
): MockWebBleHarness = js(
    """
    (function() {
        var stateUuid = centralClientMode
            ? '00000005-a123-48ce-896b-4c76973373e6'
            : '00000001-a123-48ce-896b-4c76973373e6';
        var c2sUuid = centralClientMode
            ? '00000006-a123-48ce-896b-4c76973373e6'
            : '00000002-a123-48ce-896b-4c76973373e6';
        var s2cUuid = centralClientMode
            ? '00000007-a123-48ce-896b-4c76973373e6'
            : '00000003-a123-48ce-896b-4c76973373e6';
        var identUuid = centralClientMode
            ? '00000008-a123-48ce-896b-4c76973373e6'
            : null;

        var harness = {
            requestDeviceCallCount: 0,
            requestedUuid: null,
            connectCallCount: 0,
            disconnectCallCount: 0,
            stopNotificationsCallCount: 0,
            stateNotificationsEnabledBeforeStartWrite: false,
            server2ClientNotificationsEnabledBeforeStartWrite: false,
            identReadCount: 0,
            _stateNotifyEnabled: false,
            _s2cNotifyEnabled: false,
            _stateWrites: [],
            _clientWrites: [],
            stateWriteCount: 0,
            clientWriteCount: 0
        };

        function makeEventTarget() {
            var map = {};
            return {
                addEventListener: function(type, fn) {
                    if (!map[type]) map[type] = [];
                    map[type].push(fn);
                },
                removeEventListener: function(type, fn) {
                    if (!map[type]) return;
                    map[type] = map[type].filter(function(f) { return f !== fn; });
                },
                dispatch: function(type, evt) {
                    var list = (map[type] || []).slice();
                    for (var i = 0; i < list.length; i++) list[i](evt);
                }
            };
        }

        function makeChar(uuid, props) {
            var et = makeEventTarget();
            return {
                uuid: uuid,
                properties: props,
                addEventListener: et.addEventListener,
                removeEventListener: et.removeEventListener,
                _dispatchValue: function(u8) {
                    var copy = new Uint8Array(u8);
                    var ch = this;
                    ch.value = new DataView(copy.buffer, copy.byteOffset, copy.byteLength);
                    et.dispatch('characteristicvaluechanged', { target: ch });
                },
                readValue: function() {
                    if (identUuid && uuid === identUuid && identBytes) {
                        harness.identReadCount += 1;
                        var copy = new Uint8Array(identBytes);
                        return Promise.resolve(new DataView(copy.buffer, copy.byteOffset, copy.byteLength));
                    }
                    return Promise.resolve(new DataView(new ArrayBuffer(0)));
                },
                startNotifications: function() {
                    if (uuid === stateUuid) harness._stateNotifyEnabled = true;
                    if (uuid === s2cUuid) harness._s2cNotifyEnabled = true;
                    return Promise.resolve(this);
                },
                stopNotifications: function() {
                    harness.stopNotificationsCallCount += 1;
                    return Promise.resolve(this);
                },
                writeValueWithoutResponse: function(u8) {
                    var copy = new Uint8Array(u8);
                    if (uuid === stateUuid) {
                        if (copy.length === 1 && copy[0] === 1) {
                            harness.stateNotificationsEnabledBeforeStartWrite = harness._stateNotifyEnabled;
                            harness.server2ClientNotificationsEnabledBeforeStartWrite = harness._s2cNotifyEnabled;
                        }
                        harness._stateWrites.push(copy);
                        harness.stateWriteCount = harness._stateWrites.length;
                    } else if (uuid === c2sUuid) {
                        harness._clientWrites.push(copy);
                        harness.clientWriteCount = harness._clientWrites.length;
                    }
                    return Promise.resolve();
                },
                writeValueWithResponse: function(u8) {
                    return this.writeValueWithoutResponse(u8);
                }
            };
        }

        var stateChar = makeChar(stateUuid, { read: false, writeWithoutResponse: true, write: false, notify: true, indicate: false });
        var c2sChar = makeChar(c2sUuid, { read: false, writeWithoutResponse: true, write: false, notify: false, indicate: false });
        var s2cChar = makeChar(s2cUuid, { read: false, writeWithoutResponse: false, write: false, notify: true, indicate: false });
        var charsByUuid = {};
        charsByUuid[stateUuid] = stateChar;
        charsByUuid[c2sUuid] = c2sChar;
        charsByUuid[s2cUuid] = s2cChar;
        if (identUuid && identBytes) {
            charsByUuid[identUuid] = makeChar(identUuid, { read: true, writeWithoutResponse: false, write: false, notify: false, indicate: false });
        }

        var gattServer = {
            connected: false,
            connect: function() {
                harness.connectCallCount += 1;
                this.connected = true;
                return Promise.resolve(this);
            },
            disconnect: function() {
                harness.disconnectCallCount += 1;
                this.connected = false;
            },
            getPrimaryService: function(uuid) {
                if (uuid !== serviceUuidLower) {
                    var err = new Error('Unknown service ' + uuid);
                    err.name = 'NotFoundError';
                    return Promise.reject(err);
                }
                return Promise.resolve({
                    uuid: uuid,
                    getCharacteristic: function(cuuid) {
                        var found = charsByUuid[cuuid];
                        if (!found) {
                            var cerr = new Error('Missing characteristic ' + cuuid);
                            cerr.name = 'NotFoundError';
                            return Promise.reject(cerr);
                        }
                        return Promise.resolve(found);
                    }
                });
            }
        };

        var devEvents = makeEventTarget();
        var device = {
            id: 'mock-wallet-device',
            name: 'Mock Wallet',
            gatt: gattServer,
            addEventListener: devEvents.addEventListener,
            removeEventListener: devEvents.removeEventListener
        };

        harness.bluetooth = {
            requestDevice: function(options) {
                harness.requestDeviceCallCount += 1;
                if (options && options.filters && options.filters[0] && options.filters[0].services) {
                    harness.requestedUuid = options.filters[0].services[0];
                }
                return Promise.resolve(device);
            }
        };
        harness.getStateWriteAt = function(idx) { return harness._stateWrites[idx]; };
        harness.getClientWriteAt = function(idx) { return harness._clientWrites[idx]; };
        harness.emitServer2ClientNotification = function(u8) { s2cChar._dispatchValue(u8); };
        harness.emitStateNotification = function(u8) { stateChar._dispatchValue(u8); };
        harness.simulateRemoteDisconnect = function() {
            gattServer.connected = false;
            devEvents.dispatch('gattserverdisconnected', { target: device });
        };
        return harness;
    })()
    """
)

private fun jsCreateCancelledBluetooth(): JsBluetooth = js(
    """
    ({
        requestDevice: function(options) {
            var err = new Error('User cancelled the requestDevice() chooser.');
            err.name = 'NotFoundError';
            return Promise.reject(err);
        }
    })
    """
)

private fun jsCountingCancelledBluetooth(onRequest: () -> Unit): JsBluetooth = js(
    """
    ({
        requestDevice: function(options) {
            onRequest();
            var err = new Error('User cancelled the requestDevice() chooser.');
            err.name = 'NotFoundError';
            return Promise.reject(err);
        }
    })
    """
)

class BleCentralHalWebTest {

    @Test
    fun testReaderQrGattPeripheralRoundTrip() = runTest {
        val serviceUuid = Uuid.parseHexDash("A1B2C3D4-E5F6-4789-ABCD-0123456789EF")
        val normalizedUuid = serviceUuid.toString().lowercase()
        val harness = jsCreateMockWebBleHarness(normalizedUuid.toJsString())

        val coordinator = DeferredCloseCoordinator(
            tag = "TestWebBleReaderQr",
            delayDuration = 2.seconds,
            scope = backgroundScope,
        )
        val factory = WebMdocTransportFactory(
            maxWriteSize = 20,
            bluetoothProvider = { harness.bluetooth },
            deferredCloseCoordinator = coordinator,
        )
        val transport = factory.createTransport(
            connectionMethod = MdocConnectionMethod.Ble.GattPeripheral(uuid = serviceUuid),
            role = MdocRole.MDOC_READER,
            options = MdocTransportOptions(bleUseL2CAP = true),
        )

        val openFinished = CompletableDeferred<Unit>()
        // Launch undispatched to verify requestDevice() is called synchronously before first suspension.
        val openJob = launch(start = CoroutineStart.UNDISPATCHED) {
            try {
                transport.open(ByteString(byteArrayOf(1, 2, 3, 4)))
                openFinished.complete(Unit)
            } catch (t: Throwable) {
                openFinished.completeExceptionally(t)
            }
        }
        assertEquals(1, harness.requestDeviceCallCount)
        assertEquals(normalizedUuid, harness.requestedUuid)

        openFinished.await()
        openJob.join()
        assertEquals(MdocTransport.State.CONNECTED, transport.state.value)
        assertEquals(1, harness.connectCallCount)
        assertTrue(harness.stateNotificationsEnabledBeforeStartWrite)
        assertTrue(harness.server2ClientNotificationsEnabledBeforeStartWrite)
        assertEquals(1, harness.stateWriteCount)
        assertContentEquals(byteArrayOf(0x01), harness.getStateWriteAt(0).toByteArray())

        // Simulate multi-chunk incoming Server2Client notification (20-byte 0x01 chunk then final 0x00 chunk).
        val firstChunkPayload = ByteArray(19) { idx -> (idx + 10).toByte() }
        val secondChunkPayload = byteArrayOf(29, 30, 31)
        harness.emitServer2ClientNotification((byteArrayOf(0x01) + firstChunkPayload).toUint8Array())
        harness.emitServer2ClientNotification((byteArrayOf(0x00) + secondChunkPayload).toUint8Array())
        val received = transport.waitForMessage()
        assertEquals(ByteString(firstChunkPayload + secondChunkPayload), received)

        // Send a payload larger than maxWriteSize (20) so it splits across 3 GATT chunks (19 + 19 + 7).
        val outbound = ByteArray(45) { idx -> (idx + 1).toByte() }
        transport.sendMessage(ByteString(outbound))
        assertEquals(3, harness.clientWriteCount)
        val reassembled = mutableListOf<Byte>()
        for (idx in 0 until harness.clientWriteCount) {
            val chunk = harness.getClientWriteAt(idx).toByteArray()
            assertTrue(chunk.size in 2..20, "Unexpected chunk size ${chunk.size}")
            val expectedHeader = if (idx < harness.clientWriteCount - 1) 0x01.toByte() else 0x00.toByte()
            assertEquals(expectedHeader, chunk[0])
            for (bIdx in 1 until chunk.size) {
                reassembled.add(chunk[bIdx])
            }
        }
        assertContentEquals(outbound, reassembled.toByteArray())

        // Sending empty ByteString triggers transport-specific termination 0x02 on State.
        transport.sendMessage(ByteString())
        assertEquals(2, harness.stateWriteCount)
        assertContentEquals(byteArrayOf(0x02), harness.getStateWriteAt(1).toByteArray())

        // Receiving 0x02 on State yields empty ByteString from waitForMessage().
        harness.emitStateNotification(byteArrayOf(0x02).toUint8Array())
        assertEquals(ByteString(), transport.waitForMessage())

        transport.close()
        assertEquals(MdocTransport.State.CLOSED, transport.state.value)
        assertEquals(0, harness.stopNotificationsCallCount)
        assertEquals(0, harness.disconnectCallCount)
        advanceTimeBy(1999.milliseconds)
        runCurrent()
        assertEquals(0, harness.disconnectCallCount)
        advanceTimeBy(1.milliseconds)
        runCurrent()
        assertEquals(1, harness.disconnectCallCount)
    }

    @Test
    fun testDeviceQrGattPeripheralSessionRoundTrip() = runTest {
        val serviceUuid = Uuid.parseHexDash("A1B2C3D4-E5F6-4789-ABCD-0123456789EF")
        val otherUuid = Uuid.parseHexDash("11112222-3333-4444-8555-666677778888")
        val normalizedUuid = serviceUuid.toString().lowercase()
        val harness = jsCreateMockWebBleHarness(normalizedUuid.toJsString())

        val eDeviceKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val peripheralAddress = BlePeripheralAddress.fromEncoded("28128b37282801".fromHex())
        val deItem = buildDeviceEngagement(eDeviceKey = eDeviceKey.publicKey) {
            addConnectionMethod(
                MdocConnectionMethod.Ble.GattPeripheral(
                    uuid = serviceUuid,
                    peripheralAddress = peripheralAddress,
                )
            )
            addConnectionMethod(MdocConnectionMethod.Ble.GattCentral(uuid = otherUuid))
        }.toDataItem(MdocEngagementType.DEVICE_QR)
        val qrUri = "mdoc:${Cbor.encode(deItem).toBase64Url()}"

        val rawDeBytes = qrUri.removePrefix("mdoc:").fromBase64Url()
        val parsedDe = DeviceEngagement.fromDataItem(
            dataItem = Cbor.decode(rawDeBytes),
            engagementType = MdocEngagementType.DEVICE_QR,
        )
        val selectedMethod = parsedDe.connectionMethods
            .filterIsInstance<MdocConnectionMethod.Ble.GattPeripheral>()
            .single()

        val coordinator = DeferredCloseCoordinator(
            tag = "TestWebBleDeviceQr",
            delayDuration = 2.seconds,
            scope = backgroundScope,
        )
        val factory = WebMdocTransportFactory(
            maxWriteSize = 20,
            bluetoothProvider = { harness.bluetooth },
            deferredCloseCoordinator = coordinator,
        )
        val transport = factory.createTransport(
            connectionMethod = selectedMethod,
            role = MdocRole.MDOC_READER,
            options = MdocTransportOptions(
                bleUseL2CAP = true,
                bleUsePeripheralAddress = true,
            ),
        )

        val openFinished = CompletableDeferred<Unit>()
        // Launch undispatched so requestDevice() runs synchronously inside the user gesture window.
        val openJob = launch(start = CoroutineStart.UNDISPATCHED) {
            try {
                transport.open(parsedDe.eDeviceKeyBytes)
                openFinished.complete(Unit)
            } catch (t: Throwable) {
                openFinished.completeExceptionally(t)
            }
        }
        assertEquals(1, harness.requestDeviceCallCount)
        assertEquals(normalizedUuid, harness.requestedUuid)

        openFinished.await()
        openJob.join()
        assertEquals(MdocTransport.State.CONNECTED, transport.state.value)
        assertTrue(harness.stateNotificationsEnabledBeforeStartWrite)
        assertTrue(harness.server2ClientNotificationsEnabledBeforeStartWrite)

        val eReaderKey = Crypto.createEcPrivateKey(parsedDe.eDeviceKey.curve)
        val encodedEReaderKey = Cbor.encode(eReaderKey.publicKey.toCoseKey().toDataItem())
        val sessionTranscript = buildCborArray {
            add(Tagged(Tagged.ENCODED_CBOR, Bstr(rawDeBytes)))
            add(Tagged(Tagged.ENCODED_CBOR, Bstr(encodedEReaderKey)))
            add(Simple.NULL)
        }
        val encodedTranscript = Cbor.encode(sessionTranscript)

        val readerEncryption = SessionEncryption(
            role = MdocRole.MDOC_READER,
            eSelfKey = eReaderKey,
            remotePublicKey = parsedDe.eDeviceKey,
            encodedSessionTranscript = encodedTranscript,
        )
        val reqPlaintext = ByteString(ByteArray(50) { idx -> (idx + 33).toByte() })
        val sessionEstablishmentBytes = readerEncryption.encryptMessage(
            messagePlaintext = reqPlaintext,
            statusCode = null,
        )
        transport.sendMessage(sessionEstablishmentBytes)
        assertTrue(harness.clientWriteCount >= 3)

        val reassembledList = mutableListOf<Byte>()
        for (idx in 0 until harness.clientWriteCount) {
            val chunk = harness.getClientWriteAt(idx).toByteArray()
            assertTrue(chunk.size in 2..20, "Unexpected chunk size ${chunk.size}")
            val expectedHeader = if (idx < harness.clientWriteCount - 1) 0x01.toByte() else 0x00.toByte()
            assertEquals(expectedHeader, chunk[0])
            for (bIdx in 1 until chunk.size) {
                reassembledList.add(chunk[bIdx])
            }
        }
        val reassembledReq = ByteString(reassembledList.toByteArray())
        assertEquals(
            eReaderKey.publicKey,
            SessionEncryption.getEReaderKey(reassembledReq).publicKey,
        )

        val mdocEncryption = SessionEncryption(
            role = MdocRole.MDOC,
            eSelfKey = eDeviceKey,
            remotePublicKey = eReaderKey.publicKey,
            encodedSessionTranscript = encodedTranscript,
        )
        val (decryptedReq, reqStatus) = mdocEncryption.decryptMessage(reassembledReq)
        assertNull(reqStatus)
        assertNotNull(decryptedReq)
        assertEquals(reqPlaintext, decryptedReq)

        val respPlaintext = ByteString(ByteArray(48) { idx -> (idx + 90).toByte() })
        val encryptedResp = mdocEncryption.encryptMessage(
            messagePlaintext = respPlaintext,
            statusCode = null,
        )
        var offset = 0
        while (offset < encryptedResp.size) {
            val end = minOf(offset + 19, encryptedResp.size)
            val isLast = end == encryptedResp.size
            val header = byteArrayOf(if (isLast) 0x00 else 0x01)
            harness.emitServer2ClientNotification((header + encryptedResp.toByteArray(offset, end)).toUint8Array())
            offset = end
        }

        val receivedEncryptedResp = transport.waitForMessage()
        val (decryptedResp, respStatus) = readerEncryption.decryptMessage(receivedEncryptedResp)
        assertNull(respStatus)
        assertNotNull(decryptedResp)
        assertEquals(respPlaintext, decryptedResp)

        transport.sendMessage(ByteString())
        assertEquals(2, harness.stateWriteCount)
        assertContentEquals(byteArrayOf(0x02), harness.getStateWriteAt(1).toByteArray())

        transport.close()
        assertEquals(MdocTransport.State.CLOSED, transport.state.value)
        assertEquals(0, harness.stopNotificationsCallCount)
        assertEquals(0, harness.disconnectCallCount)
        advanceTimeBy(1999.milliseconds)
        runCurrent()
        assertEquals(0, harness.disconnectCallCount)
        advanceTimeBy(1.milliseconds)
        runCurrent()
        assertEquals(1, harness.disconnectCallCount)
    }

    @Test
    fun testMdocHolderGattCentralRoundTripAndIdentVerification() = runTest {
        val serviceUuid = Uuid.parseHexDash("B2C3D4E5-F6A1-4789-ABCD-0123456789EF")
        val normalizedUuid = serviceUuid.toString().lowercase()
        val eSenderKeyBytes = ByteString(byteArrayOf(10, 20, 30, 40, 50))
        val expectedIdent = deriveBleIdent(eSenderKeyBytes)
        val harness = jsCreateMockWebBleHarness(
            serviceUuidLower = normalizedUuid.toJsString(),
            centralClientMode = true,
            identBytes = expectedIdent.toByteArray().toUint8Array(),
        )

        val coordinator = DeferredCloseCoordinator(
            tag = "TestWebBleMdocGattCentral",
            delayDuration = 2.seconds,
            scope = backgroundScope,
        )
        val factory = WebMdocTransportFactory(
            maxWriteSize = 20,
            bluetoothProvider = { harness.bluetooth },
            deferredCloseCoordinator = coordinator,
        )
        val transport = factory.createTransport(
            connectionMethod = MdocConnectionMethod.Ble.GattCentral(uuid = serviceUuid),
            role = MdocRole.MDOC,
            options = MdocTransportOptions(bleUseL2CAP = true),
        )

        val openFinished = CompletableDeferred<Unit>()
        // Launch undispatched so requestDevice() runs synchronously inside the user gesture window.
        val openJob = launch(start = CoroutineStart.UNDISPATCHED) {
            try {
                transport.open(eSenderKeyBytes)
                openFinished.complete(Unit)
            } catch (t: Throwable) {
                openFinished.completeExceptionally(t)
            }
        }
        assertEquals(1, harness.requestDeviceCallCount)
        assertEquals(normalizedUuid, harness.requestedUuid)

        openFinished.await()
        openJob.join()
        assertEquals(MdocTransport.State.CONNECTED, transport.state.value)
        assertEquals(1, harness.identReadCount)
        assertTrue(harness.stateNotificationsEnabledBeforeStartWrite)
        assertTrue(harness.server2ClientNotificationsEnabledBeforeStartWrite)
        assertEquals(1, harness.stateWriteCount)
        assertContentEquals(byteArrayOf(0x01), harness.getStateWriteAt(0).toByteArray())

        // Exchange multi-chunk messages between reader GATT server and mdoc Central Client.
        val requestChunk1 = ByteArray(19) { idx -> (idx + 5).toByte() }
        val requestChunk2 = byteArrayOf(77, 88, 99)
        harness.emitServer2ClientNotification((byteArrayOf(0x01) + requestChunk1).toUint8Array())
        harness.emitServer2ClientNotification((byteArrayOf(0x00) + requestChunk2).toUint8Array())
        assertEquals(ByteString(requestChunk1 + requestChunk2), transport.waitForMessage())

        val responsePayload = ByteArray(42) { idx -> (idx + 11).toByte() }
        transport.sendMessage(ByteString(responsePayload))
        assertEquals(3, harness.clientWriteCount)
        val reassembled = mutableListOf<Byte>()
        for (idx in 0 until harness.clientWriteCount) {
            val chunk = harness.getClientWriteAt(idx).toByteArray()
            val expectedHeader = if (idx < harness.clientWriteCount - 1) 0x01.toByte() else 0x00.toByte()
            assertEquals(expectedHeader, chunk[0])
            for (bIdx in 1 until chunk.size) {
                reassembled.add(chunk[bIdx])
            }
        }
        assertContentEquals(responsePayload, reassembled.toByteArray())

        transport.sendMessage(ByteString())
        assertContentEquals(byteArrayOf(0x02), harness.getStateWriteAt(1).toByteArray())
        transport.close()
        assertEquals(MdocTransport.State.CLOSED, transport.state.value)
        advanceTimeBy(2.seconds)
        runCurrent()
        assertEquals(1, harness.disconnectCallCount)

        // Mismatched ident from reader GATT server must fail closed.
        val wrongIdent = ByteArray(16) { 0x42.toByte() }
        val badHarness = jsCreateMockWebBleHarness(
            serviceUuidLower = normalizedUuid.toJsString(),
            centralClientMode = true,
            identBytes = wrongIdent.toUint8Array(),
        )
        val badTransport = WebMdocTransportFactory(
            bluetoothProvider = { badHarness.bluetooth },
            deferredCloseCoordinator = coordinator,
        ).createTransport(
            connectionMethod = MdocConnectionMethod.Ble.GattCentral(uuid = serviceUuid),
            role = MdocRole.MDOC,
        )
        assertFailsWith<MdocTransportException> {
            badTransport.open(eSenderKeyBytes)
        }
        assertEquals(MdocTransport.State.FAILED, badTransport.state.value)
        badTransport.close()
    }

    @Test
    fun testFactoryRejectsUnsupportedModesAndWriteSizes() {
        val uuid = Uuid.parseHexDash("00000001-a123-48ce-896b-4c76973373e6")
        assertFailsWith<IllegalArgumentException> {
            WebMdocTransportFactory(maxWriteSize = 19)
        }
        assertFailsWith<IllegalArgumentException> {
            WebMdocTransportFactory(maxWriteSize = 513)
        }

        val factory = WebMdocTransportFactory(bluetoothProvider = { jsCreateCancelledBluetooth() })
        assertFailsWith<IllegalArgumentException> {
            factory.createTransport(
                connectionMethod = MdocConnectionMethod.Ble.GattPeripheral(uuid),
                role = MdocRole.MDOC,
            )
        }
        assertFailsWith<IllegalArgumentException> {
            factory.createTransport(
                connectionMethod = MdocConnectionMethod.Ble.GattCentral(uuid),
                role = MdocRole.MDOC_READER,
            )
        }
        assertFailsWith<IllegalArgumentException> {
            factory.createTransport(
                connectionMethod = MdocConnectionMethod.Ble.DirectL2capPeripheral(uuid, psm = 128),
                role = MdocRole.MDOC_READER,
            )
        }
        assertFailsWith<IllegalArgumentException> {
            factory.createTransport(
                connectionMethod = MdocConnectionMethod.Ble.DirectL2capPeripheral(uuid, psm = 128),
                role = MdocRole.MDOC,
            )
        }
        assertFailsWith<IllegalArgumentException> {
            factory.createTransport(
                connectionMethod = MdocConnectionMethod.Ble.DirectL2capCentral(uuid, psm = 128),
                role = MdocRole.MDOC_READER,
            )
        }
        assertFailsWith<IllegalArgumentException> {
            factory.createTransport(
                connectionMethod = MdocConnectionMethod.Ble.DirectL2capCentral(uuid, psm = 128),
                role = MdocRole.MDOC,
            )
        }
        assertFailsWith<IllegalArgumentException> {
            factory.createTransport(
                connectionMethod = MdocConnectionMethod.Http(uri = "https://example.com"),
                role = MdocRole.MDOC_READER,
            )
        }
        assertFailsWith<IllegalArgumentException> {
            factory.createTransport(
                connectionMethod = MdocConnectionMethod.Http(uri = "https://example.com"),
                role = MdocRole.MDOC,
            )
        }
        assertFailsWith<IllegalArgumentException> {
            factory.createTransports(
                connectionMethods = listOf(
                    MdocConnectionMethod.Ble.GattCentral(uuid),
                    MdocConnectionMethod.Ble.GattPeripheral(uuid),
                ),
                role = MdocRole.MDOC,
            )
        }
        assertFailsWith<IllegalArgumentException> {
            factory.createTransports(
                connectionMethods = listOf(
                    MdocConnectionMethod.Ble.GattPeripheral(uuid),
                    MdocConnectionMethod.Ble.GattCentral(uuid),
                ),
                role = MdocRole.MDOC_READER,
            )
        }
    }

    @Test
    fun testUnavailableBluetoothAndCancelledChooser() = runTest {
        val uuid = Uuid.parseHexDash("00000002-a123-48ce-896b-4c76973373e6")

        val unavailableTransport = WebMdocTransportFactory(bluetoothProvider = { null }).createTransport(
            connectionMethod = MdocConnectionMethod.Ble.GattPeripheral(uuid),
            role = MdocRole.MDOC_READER,
        )
        val unavailableErr = assertFailsWith<MdocTransportException> {
            unavailableTransport.open(ByteString(byteArrayOf(1, 2, 3)))
        }
        assertTrue(unavailableErr.cause?.message.orEmpty().contains("Web Bluetooth"))
        assertEquals(MdocTransport.State.FAILED, unavailableTransport.state.value)
        unavailableTransport.close()

        var callCount = 0
        val cancelledBt = jsCountingCancelledBluetooth { callCount += 1 }
        val cancelledTransport = WebMdocTransportFactory(bluetoothProvider = { cancelledBt }).createTransport(
            connectionMethod = MdocConnectionMethod.Ble.GattPeripheral(uuid),
            role = MdocRole.MDOC_READER,
        )
        val cancelErr = assertFailsWith<MdocTransportException> {
            cancelledTransport.open(ByteString(byteArrayOf(1, 2, 3)))
        }
        val cancelMessages = generateSequence<Throwable>(cancelErr) { it.cause }
            .mapNotNull { it.message }
            .joinToString(" | ")
        assertTrue(cancelMessages.contains("cancelled"), "Unexpected error chain: $cancelMessages")
        assertEquals(1, callCount)
        assertEquals(MdocTransport.State.FAILED, cancelledTransport.state.value)
        assertFalse(cancelledTransport.state.value == MdocTransport.State.CONNECTED)
        cancelledTransport.close()
    }

    @Test
    fun testGracefulCloseDefersDisconnectHandlesRemoteDisconnectAndNewSession() = runTest {
        val serviceUuid = Uuid.parseHexDash("A1B2C3D4-E5F6-4789-ABCD-0123456789EF")
        val normalizedUuid = serviceUuid.toString().lowercase()
        val senderKey = ByteString(byteArrayOf(1, 2, 3, 4))

        // 1. Remote peer disconnecting during grace window prevents redundant gatt.disconnect().
        val coordinator1 = DeferredCloseCoordinator(
            tag = "TestWebBleRemoteDisconnect",
            delayDuration = 2.seconds,
            scope = backgroundScope,
        )
        val harness1 = jsCreateMockWebBleHarness(normalizedUuid.toJsString())
        val transport1 = WebMdocTransportFactory(
            bluetoothProvider = { harness1.bluetooth },
            deferredCloseCoordinator = coordinator1,
        ).createTransport(
            connectionMethod = MdocConnectionMethod.Ble.GattPeripheral(uuid = serviceUuid),
            role = MdocRole.MDOC_READER,
        )
        transport1.open(senderKey)
        transport1.sendMessage(ByteString())
        transport1.close()
        assertEquals(0, harness1.disconnectCallCount)
        assertEquals(0, harness1.stopNotificationsCallCount)
        harness1.simulateRemoteDisconnect()
        advanceTimeBy(2.seconds)
        runCurrent()
        assertEquals(0, harness1.disconnectCallCount)

        // 2. Starting a new session flushes the previous pending disconnect immediately via flushNow("init").
        val coordinator2 = DeferredCloseCoordinator(
            tag = "TestWebBleNewSessionFlush",
            delayDuration = 2.seconds,
            scope = backgroundScope,
        )
        val harness2a = jsCreateMockWebBleHarness(normalizedUuid.toJsString())
        val transport2a = WebMdocTransportFactory(
            bluetoothProvider = { harness2a.bluetooth },
            deferredCloseCoordinator = coordinator2,
        ).createTransport(
            connectionMethod = MdocConnectionMethod.Ble.GattPeripheral(uuid = serviceUuid),
            role = MdocRole.MDOC_READER,
        )
        transport2a.open(senderKey)
        transport2a.sendMessage(ByteString())
        transport2a.close()
        assertEquals(0, harness2a.disconnectCallCount)

        val harness2b = jsCreateMockWebBleHarness(normalizedUuid.toJsString())
        val transport2b = WebMdocTransportFactory(
            bluetoothProvider = { harness2b.bluetooth },
            deferredCloseCoordinator = coordinator2,
        ).createTransport(
            connectionMethod = MdocConnectionMethod.Ble.GattPeripheral(uuid = serviceUuid),
            role = MdocRole.MDOC_READER,
        )
        assertEquals(1, harness2a.disconnectCallCount)
        transport2b.open(senderKey)
        transport2b.close()
        assertEquals(0, harness2b.disconnectCallCount)
        advanceTimeBy(2.seconds)
        runCurrent()
        assertEquals(1, harness2b.disconnectCallCount)

        // 3. Ungraceful error teardown disconnects immediately without waiting 2 seconds.
        val coordinator3 = DeferredCloseCoordinator(
            tag = "TestWebBleErrorDisconnect",
            delayDuration = 2.seconds,
            scope = backgroundScope,
        )
        val harness3 = jsCreateMockWebBleHarness(normalizedUuid.toJsString())
        val transport3 = WebMdocTransportFactory(
            bluetoothProvider = { harness3.bluetooth },
            deferredCloseCoordinator = coordinator3,
        ).createTransport(
            connectionMethod = MdocConnectionMethod.Ble.GattPeripheral(uuid = serviceUuid),
            role = MdocRole.MDOC_READER,
        )
        transport3.open(senderKey)
        // Invalid chunk header 0x05 triggers BleCentralManagerImpl error -> failTransport() without shutdown().
        harness3.emitServer2ClientNotification(byteArrayOf(0x05).toUint8Array())
        withContext(Dispatchers.Default) {
            withTimeout(5.seconds) {
                transport3.state.first { it == MdocTransport.State.FAILED }
            }
        }
        assertEquals(1, harness3.disconnectCallCount)
        transport3.close()
    }
}
