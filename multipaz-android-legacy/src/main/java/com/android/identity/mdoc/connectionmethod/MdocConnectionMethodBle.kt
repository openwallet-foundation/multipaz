package com.android.identity.mdoc.connectionmethod

import kotlinx.coroutines.CancellationException
import kotlinx.io.bytestring.ByteString
import kotlinx.io.bytestring.buildByteString
import kotlinx.io.bytestring.encodeToByteString
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.addCborMap
import org.multipaz.cbor.buildCborArray
import org.multipaz.cbor.buildCborMap
import org.multipaz.mdoc.role.MdocRole
import org.multipaz.nfc.NdefRecord
import org.multipaz.nfc.Nfc
import org.multipaz.util.ByteDataReader
import org.multipaz.util.Logger
import org.multipaz.util.appendByteArray
import org.multipaz.util.appendByteString
import org.multipaz.util.appendUInt16Le
import org.multipaz.util.appendUInt64Le
import org.multipaz.util.appendUInt8
import org.multipaz.util.fromByteString
import org.multipaz.util.toByteString
import kotlin.uuid.Uuid

/**
 * Connection method for BLE.
 *
 * @param supportsPeripheralServerMode whether mdoc peripheral mode is supported.
 * @param supportsCentralClientMode whether mdoc central client mode is supported.
 * @param peripheralServerModeUuid the UUID to use for mdoc peripheral server mode.
 * @param centralClientModeUuid  the UUID to use for mdoc central client mode.
 * @param peripheralServerModePsm the L2CAP PSM, if set. This is currently not standardized, use at your own risk.
 * @param peripheralServerModeMacAddress the MAC address, if set.
 */
data class MdocConnectionMethodBle(
    val supportsPeripheralServerMode: Boolean,
    val supportsCentralClientMode: Boolean,
    val peripheralServerModeUuid: Uuid?,
    val centralClientModeUuid: Uuid?,
    val peripheralServerModePsm: Int? = null,
    val peripheralServerModeMacAddress: ByteString? = null
): MdocConnectionMethod() {
    init {
        require(peripheralServerModeMacAddress == null || peripheralServerModeMacAddress.size == 6) {
            "MAC address should be 6 bytes, got ${peripheralServerModeMacAddress!!.size}"
        }
    }

    override fun toString(): String {
        val sb = StringBuilder("ble")
        if (supportsPeripheralServerMode) {
            sb.append(":peripheral_server_mode:uuid=$peripheralServerModeUuid")
        }
        if (supportsCentralClientMode) {
            sb.append(":central_client_mode:uuid=$centralClientModeUuid")
        }
        if (peripheralServerModePsm != null) {
            sb.append(":psm=" + peripheralServerModePsm.toString())
        }
        if (peripheralServerModeMacAddress != null) {
            sb.append(":mac=")
            for (n in 0..5) {
                if (n > 0) {
                    sb.append("-")
                }
                val value = peripheralServerModeMacAddress[n]
                sb.append(HEX_DIGITS[value.toInt().and(0xff) shr 4])
                sb.append(HEX_DIGITS[value.toInt().and(0x0f)])
            }
        }
        return sb.toString()
    }

    override fun toDeviceEngagement(): ByteArray {
        return Cbor.encode(
            buildCborArray {
                add(METHOD_TYPE)
                add(METHOD_MAX_VERSION)
                addCborMap {
                    put(
                        OPTION_KEY_SUPPORTS_PERIPHERAL_SERVER_MODE,
                        supportsPeripheralServerMode
                    )
                    put(OPTION_KEY_SUPPORTS_CENTRAL_CLIENT_MODE, supportsCentralClientMode)
                    if (peripheralServerModeUuid != null) {
                        put(
                            OPTION_KEY_PERIPHERAL_SERVER_MODE_UUID,
                            peripheralServerModeUuid.toByteString()
                        )
                    }
                    if (centralClientModeUuid != null) {
                        put(
                            OPTION_KEY_CENTRAL_CLIENT_MODE_UUID,
                            centralClientModeUuid.toByteString()
                        )
                    }
                    if (peripheralServerModePsm != null) {
                        put(
                            OPTION_KEY_SUPPORTS_DIRECT_L2CAP_PERIPHERAL_SERVER_MODE,
                            supportsPeripheralServerMode
                        )
                        put(
                            OPTION_KEY_SUPPORTS_DIRECT_L2CAP_CENTRAL_CLIENT_MODE,
                            supportsCentralClientMode
                        )
                        put(
                            OPTION_KEY_PERIPHERAL_SERVER_MODE_PSM,
                            peripheralServerModePsm
                        )
                    }
                    if (peripheralServerModeMacAddress != null) {
                        put(
                            OPTION_KEY_PERIPHERAL_SERVER_MODE_BLE_DEVICE_ADDRESS,
                            peripheralServerModeMacAddress
                        )
                    }
                }
            }
        ).toByteArray()
    }

    companion object {
        private const val TAG = "MdocConnectionMethodBle"
        private val HEX_DIGITS = "0123456789abcdef".toCharArray()

        /**
         * The device retrieval method type for BLE according to ISO/IEC 18013-5:2021 clause 8.2.1.1.
         */
        const val METHOD_TYPE = 2L

        /**
         * The supported version of the device retrieval method type for BLE.
         */
        const val METHOD_MAX_VERSION = 1L

        private const val OPTION_KEY_SUPPORTS_PERIPHERAL_SERVER_MODE = 0L
        private const val OPTION_KEY_SUPPORTS_CENTRAL_CLIENT_MODE = 1L
        private const val OPTION_KEY_SUPPORTS_DIRECT_L2CAP_PERIPHERAL_SERVER_MODE = 2L
        private const val OPTION_KEY_SUPPORTS_DIRECT_L2CAP_CENTRAL_CLIENT_MODE = 3L
        private const val OPTION_KEY_PERIPHERAL_SERVER_MODE_UUID = 10L
        private const val OPTION_KEY_CENTRAL_CLIENT_MODE_UUID = 11L
        private const val OPTION_KEY_PERIPHERAL_SERVER_MODE_BLE_DEVICE_ADDRESS = 20L
        private const val OPTION_KEY_PERIPHERAL_SERVER_MODE_PSM = 21L

        internal fun fromDeviceEngagement(encodedDeviceRetrievalMethod: ByteArray): MdocConnectionMethodBle? {
            val array = Cbor.decode(ByteString(encodedDeviceRetrievalMethod))
            val type = array[0].asNumber
            val version = array[1].asNumber
            require(type == METHOD_TYPE)
            if (version > METHOD_MAX_VERSION) {
                return null
            }
            val map = array[2]
            val gattPeripheral = map.getOrNull(OPTION_KEY_SUPPORTS_PERIPHERAL_SERVER_MODE)?.asBoolean ?: false
            val gattCentral = map.getOrNull(OPTION_KEY_SUPPORTS_CENTRAL_CLIENT_MODE)?.asBoolean ?: false
            val directL2capPeripheral =
                map.getOrNull(OPTION_KEY_SUPPORTS_DIRECT_L2CAP_PERIPHERAL_SERVER_MODE)?.asBoolean ?: false
            val directL2capCentral =
                map.getOrNull(OPTION_KEY_SUPPORTS_DIRECT_L2CAP_CENTRAL_CLIENT_MODE)?.asBoolean ?: false
            val cm = MdocConnectionMethodBle(
                supportsPeripheralServerMode = gattPeripheral || directL2capPeripheral,
                supportsCentralClientMode = gattCentral || directL2capCentral,
                peripheralServerModeUuid = map.getOrNull(OPTION_KEY_PERIPHERAL_SERVER_MODE_UUID)?.let {
                    Uuid.fromByteString(it.asBstr)
                },
                centralClientModeUuid = map.getOrNull(OPTION_KEY_CENTRAL_CLIENT_MODE_UUID)?.let {
                    Uuid.fromByteString(it.asBstr)
                },
                peripheralServerModePsm = map.getOrNull(OPTION_KEY_PERIPHERAL_SERVER_MODE_PSM)?.asNumber?.toInt(),
                peripheralServerModeMacAddress =
                    map.getOrNull(OPTION_KEY_PERIPHERAL_SERVER_MODE_BLE_DEVICE_ADDRESS)?.asBstr
            )
            return cm
        }

        private const val BLE_LE_COMPLETE_LIST_OF_128_BIT_SERVICE_CLASS_UUIDS: UByte = 0x07u
        private const val BLE_LE_BLUETOOTH_MAC_ADDRESS: UByte = 0x1Bu
        private const val BLE_LE_ROLE: UByte = 0x1Cu
        private const val BLE_SERVICE_DATA: UByte = 0x16u
        private const val BLE_SERVICE_DATA_UUID_ISO_JTC1_SC17 = 0xFF01

        private const val BLE_LE_ROLE_CENTRAL_CLIENT_ROLE_ONLY: UByte = 0x00u
        private const val BLE_LE_ROLE_PERIPHERAL_ROLE_ONLY: UByte = 0x01u
        private const val BLE_LE_ROLE_PERIPHERAL_CENTRAL_ROLES_PERIPHERAL_PREFERRED: UByte = 0x02u
        private const val BLE_LE_ROLE_PERIPHERAL_CENTRAL_ROLES_CENTRAL_PREFERRED: UByte = 0x03u

        internal fun fromNdefRecord(
            record: NdefRecord,
            role: MdocRole,
            uuidToReplace: Uuid?
        ): MdocConnectionMethodBle? {
            var centralClient = false
            var peripheral = false
            var uuid: Uuid? = uuidToReplace
            var gotLeRole = false
            var psm : Int? = null
            var macAddress: ByteString? = null

            val reader = ByteDataReader(record.payload)
            while (!reader.exhausted()) {
                val len = reader.getUInt8()
                val type = reader.getUInt8()
                if (type == BLE_LE_ROLE && len == 2.toUByte()) {
                    gotLeRole = true
                    when (val value = reader.getUInt8()) {
                        BLE_LE_ROLE_CENTRAL_CLIENT_ROLE_ONLY -> {
                            if (role == MdocRole.MDOC) {
                                peripheral = true
                            } else {
                                centralClient = true
                            }
                        }
                        BLE_LE_ROLE_PERIPHERAL_ROLE_ONLY -> {
                            if (role == MdocRole.MDOC) {
                                centralClient = true
                            } else {
                                peripheral = true
                            }
                        }
                        BLE_LE_ROLE_PERIPHERAL_CENTRAL_ROLES_PERIPHERAL_PREFERRED,
                        BLE_LE_ROLE_PERIPHERAL_CENTRAL_ROLES_CENTRAL_PREFERRED -> {
                            centralClient = true
                            peripheral = true
                        }
                        else -> {
                            Logger.w(TAG, "Invalid value $value for LE role")
                            return null
                        }
                    }
                } else if (type == BLE_LE_COMPLETE_LIST_OF_128_BIT_SERVICE_CLASS_UUIDS) {
                    val uuidLen = len - 1u
                    if (uuidLen % 16u != 0u) {
                        Logger.w(TAG, "UUID len $uuidLen is not divisible by 16")
                        return null
                    }
                    if (uuidLen > 16u) {
                        reader.skip((16u * (uuidLen / 16u - 1u)).toInt())
                    }
                    val lsb = reader.getUInt64Le()
                    val msb = reader.getUInt64Le()
                    uuid = Uuid.fromULongs(msb, lsb)
                } else if (type == BLE_LE_BLUETOOTH_MAC_ADDRESS && len == 0x07.toUByte()) {
                    macAddress = reader.getByteString(6)
                } else if (type == BLE_SERVICE_DATA && len > 3.toUByte()) {
                    val serviceUuid = reader.getUInt16Le().toInt()
                    if (serviceUuid != BLE_SERVICE_DATA_UUID_ISO_JTC1_SC17) {
                        Logger.w(TAG, "Unexpected service data UUID $serviceUuid, skipping")
                        reader.skip((len - 3u).toInt())
                    } else {
                        val encodedMdocBleServiceData = reader.getByteString((len - 3u).toInt())
                        try {
                            val mdocBleServiceData = Cbor.decode(encodedMdocBleServiceData)
                            psm = mdocBleServiceData.getOrNull(0)?.asNumber?.toInt()
                        } catch (e: Exception) {
                            if (e is CancellationException) throw e
                            Logger.w(TAG, "Error decoding BleServiceData CBOR", e)
                        }
                    }
                } else {
                    Logger.d(TAG, "Skipping unknown type $type of length $len")
                    reader.skip((len - 1u).toInt())
                }
            }
            if (!gotLeRole) {
                Logger.w(TAG, "Did not find LE role")
                return null
            }

            val cm = MdocConnectionMethodBle(
                supportsPeripheralServerMode = peripheral,
                supportsCentralClientMode = centralClient,
                peripheralServerModeUuid = if (peripheral) uuid else null,
                centralClientModeUuid = if (centralClient) uuid else null,
                peripheralServerModePsm = psm,
                peripheralServerModeMacAddress = macAddress,
            )
            return cm
        }
    }

    override fun toNdefRecord(
        auxiliaryReferences: List<String>,
        role: MdocRole,
        skipUuids: Boolean
    ): Pair<NdefRecord, NdefRecord> {
        val (uuid, leRole) =
            if (supportsCentralClientMode && supportsPeripheralServerMode) {
                check(centralClientModeUuid == peripheralServerModeUuid) {
                    "UUIDs for both BLE modes must be the same"
                }
                Pair(centralClientModeUuid, BLE_LE_ROLE_PERIPHERAL_CENTRAL_ROLES_CENTRAL_PREFERRED)
            } else if (supportsCentralClientMode) {
                Pair(
                    centralClientModeUuid,
                    when (role) {
                        MdocRole.MDOC -> BLE_LE_ROLE_PERIPHERAL_ROLE_ONLY
                        MdocRole.MDOC_READER -> BLE_LE_ROLE_CENTRAL_CLIENT_ROLE_ONLY
                    }
                )
            } else if (supportsPeripheralServerMode) {
                Pair(
                    peripheralServerModeUuid,
                    when (role) {
                        MdocRole.MDOC -> BLE_LE_ROLE_CENTRAL_CLIENT_ROLE_ONLY
                        MdocRole.MDOC_READER -> BLE_LE_ROLE_PERIPHERAL_ROLE_ONLY
                    }
                )
            } else {
                throw IllegalStateException("At least one of the BLE modes must be set")
            }

        val oobData = buildByteString {
            appendUInt8(0x02)
            appendUInt8(BLE_LE_ROLE)
            appendUInt8(leRole)
            if (uuid != null && !skipUuids) {
                appendUInt8(0x11)
                appendUInt8(BLE_LE_COMPLETE_LIST_OF_128_BIT_SERVICE_CLASS_UUIDS)
                uuid.toULongs { mostSignificantBits, leastSignificantBits ->
                    appendUInt64Le(leastSignificantBits)
                    appendUInt64Le(mostSignificantBits)
                }
            }
            val macAddress = peripheralServerModeMacAddress
            if (macAddress != null) {
                require(macAddress.size == 6) {
                    "MAC address should be six bytes, found ${macAddress.size}"
                }
                appendUInt8(0x07)
                appendUInt8(BLE_LE_BLUETOOTH_MAC_ADDRESS)
                appendByteString(macAddress)
            }
            val psm = peripheralServerModePsm
            if (psm != null) {
                val encodedMdocBleServiceData = Cbor.encode(buildCborMap {
                    put(0, psm)
                })
                appendUInt8(3 + encodedMdocBleServiceData.size)
                appendUInt8(BLE_SERVICE_DATA)
                appendUInt16Le(BLE_SERVICE_DATA_UUID_ISO_JTC1_SC17)
                appendByteString(encodedMdocBleServiceData)
            }
        }

        val record = NdefRecord(
            NdefRecord.Tnf.MIME_MEDIA,
            Nfc.MIME_TYPE_CONNECTION_HANDOVER_BLE.encodeToByteString(),
            "0".encodeToByteString(),
            oobData
        )

        check(auxiliaryReferences.size < 0x100)
        val acRecordPayload = buildByteString {
            appendUInt8(0x01)
            appendUInt8(0x01)
            appendUInt8('0'.code)
            appendUInt8(auxiliaryReferences.size)
            for (auxRef in auxiliaryReferences) {
                val auxRefUtf8 = auxRef.encodeToByteArray()
                check(auxRefUtf8.size < 0x100)
                appendUInt8(auxRefUtf8.size)
                appendByteArray(auxRefUtf8)
            }
        }
        val acRecord = NdefRecord(
            tnf = NdefRecord.Tnf.WELL_KNOWN,
            type = Nfc.RTD_ALTERNATIVE_CARRIER,
            payload = acRecordPayload
        )
        return Pair(record, acRecord)
    }
}
