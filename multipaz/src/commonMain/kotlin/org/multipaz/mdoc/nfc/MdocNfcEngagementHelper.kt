package org.multipaz.mdoc.nfc

import kotlinx.coroutines.CancellationException
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.Simple
import org.multipaz.crypto.EcPublicKey
import org.multipaz.mdoc.connectionmethod.MdocConnectionMethod
import org.multipaz.mdoc.connectionmethod.MdocNfcHandoverType
import org.multipaz.nfc.AlternativeCarrierRecord
import org.multipaz.nfc.CollisionResolutionRecord
import org.multipaz.nfc.CommandApdu
import org.multipaz.nfc.HandoverRequestRecord
import org.multipaz.nfc.HandoverSelectRecord
import org.multipaz.nfc.NdefMessage
import org.multipaz.nfc.NdefRecord
import org.multipaz.nfc.Nfc
import org.multipaz.nfc.NfcDeactivationReason
import org.multipaz.nfc.ResponseApdu
import org.multipaz.nfc.ServiceParameterRecord
import org.multipaz.nfc.ServiceSelectRecord
import org.multipaz.nfc.TnepStatusRecord
import org.multipaz.util.Logger
import org.multipaz.util.toHex
import kotlinx.io.bytestring.ByteString
import kotlinx.io.bytestring.ByteStringBuilder
import kotlinx.io.bytestring.append
import kotlinx.io.bytestring.decodeToString
import kotlinx.io.bytestring.encodeToByteString
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.buildCborArray
import org.multipaz.cbor.toDataItem
import org.multipaz.mdoc.engagement.Capability
import org.multipaz.mdoc.engagement.buildDeviceEngagement
import org.multipaz.mdoc.role.MdocRole
import org.multipaz.util.UUID
import org.multipaz.util.wrapAsByteStringUnsafe
import org.multipaz.util.getUInt16

/**
 * Helper used for NFC engagement on the mdoc side.
 *
 * This implements NFC engagement according to ISO/IEC 18013-5:2021.
 *
 * APDUs received from the NFC tag reader should be passed to the [processApdu] method and deactivation
 * events to [processDeactivated]. Once handover is deemed to be complete or an error is detected, either
 * [onHandoverComplete] or [onError] is called.
 *
 * @param eDeviceKey EDeviceKey as per ISO/IEC 18013-5:2021.
 * @param onHandoverComplete the function to call when handover is complete.
 * @param onError the function to call if an error occurs.
 * @param staticHandoverMethods list of connection methods to offer the mdoc reader, must contain at least one
 * element, or null to not use NFC static handover.
 * @param negotiatedHandoverPicker a function to choose one of the connection methods from the mdoc reader or
 * null to not use NFC negotiated handover.
 * @property capabilities the capabilities to convey to the mdoc reader.
 */
class MdocNfcEngagementHelper(
    val eDeviceKey: EcPublicKey,
    val onHandoverComplete: (
        connectionMethods: List<MdocConnectionMethod>,
        encodedDeviceEngagement: ByteString,
        handover: DataItem) -> Unit,
    val onError: (error: Exception) -> Unit,
    val staticHandoverMethods: List<MdocConnectionMethod>? = null,
    val negotiatedHandoverPicker: (suspend (connectionMethods: List<MdocConnectionMethod>) -> MdocConnectionMethod)? = null,
    val capabilities: Map<Capability, DataItem> = mapOf(
        Capability.READER_AUTH_ALL_SUPPORT to true.toDataItem(),
        Capability.EXTENDED_REQUEST_SUPPORT to true.toDataItem()
    ),
) {
    companion object {
        private const val TAG = "MdocNfcEngagementHelper"
    }

    init {
        val static = staticHandoverMethods != null
        val negotiated = negotiatedHandoverPicker != null
        check(static || negotiated) {
            "Must use either static or negotiated handover, none are selected"
        }
        check(!(static && negotiated)) {
            "Can't use both static and negotiated handover at the same time"
        }
        if (static) {
            check(!staticHandoverMethods.isEmpty()) {
                "Must have at least one ConnectionMethod for static handover"
            }
        }
    }

    private enum class NegotiatedHandoverState {
        NOT_STARTED,
        EXPECT_SERVICE_SELECT,
        EXPECT_HANDOVER_REQUEST_MESSAGE,
        EXPECT_HANDOVER_SELECT_MESSAGE,
    }

    private var negotiatedHandoverState = NegotiatedHandoverState.NOT_STARTED

    private var selectedFileId: Int = 0
    private var selectedFilePayload: ByteString = ByteString()
    private var ndefApplicationSelected = false
    private var raisedError = false
    private var raisedHandoverComplete = false

    private fun raiseError(errorMessage: String, cause: Throwable? = null) {
        check(!raisedError && !raisedHandoverComplete)
        raisedError = true
        onError(MdocNfcEngagementException(errorMessage, cause))
    }

    private fun raiseHandoverComplete(
        connectionMethods: List<MdocConnectionMethod>,
        encodedDeviceEngagement: ByteString,

        handover: DataItem
    ) {
        check(!raisedError && !raisedHandoverComplete)
        raisedHandoverComplete = true
        onHandoverComplete(connectionMethods, encodedDeviceEngagement, handover)
    }

    private suspend fun processSelectApplication(command: CommandApdu): ResponseApdu {
        val requestedApplicationId = command.payload
        if (requestedApplicationId != Nfc.NDEF_APPLICATION_ID) {
            raiseError("SelectApplication: Expected NDEF AID but got ${requestedApplicationId.toHex()}")
            return ResponseApdu(Nfc.RESPONSE_STATUS_ERROR_FILE_OR_APPLICATION_NOT_FOUND)
        }
        ndefApplicationSelected = true
        return ResponseApdu(Nfc.RESPONSE_STATUS_SUCCESS)
    }

    private suspend fun processSelectFile(command: CommandApdu): ResponseApdu {
        check(ndefApplicationSelected) { "NDEF application not yet selected" }
        selectedFileId = command.payload.getUInt16(0).toInt()
        when (selectedFileId) {
            Nfc.NDEF_CAPABILITY_CONTAINER_FILE_ID -> {
                val fileWriteAccessCondition = if (negotiatedHandoverPicker != null) 0x00 else 0xff.toByte()
                // TODO: Specify CAPABILITIES FILE in a less obscure fashion.
                selectedFilePayload = ByteString(
                    0x00.toByte(),
                    0x0f.toByte(),
                    0x20.toByte(),
                    0x7f.toByte(),
                    0xff.toByte(),
                    0x7f.toByte(),
                    0xff.toByte(),
                    0x04.toByte(),
                    0x06.toByte(),
                    0xe1.toByte(),
                    0x04.toByte(),
                    0x7f.toByte(),
                    0xff.toByte(),
                    0x00.toByte(),           // file read access condition (allow read)
                    fileWriteAccessCondition // file write access condition (allow/disallow write)
                )
            }
            // TODO: This is the fileId in the CAPABILITIES file listed above. Use constant when fixing the above TODO.
            0xe104 -> {
                if (negotiatedHandoverPicker != null) {
                    val initialNdefMessage = NdefMessage(
                        records = listOf(
                            ServiceParameterRecord(
                                tnepVersion = 0x10,
                                serviceNameUri = Nfc.SERVICE_NAME_CONNECTION_HANDOVER,
                                tnepCommunicationMode = 0x00,
                                wtInt = 0,
                                nWait = 15,
                                maxNdefSize = 0xffff
                            ).generateNdefRecord()
                        )
                    )
                    val initialNdefMessagePayload = initialNdefMessage.encode().wrapAsByteStringUnsafe()
                    Logger.dHex(TAG, "Prepared NDEF message", initialNdefMessagePayload)
                    val bsb = ByteStringBuilder()
                    bsb.append((initialNdefMessagePayload.size/0x100).and(0xff).toByte())
                    bsb.append(initialNdefMessagePayload.size.and(0xff).toByte())
                    bsb.append(initialNdefMessagePayload)
                    selectedFilePayload = bsb.toByteString()
                    negotiatedHandoverState = NegotiatedHandoverState.EXPECT_SERVICE_SELECT
                } else if (!raisedHandoverComplete) {
                    val encodedDeviceEngagement = Cbor.encode(
                        buildDeviceEngagement(eDeviceKey = eDeviceKey) {
                            capabilities.forEach { (capability, value) ->
                                addCapability(capability, value)
                            }
                        }.toDataItem()
                    )

                    val handoverSelectMessage = generateHandoverSelectMessage(
                        methods = staticHandoverMethods!!,
                        encodedDeviceEngagement = encodedDeviceEngagement,
                        handoverType = MdocNfcHandoverType.STATIC_HS,
                    )
                    val hsPayload = handoverSelectMessage.encode().wrapAsByteStringUnsafe()
                    Logger.dHex(TAG, "Prepared Handover Select message", hsPayload)

                    val handover = buildCborArray {
                        add(hsPayload)                      // Handover Select message
                        add(Simple.NULL)                    // Handover Request message
                    }

                    val bsb = ByteStringBuilder()
                    bsb.append((hsPayload.size/0x100).and(0xff).toByte())
                    bsb.append(hsPayload.size.and(0xff).toByte())
                    bsb.append(hsPayload)

                    raiseHandoverComplete(
                        staticHandoverMethods!!,
                        encodedDeviceEngagement,
                        handover
                    )

                    selectedFilePayload = bsb.toByteString()
                }
            }
            else -> {
                raiseError("SelectFile: Unexpected File ID $selectedFileId")
                return ResponseApdu(Nfc.RESPONSE_STATUS_ERROR_FILE_OR_APPLICATION_NOT_FOUND)
            }
        }
        return ResponseApdu(Nfc.RESPONSE_STATUS_SUCCESS)
    }

    private suspend fun processReadBinary(command: CommandApdu): ResponseApdu {
        check(selectedFileId != 0) { "No file selected" }
        val offset = command.p1*0x100 + command.p2
        val length = command.le
        val data = selectedFilePayload.substring(offset, offset + length)
        return ResponseApdu(Nfc.RESPONSE_STATUS_SUCCESS, data)
    }

    private var updateBinaryData: ByteStringBuilder? = null

    private suspend fun ndefTransactHandleServiceSelect(message: NdefMessage): NdefMessage {
        check(message.records.size == 1) { "Expected just a single record for service select" }
        val serviceSelectRecord = ServiceSelectRecord.fromNdefRecord(message.records[0])
            ?: throw IllegalStateException("Service Select record not found")
        check(serviceSelectRecord.serviceName == Nfc.SERVICE_NAME_CONNECTION_HANDOVER) {
            "Expected service ${Nfc.SERVICE_NAME_CONNECTION_HANDOVER} found ${serviceSelectRecord.serviceName}"
        }

        // From NDEF Exchange Protocol 1.0: 4.3 TNEP Status Message
        // If the NFC Tag Device has received a Service Select Message with a known
        // Service, it will return a TNEP Status Message to confirm a successful
        // Service selection.
        //
        negotiatedHandoverState = NegotiatedHandoverState.EXPECT_HANDOVER_REQUEST_MESSAGE
        return NdefMessage(listOf(TnepStatusRecord(0).toNdefRecord()))
    }

    private suspend fun ndefTransactHandleHandoverRequest(message: NdefMessage): NdefMessage {
        // Handover Request Record must be the first record in Handover Request Message.
        val hrRecord = HandoverRequestRecord.fromNdefRecord(message.records[0])
            ?: throw IllegalStateException("Handover Request Record not the first in message")
        check(hrRecord.version == 0x15) {
            "Expected Connection Handover version 1.5, got ${ByteString(hrRecord.version.toByte()).toHex()}"
        }

        val embeddedRecords = hrRecord.embeddedMessage.records
        val crIndices = embeddedRecords.indices.filter { idx ->
            val rec = embeddedRecords[idx]
            rec.tnf == NdefRecord.Tnf.WELL_KNOWN && rec.type == Nfc.RTD_COLLISION_RESOLUTION
        }
        when {
            crIndices.isEmpty() -> {
                Logger.w(
                    TAG,
                    "Handover Request Record is missing mandatory Collision Resolution Record (\"cr\")"
                )
            }
            crIndices != listOf(0) -> {
                Logger.w(
                    TAG,
                    "Handover Request Record must contain a single Collision Resolution Record (\"cr\") " +
                        "as its first embedded record, found at indices $crIndices"
                )
            }
            else -> {
                try {
                    CollisionResolutionRecord.fromNdefRecord(embeddedRecords[0])
                } catch (e: IllegalArgumentException) {
                    Logger.w(TAG, "Malformed Collision Resolution Record (\"cr\") in Handover Request Record", e)
                }
            }
        }

        val tailRecords = message.records.subList(1, message.records.size)
        if (tailRecords.any { it.tnf == NdefRecord.Tnf.WELL_KNOWN && it.type == Nfc.RTD_COLLISION_RESOLUTION }) {
            Logger.w(TAG, "Unexpected top-level Collision Resolution Record (\"cr\") outside Handover Request Record")
        }
        val recordsById = tailRecords.associateBy { it.id.decodeToString() }
        val auxRecordsByCarrierId = mutableMapOf<String, List<NdefRecord>>()
        for (acRec in embeddedRecords) {
            val parsedAc = try {
                AlternativeCarrierRecord.fromNdefRecord(acRec)
            } catch (e: IllegalArgumentException) {
                throw IllegalStateException("Malformed Alternative Carrier Record in Handover Request Record", e)
            }
            if (parsedAc != null) {
                auxRecordsByCarrierId[parsedAc.carrierDataReference] =
                    parsedAc.auxiliaryDataReferences.mapNotNull { recordsById[it] }
            }
        }
        val hrHadChBleOptions = tailRecords.any {
            it.tnf == NdefRecord.Tnf.EXTERNAL_TYPE &&
                it.type.decodeToString() == Nfc.EXTERNAL_TYPE_ISO_18013_5_CH_BLE_OPTIONS
        }

        val availableConnectionMethods = mutableListOf<MdocConnectionMethod>()
        for (record in tailRecords) {
            val auxRecords = auxRecordsByCarrierId[record.id.decodeToString()] ?: emptyList()
            availableConnectionMethods.addAll(
                MdocConnectionMethod.decodeNdefHandoverCarrier(
                    record = record,
                    senderRole = MdocRole.MDOC_READER,
                    fallbackUuid = null,
                    auxiliaryRecords = auxRecords,
                )
            )
        }
        if (availableConnectionMethods.isEmpty()) {
            throw IllegalStateException("No supported connection methods found in Handover Request method")
        }

        var selectedMethod = negotiatedHandoverPicker!!(availableConnectionMethods)
        if (selectedMethod is MdocConnectionMethod.Ble &&
            selectedMethod.isMdocPeripheral &&
            selectedMethod.uuid == null
        ) {
            selectedMethod = selectedMethod.withUuid(UUID.randomUUID())
        }

        val encodedDeviceEngagement = Cbor.encode(
            buildDeviceEngagement(eDeviceKey = eDeviceKey) {
                capabilities.forEach { (capability, value) ->
                    addCapability(capability, value)
                }
            }.toDataItem()
        )

        val handoverSelectMessage = generateHandoverSelectMessage(
            methods = listOf(selectedMethod),
            encodedDeviceEngagement = encodedDeviceEngagement,
            handoverType = MdocNfcHandoverType.NEGOTIATED_HS,
            hrHadChBleOptions = hrHadChBleOptions,
        )

        val handover = buildCborArray {
            add(handoverSelectMessage.encode().wrapAsByteStringUnsafe())  // Handover Select message
            add(message.encode().wrapAsByteStringUnsafe())                // Handover Request message
        }

        negotiatedHandoverState = NegotiatedHandoverState.EXPECT_HANDOVER_SELECT_MESSAGE

        raiseHandoverComplete(
            listOf(selectedMethod),
            encodedDeviceEngagement,
            handover
        )

        return handoverSelectMessage
    }

    private fun generateHandoverSelectMessage(
        methods: List<MdocConnectionMethod>,
        encodedDeviceEngagement: ByteString,
        handoverType: MdocNfcHandoverType,
        hrHadChBleOptions: Boolean = false,
    ): NdefMessage {
        val ndefBundles = MdocConnectionMethod.encodeNdefHandoverCarriers(
            methods = methods,
            handoverType = handoverType,
            sharedAuxiliaryReferences = listOf("mdoc"),
            hrHadChBleOptions = hrHadChBleOptions,
        )
        val carrierAndAuxiliaryRecords = mutableListOf<NdefRecord>()
        val alternativeCarrierRecords = mutableListOf<NdefRecord>()
        for (ndefRecords in ndefBundles) {
            carrierAndAuxiliaryRecords.add(ndefRecords.carrierRecord)
            carrierAndAuxiliaryRecords.addAll(ndefRecords.auxiliaryRecords)
            alternativeCarrierRecords.add(ndefRecords.alternativeCarrierRecord.generateNdefRecord())
        }
        val handoverSelectRecord = HandoverSelectRecord(
            version = 0x15,
            embeddedMessage = NdefMessage(alternativeCarrierRecords)
        )
        return NdefMessage(
            listOf(
                handoverSelectRecord.generateNdefRecord(),
                NdefRecord(
                    tnf = NdefRecord.Tnf.EXTERNAL_TYPE,
                    type = Nfc.EXTERNAL_TYPE_ISO_18013_5_DEVICE_ENGAGEMENT.encodeToByteString(),
                    id = "mdoc".encodeToByteString(),
                    payload = encodedDeviceEngagement
                )
            ) + carrierAndAuxiliaryRecords
        )
    }

    private suspend fun ndefTransact(message: NdefMessage): NdefMessage {
        if (Logger.isDebugEnabled) {
            Logger.dHex(TAG, "Received NDEF message", message.encode().wrapAsByteStringUnsafe())
        }
        val response = when (negotiatedHandoverState) {
            NegotiatedHandoverState.NOT_STARTED -> throw IllegalStateException("Unexpected message - Negotiated Handover not started")
            NegotiatedHandoverState.EXPECT_SERVICE_SELECT -> ndefTransactHandleServiceSelect(message)
            NegotiatedHandoverState.EXPECT_HANDOVER_REQUEST_MESSAGE -> ndefTransactHandleHandoverRequest(message)
            NegotiatedHandoverState.EXPECT_HANDOVER_SELECT_MESSAGE -> throw IllegalStateException("Negotiated Handover is complete")
        }
        if (Logger.isDebugEnabled) {
            Logger.dHex(TAG, "Responding with NDEF message", response.encode().wrapAsByteStringUnsafe())
        }
        return response
    }

    private suspend fun processUpdateBinaryNdefMessage(message: NdefMessage): ResponseApdu {
        check(selectedFileId != 0) { "No file selected" }
        try {
            val responseNdefMessage = ndefTransact(message)
            val responseNdefMessagePayload = responseNdefMessage.encode()
            val bsb = ByteStringBuilder()
            bsb.append((responseNdefMessagePayload.size/0x100).and(0xff).toByte())
            bsb.append(responseNdefMessagePayload.size.and(0xff).toByte())
            bsb.append(responseNdefMessagePayload)
            selectedFilePayload = bsb.toByteString()
            return ResponseApdu(Nfc.RESPONSE_STATUS_SUCCESS)
        } catch (error: Exception) {
            if (error is CancellationException) throw error
            raiseError(error.message!!, error)
            return ResponseApdu(Nfc.RESPONSE_STATUS_ERROR_NO_PRECISE_DIAGNOSIS)
        }
    }

    private suspend fun processUpdateBinary(command: CommandApdu): ResponseApdu {
        // This code implements the procedure specified by
        //
        //  Type 4 Tag Technical Specification Version 1.2 section 7.5.5 NDEF Write Procedure
        //
        val offset = command.p1*0x100 + command.p2
        val data = command.payload
        if (offset == 0) {
            if (data.size == 2) {
                val lenInData = data.getUInt16(0).toInt()
                if (lenInData == 0) {
                    if (updateBinaryData != null) {
                        raiseError("Got reset but is already active")
                        return ResponseApdu(Nfc.RESPONSE_STATUS_ERROR_FILE_OR_APPLICATION_NOT_FOUND)
                    }
                    updateBinaryData = ByteStringBuilder()
                } else {
                    if (updateBinaryData == null) {
                        raiseError("Got length but we are not active")
                        return ResponseApdu(Nfc.RESPONSE_STATUS_ERROR_FILE_OR_APPLICATION_NOT_FOUND)
                    }
                    if (lenInData != updateBinaryData!!.size) {
                        raiseError("Length $lenInData doesn't match received data of ${updateBinaryData!!.size} bytes")
                        return ResponseApdu(Nfc.RESPONSE_STATUS_ERROR_FILE_OR_APPLICATION_NOT_FOUND)
                    }

                    // At this point we got the whole NDEF message that the reader wanted to send.
                    val ndefMessage = NdefMessage.fromEncoded(updateBinaryData!!.toByteString().toByteArray())
                    updateBinaryData = null
                    return processUpdateBinaryNdefMessage(ndefMessage)
                }
            } else {
                if (updateBinaryData != null) {
                    raiseError("Got data in single UPDATE_BINARY but we are already active")
                    return ResponseApdu(Nfc.RESPONSE_STATUS_ERROR_FILE_OR_APPLICATION_NOT_FOUND)
                }
                val ndefMessage = NdefMessage.fromEncoded(data.toByteArray(2))
                return processUpdateBinaryNdefMessage(ndefMessage)
            }
        } else if (offset == 1) {
            raiseError("Unexpected offset $offset")
            return ResponseApdu(Nfc.RESPONSE_STATUS_ERROR_FILE_OR_APPLICATION_NOT_FOUND)
        } else {
            // offset >= 2
            if (updateBinaryData == null) {
                raiseError("Got data but we are not active")
                return ResponseApdu(Nfc.RESPONSE_STATUS_ERROR_FILE_OR_APPLICATION_NOT_FOUND)
            }
            // Writes must be sequential
            if (offset - 2 != updateBinaryData!!.size) {
                raiseError("Got data to write at offset $offset but we currently have ${updateBinaryData!!.size}")
                return ResponseApdu(Nfc.RESPONSE_STATUS_ERROR_FILE_OR_APPLICATION_NOT_FOUND)
            }
            updateBinaryData!!.append(data)
        }
        return ResponseApdu(Nfc.RESPONSE_STATUS_SUCCESS)
    }

    /**
     * Process APDUs received from the remote NFC tag reader.
     *
     * @param command The command received.
     * @return the response.
     */
    suspend fun processApdu(command: CommandApdu): ResponseApdu {
        if (Logger.isDebugEnabled) {
            Logger.dHex(TAG, "Command APDU", command.encode().wrapAsByteStringUnsafe())
        }
        val response = if (raisedError) {
            Logger.w(TAG, "processApdu: Already in error state, responding to APDU with status 6f00")
            ResponseApdu(Nfc.RESPONSE_STATUS_ERROR_NO_PRECISE_DIAGNOSIS)
        } else {
            try {
                when (command.ins) {
                    Nfc.INS_SELECT -> {
                        when (command.p1) {
                            Nfc.INS_SELECT_P1_FILE -> processSelectFile(command)
                            Nfc.INS_SELECT_P1_APPLICATION -> processSelectApplication(command)
                            else -> {
                                raiseError("Command ${command.p1} of INS_SELECT in $command not supported, returning 6d00")
                                ResponseApdu(Nfc.RESPONSE_STATUS_ERROR_INSTRUCTION_NOT_SUPPORTED_OR_INVALID)
                            }
                        }
                    }
                    Nfc.INS_READ_BINARY -> processReadBinary(command)
                    Nfc.INS_UPDATE_BINARY -> processUpdateBinary(command)
                    else -> {
                        raiseError("Instruction ${command.ins} of $command not supported, returning 6d00")
                        ResponseApdu(Nfc.RESPONSE_STATUS_ERROR_INSTRUCTION_NOT_SUPPORTED_OR_INVALID)
                    }
                }
            } catch (error: Exception) {
                if (error is CancellationException) throw error
                raiseError("Error processing APDU: ${error.message}", error)
                ResponseApdu(Nfc.RESPONSE_STATUS_ERROR_NO_PRECISE_DIAGNOSIS)
            }
        }
        if (Logger.isDebugEnabled) {
            Logger.dHex(TAG, "Response APDU", response.encode().wrapAsByteStringUnsafe())
        }
        return response
    }

    /**
     * Process a deactivation event.
     *
     * @param reason the reason.
     */
    fun processDeactivated(reason: NfcDeactivationReason) {
        if (raisedHandoverComplete || raisedError) {
            return
        } else {
            raiseError("processDeactivated: deactivated with reason $reason")
        }
    }
}

