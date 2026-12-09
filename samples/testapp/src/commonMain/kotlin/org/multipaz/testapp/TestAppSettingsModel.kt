package org.multipaz.testapp

import org.multipaz.cbor.Cbor
import org.multipaz.cbor.Tstr
import org.multipaz.cbor.toDataItem
import org.multipaz.crypto.EcCurve
import org.multipaz.storage.Storage
import org.multipaz.storage.StorageTable
import org.multipaz.storage.StorageTableSpec
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.io.bytestring.ByteString
import org.multipaz.cbor.Simple
import org.multipaz.cbor.buildCborArray
import org.multipaz.digitalcredentials.DigitalCredentials
import org.multipaz.util.Logger
import kotlin.Boolean

/**
 * A model for settings for samples/testapp.
 *
 * TODO: Port [org.multipaz.testapp.ui.ProvisioningTestScreen] to use this.
 */
class TestAppSettingsModel private constructor(
    private val readOnly: Boolean
) {

    private lateinit var settingsTable: StorageTable

    private var digitalCredentials: DigitalCredentials? = null

    companion object {
        const val MDOC_SIGNATURE_PREFERENCE_TRADITIONAL = "Traditional (EC)"
        const val MDOC_SIGNATURE_PREFERENCE_PQT = "Hybrid (PQ/T)"
        const val MDOC_SIGNATURE_PREFERENCE_PQ = "Post-Quantum (PQ)"
        val MDOC_SIGNATURE_PREFERENCES = listOf(
            MDOC_SIGNATURE_PREFERENCE_TRADITIONAL,
            MDOC_SIGNATURE_PREFERENCE_PQT,
            MDOC_SIGNATURE_PREFERENCE_PQ,
        )

        private val tableSpec = StorageTableSpec(
            name = "TestAppSettings",
            supportPartitions = false,
            supportExpiration = false
        )

        /**
         * Asynchronous construction.
         *
         * @param storage the [Storage] backing the settings.
         * @param readOnly if `false`, won't monitor all the settings and write to storage when they change.
         */
        suspend fun create(
            storage: Storage,
            readOnly: Boolean = false
        ): TestAppSettingsModel {
            val instance = TestAppSettingsModel(readOnly)
            instance.settingsTable = storage.getTable(tableSpec)
            instance.digitalCredentials = TestAppConfiguration.getDigitalCredentials()
            instance.init()
            return instance
        }
    }

    private data class BoundItem<T>(
        val variable: MutableStateFlow<T>,
        val defaultValue: T
    ) {
        fun resetValue() {
            variable.value = defaultValue
        }
    }

    private val boundItems = mutableListOf<BoundItem<*>>()

    private suspend inline fun<reified T> bind(
        variable: MutableStateFlow<T>,
        key: String,
        defaultValue: T
    ) {
        val value = settingsTable.get(key)?.let {
            val dataItem = Cbor.decode(it.toByteArray())
            if (dataItem == Simple.NULL) {
               null
            } else {
                when (T::class) {
                    Boolean::class -> { dataItem.asBoolean as T }
                    String::class -> { dataItem.asTstr as T }
                    List::class -> { dataItem.asArray.map { item -> (item as Tstr).value } as T }
                    Set::class -> { dataItem.asArray.map { item -> (item as Tstr).value }.toSet() as T }
                    EcCurve::class -> { EcCurve.entries.find { it.name == dataItem.asTstr } as T }
                    else -> { throw IllegalStateException("Type not supported") }
                }
            }
        } ?: defaultValue
        variable.value = value

        if (!readOnly) {
            CoroutineScope(Dispatchers.Default).launch {
                variable.asStateFlow().collect { newValue ->
                    val dataItem = if (newValue == null) {
                        Simple.NULL
                    } else {
                        when (T::class) {
                            Boolean::class -> {
                                (newValue as Boolean).toDataItem()
                            }

                            String::class -> {
                                (newValue as String).toDataItem()
                            }

                            List::class -> {
                                buildCborArray {
                                    (newValue as List<*>).forEach { add(Tstr(it as String)) }
                                }
                            }

                            Set::class -> {
                                buildCborArray {
                                    (newValue as Set<*>).forEach { add(Tstr(it as String)) }
                                }
                            }

                            EcCurve::class -> {
                                (newValue as EcCurve).name.toDataItem()
                            }

                            else -> {
                                throw IllegalStateException("Type not supported")
                            }
                        }
                    }
                    if (settingsTable.get(key) == null) {
                        settingsTable.insert(key, ByteString(Cbor.encode(dataItem)))
                    } else {
                        settingsTable.update(key, ByteString(Cbor.encode(dataItem)))
                    }
                }
            }
        }
        boundItems.add(BoundItem(variable, defaultValue))
    }

    fun resetSettings() {
        boundItems.forEach { it.resetValue() }
    }

    // TODO: use something like KSP to avoid having to repeat settings name three times..
    //

    private suspend fun init() {
        bind(presentmentBleCentralClientModeEnabled, "presentmentBleCentralClientModeEnabled", false)
        bind(presentmentBlePeripheralServerModeEnabled, "presentmentBlePeripheralServerModeEnabled", true)
        bind(presentmentNfcDataTransferEnabled, "presentmentNfcDataTransferEnabled", false)
        bind(presentmentSessionEncryptionCurve, "presentmentSessionEncryptionCurve", EcCurve.P256)
        bind(presentmentBleL2CapEnabled, "presentmentBleL2CapEnabled", false)
        bind(presentmentBleL2CapInEngagementEnabled, "presentmentBleL2CapInEngagementEnabled", true)
        bind(presentmentBleExportPeripheralAddress, "presentmentBleExportPeripheralAddress", true)
        bind(presentmentBleUsePeripheralAddress, "presentmentBleUsePeripheralAddress", true)
        bind(presentmentUseNegotiatedHandover, "presentmentUseNegotiatedHandover", true)
        bind(presentmentNfcCceOnlyAllowNfc, "presentmentNfcCceOnlyAllowNfc", false)
        val legacyPrefixMigrations = mapOf(
            "ble:central_l2cap_mode:" to "ble:direct_l2cap_central:",
            "ble:peripheral_l2cap_mode:" to "ble:direct_l2cap_peripheral:",
            "ble:central_client_mode:" to "ble:gatt_central:",
            "ble:peripheral_server_mode:" to "ble:gatt_peripheral:",
        )
        val defaultHandoverOrder = listOf(
            "ble:direct_l2cap_central:",
            "ble:direct_l2cap_peripheral:",
            "ble:gatt_central:",
            "ble:gatt_peripheral:",
            "nfc:"
        )
        bind(
            presentmentNegotiatedHandoverPreferredOrder,
            "presentmentNegotiatedHandoverPreferredOrder",
            defaultHandoverOrder
        )
        val migratedHandoverOrder = presentmentNegotiatedHandoverPreferredOrder.value
            .map { legacyPrefixMigrations[it] ?: it }
            .distinct()
        val missingHandoverPrefixes = defaultHandoverOrder.filter {
            it !in migratedHandoverOrder
        }
        val finalHandoverOrder = missingHandoverPrefixes + migratedHandoverOrder.filter {
            it in defaultHandoverOrder
        }
        if (finalHandoverOrder != presentmentNegotiatedHandoverPreferredOrder.value) {
            presentmentNegotiatedHandoverPreferredOrder.value = finalHandoverOrder
        }
        bind(presentmentShowConsentPrompt, "presentmentShowConsentPrompt", true)
        bind(presentmentUseEmbeddedBiometricPrompt, "presentmentUseEmbeddedBiometricPrompt", true)
        bind(presentmentShowRequestInDetails, "presentmentShowRequestInDetails", false)
        bind(presentmentUseTransactionDataRenderers, "presentmentUseTransactionDataRenderers", false)
        bind(presentmentRequireAuthentication, "presentmentRequireAuthentication", true)
        bind(presentmentPreferSignatureToKeyAgreement, "presentmentPreferSignatureToKeyAgreement", false)
        bind(presentmentMdocSignaturePreference, "presentmentMdocSignaturePreference", MDOC_SIGNATURE_PREFERENCE_TRADITIONAL)
        bind(presentmentFaceMatcher, "presentmentFaceMatcher", "MobileFaceNet")

        bind(readerBleCentralClientModeEnabled, "readerBleCentralClientModeEnabled", true)
        bind(readerBlePeripheralServerModeEnabled, "readerBlePeripheralServerModeEnabled", true)
        bind(readerNfcDataTransferEnabled, "readerNfcDataTransferEnabled", true)
        bind(readerSessionEncryptionCurve, "readerSessionEncryptionCurve", EcCurve.P256)
        bind(readerBleL2CapEnabled, "readerBleL2CapEnabled", false)
        bind(readerBleL2CapInEngagementEnabled, "readerBleL2CapInEngagementEnabled", true)
        bind(readerBleExportPeripheralAddress, "readerBleExportPeripheralAddress", true)
        bind(readerBleUsePeripheralAddress, "readerBleUsePeripheralAddress", true)
        bind(readerAutomaticallySelectTransport, "readerAutomaticallySelectTransport", false)
        bind(readerAllowMultipleRequests, "readerAllowMultipleRequests", false)
        bind(readerLastSelectedRequestId, "readerLastSelectedRequestId", null)
        bind(readerIssuerIdentifiers, "readerIssuerIdentifiers", "")
        bind(readerUniqueDocSetRequired, "readerUniqueDocSetRequired", true)
        bind(readerForceVersion10, "readerForceVersion10", false)

        bind(cloudSecureAreaUrl, "cloudSecureAreaUrl", CSA_URL_DEFAULT)
        bind(dcApiProtocols, "dcApiProtocols", digitalCredentials?.supportedProtocols ?: emptySet())
        bind(dcApiCreateProtocols, "dcApiCreateProtocols", TestAppConfiguration.supportedCreateProtocols)
        bind(dcRequestIssuerIdentifiers, "dcRequestIssuerIdentifiers", "")
        bind(dcRequestLastSelectedRequestId, "dcRequestLastSelectedRequestId", null)
        bind(dcRequestUniqueDocSetRequired, "dcRequestUniqueDocSetRequired", true)
        bind(dcRequestMultiple, "dcRequestMultiple", false)

        bind(cryptoPreferBouncyCastle, "cryptoForceBouncyCastle", false)

        bind(observeModeEnabled, "observeModeEnabled", false)
        bind(observeModeEmitPollingFramesAsReader, "observeModeEmitPollingFramesAsReader", false)

        bind(nciNfcEnabled, "nciNfcEnabled", false)
        bind(nciI2cDevicePath, "nciI2cDevicePath", "/dev/i2c-1")
        bind(nciI2cAddress, "nciI2cAddress", "0x28")
        bind(nciGpioChipPath, "nciGpioChipPath", "/dev/gpiochip0")
        bind(nciIrqGpioPin, "nciIrqGpioPin", "23")
        bind(nciVenGpioPin, "nciVenGpioPin", "24")

        bind(androidBleUsbAdapterId, "androidBleUsbAdapterId", "")
        bind(androidBleUsbAdapterName, "androidBleUsbAdapterName", "")

        bind(currentlyFocusedDocumentId, "currentlyFocusedDocumentId", "")

        bind(signRequest, "signRequest", true)

        bind(loggingDebugEnabled, "loggingDebugEnabled", false)
        Logger.isDebugEnabled = loggingDebugEnabled.value
        CoroutineScope(Dispatchers.Default).launch {
            loggingDebugEnabled.collect { enabled ->
                Logger.isDebugEnabled = enabled
            }
        }
    }

    val presentmentBleCentralClientModeEnabled = MutableStateFlow<Boolean>(false)
    val presentmentBlePeripheralServerModeEnabled = MutableStateFlow<Boolean>(false)
    val presentmentNfcDataTransferEnabled = MutableStateFlow<Boolean>(false)
    val presentmentSessionEncryptionCurve = MutableStateFlow<EcCurve>(EcCurve.P256)
    val presentmentBleL2CapEnabled = MutableStateFlow<Boolean>(false)
    val presentmentBleL2CapInEngagementEnabled = MutableStateFlow<Boolean>(false)
    val presentmentBleExportPeripheralAddress = MutableStateFlow<Boolean>(true)
    val presentmentBleUsePeripheralAddress = MutableStateFlow<Boolean>(true)
    val presentmentUseNegotiatedHandover = MutableStateFlow<Boolean>(false)
    val presentmentNfcCceOnlyAllowNfc = MutableStateFlow<Boolean>(false)
    val presentmentNegotiatedHandoverPreferredOrder = MutableStateFlow<List<String>>(listOf())
    val presentmentShowConsentPrompt = MutableStateFlow<Boolean>(false)
    val presentmentUseEmbeddedBiometricPrompt = MutableStateFlow<Boolean>(true)
    val presentmentShowRequestInDetails = MutableStateFlow<Boolean>(false)
    val presentmentUseTransactionDataRenderers = MutableStateFlow<Boolean>(false)
    val presentmentRequireAuthentication = MutableStateFlow<Boolean>(false)
    val presentmentPreferSignatureToKeyAgreement = MutableStateFlow<Boolean>(false)
    val presentmentMdocSignaturePreference = MutableStateFlow<String>(MDOC_SIGNATURE_PREFERENCE_TRADITIONAL)
    val presentmentFaceMatcher = MutableStateFlow<String>("MobileFaceNet")

    val readerBleCentralClientModeEnabled = MutableStateFlow<Boolean>(false)
    val readerBlePeripheralServerModeEnabled = MutableStateFlow<Boolean>(false)
    val readerNfcDataTransferEnabled = MutableStateFlow<Boolean>(false)
    val readerSessionEncryptionCurve = MutableStateFlow<EcCurve>(EcCurve.P256)
    val readerBleL2CapEnabled = MutableStateFlow<Boolean>(false)
    val readerBleL2CapInEngagementEnabled = MutableStateFlow<Boolean>(false)
    val readerBleExportPeripheralAddress = MutableStateFlow<Boolean>(true)
    val readerBleUsePeripheralAddress = MutableStateFlow<Boolean>(true)
    val readerAutomaticallySelectTransport = MutableStateFlow<Boolean>(false)
    val readerAllowMultipleRequests = MutableStateFlow<Boolean>(false)
    val readerLastSelectedRequestId = MutableStateFlow<String?>(null)
    val readerIssuerIdentifiers = MutableStateFlow<String>("")
    val readerUniqueDocSetRequired = MutableStateFlow<Boolean>(true)
    val readerForceVersion10 = MutableStateFlow<Boolean>(false)

    val cloudSecureAreaUrl = MutableStateFlow<String>(CSA_URL_DEFAULT)
    val dcApiProtocols = MutableStateFlow<Set<String>>(emptySet())
    val dcApiCreateProtocols = MutableStateFlow<Set<String>>(emptySet())
    val dcRequestIssuerIdentifiers = MutableStateFlow<String>("")
    val dcRequestLastSelectedRequestId = MutableStateFlow<String?>(null)
    val dcRequestUniqueDocSetRequired = MutableStateFlow<Boolean>(true)
    val dcRequestMultiple = MutableStateFlow<Boolean>(false)

    val cryptoPreferBouncyCastle = MutableStateFlow<Boolean>(false)

    val observeModeEnabled = MutableStateFlow<Boolean>(false)
    val observeModeEmitPollingFramesAsReader = MutableStateFlow<Boolean>(false)

    val nciNfcEnabled = MutableStateFlow<Boolean>(false)
    val nciI2cDevicePath = MutableStateFlow<String>("/dev/i2c-1")
    val nciI2cAddress = MutableStateFlow<String>("0x28")
    val nciGpioChipPath = MutableStateFlow<String>("/dev/gpiochip0")
    val nciIrqGpioPin = MutableStateFlow<String>("23")
    val nciVenGpioPin = MutableStateFlow<String>("24")

    val androidBleUsbAdapterId = MutableStateFlow<String>("")
    val androidBleUsbAdapterName = MutableStateFlow<String>("")

    val currentlyFocusedDocumentId = MutableStateFlow<String>("")
    val signRequest = MutableStateFlow<Boolean>(true)

    val loggingDebugEnabled = MutableStateFlow<Boolean>(false)
}

// Default to our open CSA, where "open" means it'll work with even unlocked bootloaders
// and any application signing key.
//
private val CSA_URL_DEFAULT: String = "https://csa.multipaz.org/open"
