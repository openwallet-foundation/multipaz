package org.multipaz.testapp

import org.multipaz.compose.presentment.MdocProximityReaderQrSettings
import org.multipaz.compose.presentment.ReaderQrPresentmentActivity
import org.multipaz.mdoc.transport.MdocTransportOptions

class TestAppReaderQrPresentmentActivity : ReaderQrPresentmentActivity() {
    override suspend fun getSettings(): Settings {
        val app = App.getInstance()
        app.initialize()
        return Settings(
            source = app.getPresentmentSource(),
            transportFactory = TestAppConfiguration.mdocTransportFactory,
            readerQrSettings = MdocProximityReaderQrSettings(
                preferredConnectionMethodOrder =
                    app.settingsModel.presentmentNegotiatedHandoverPreferredOrder.value,
                bleDirectL2capEnabled =
                    app.settingsModel.presentmentBleL2CapInEngagementEnabled.value,
                createTransportOptions = MdocTransportOptions(
                    bleUseL2CAP = app.settingsModel.presentmentBleL2CapEnabled.value,
                    bleExportPeripheralAddress =
                        app.settingsModel.presentmentBleExportPeripheralAddress.value,
                    bleUsePeripheralAddress =
                        app.settingsModel.presentmentBleUsePeripheralAddress.value,
                ),
            ),
            requireBluetoothPermissions = !TestAppConfiguration.isUsingExternalBleAdapter.value,
        )
    }
}
