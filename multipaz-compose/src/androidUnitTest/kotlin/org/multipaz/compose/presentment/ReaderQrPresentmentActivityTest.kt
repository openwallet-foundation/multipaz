package org.multipaz.compose.presentment

import android.app.Application
import androidx.test.core.app.ApplicationProvider
import kotlinx.coroutines.runBlocking
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.multipaz.context.initializeApplication
import org.multipaz.document.buildDocumentStore
import org.multipaz.documenttype.DocumentTypeRepository
import org.multipaz.mdoc.engagement.EngagementType
import org.multipaz.presentment.PresentmentModel
import org.multipaz.presentment.PresentmentProtocol
import org.multipaz.presentment.SimplePresentmentSource
import org.multipaz.securearea.SecureAreaRepository
import org.multipaz.storage.ephemeral.EphemeralStorage
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull

internal class TestReaderQrPresentmentActivity : ReaderQrPresentmentActivity() {
    override suspend fun getSettings(): Settings {
        throw UnsupportedOperationException("Unused in unit tests")
    }
}

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class ReaderQrPresentmentActivityTest {
    private lateinit var source: SimplePresentmentSource

    @Before
    fun setUp() {
        val app = ApplicationProvider.getApplicationContext<Application>()
        initializeApplication(app)
        source = SimplePresentmentSource(
            documentStore = buildDocumentStore(
                storage = EphemeralStorage(),
                secureAreaRepository = SecureAreaRepository.Builder().build(),
            ) {},
            documentTypeRepository = DocumentTypeRepository(),
        )
    }

    @Test
    fun startPresentmentRejectsInvalidAndNullUrisBeforePermissionCheck() {
        val invalidUris = listOf(
            null,
            "",
            "MDOCREADER:AAAA",
            "mdoc:AAAA",
            "mdoc://AAAA",
            "mdocreader:",
            "mdocreader://AAAA",
            "https://example.com",
        )

        for (invalidUri in invalidUris) {
            val activity = Robolectric.buildActivity(TestReaderQrPresentmentActivity::class.java).get()
            runBlocking {
                activity.startPresentment(
                    url = invalidUri,
                    settings = ReaderQrPresentmentActivity.Settings(
                        source = source,
                        requireBluetoothPermissions = true,
                    ),
                )
            }
            val completed = assertIs<PresentmentModel.State.Completed>(activity.presentmentModel.state.value)
            assertIs<IllegalArgumentException>(completed.error)
            assertEquals(PresentmentProtocol.ISO_18013_5_PROXIMITY, completed.telemetry?.protocol)
            assertEquals(EngagementType.READER_QR_CODE, completed.telemetry?.engagementType)
        }
    }

    @Test
    fun startPresentmentAcceptsValidLowercaseReaderQrPrefixIntoPresentment() {
        val activity = Robolectric.buildActivity(TestReaderQrPresentmentActivity::class.java).get()
        runBlocking {
            activity.startPresentment(
                url = "mdocreader:AAAA",
                settings = ReaderQrPresentmentActivity.Settings(
                    source = source,
                    requireBluetoothPermissions = false,
                ),
            )
        }
        val completed = assertIs<PresentmentModel.State.Completed>(activity.presentmentModel.state.value)
        val error = assertNotNull(completed.error)
        assertFalse(error.message.orEmpty().contains("Invalid Reader QR URI:"))
        assertEquals(PresentmentProtocol.ISO_18013_5_PROXIMITY, completed.telemetry?.protocol)
        assertEquals(EngagementType.READER_QR_CODE, completed.telemetry?.engagementType)
    }
}
