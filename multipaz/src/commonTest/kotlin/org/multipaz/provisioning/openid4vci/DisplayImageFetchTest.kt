package org.multipaz.provisioning.openid4vci

import io.ktor.client.HttpClient
import io.ktor.client.engine.mock.MockEngine
import io.ktor.client.engine.mock.respond
import io.ktor.http.HttpStatusCode
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.delay
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlinx.io.IOException
import kotlinx.io.bytestring.ByteString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonObject
import org.multipaz.crypto.Algorithm
import org.multipaz.provisioning.Display
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

class DisplayImageFetchTest {

    private val parser = JsonParsing("Issuer metadata")

    private val preferences = OpenID4VCIClientPreferences(
        clientId = "client",
        redirectUrl = "https://wallet.example/redirect",
        locales = listOf("en"),
        signingAlgorithms = listOf(Algorithm.ESP256)
    )

    private val png = byteArrayOf(0x89.toByte(), 0x50, 0x4E, 0x47)

    private fun displayElement(logoUri: String): JsonObject = Json.parseToJsonElement("""
        {
          "display": [{
            "name": "Certificate of Residence",
            "locale": "en",
            "logo": {"uri": "$logoUri"},
            "background_image": {"uri": "https://images.example/background.png"}
          }]
        }
    """.trimIndent()).jsonObject

    private fun client() = HttpClient(MockEngine { request ->
        when (request.url.host) {
            // Simulates a host which does not resolve, as for metadata pointing at a placeholder domain.
            "unresolvable.example" -> throw IOException("Unable to resolve host ${request.url.host}")
            "images.example" -> respond(png, HttpStatusCode.OK)
            "slow.example" -> {
                delay(30.seconds)
                respond(png, HttpStatusCode.OK)
            }
            else -> respond("", HttpStatusCode.NotFound)
        }
    })

    @Test
    fun unreachableLogoIsLeftOut() = runTest {
        val display = parser.extractDisplay(
            element = displayElement("https://unresolvable.example/logo.png"),
            httpClient = client(),
            clientPreferences = preferences
        )
        // The display is still parsed and the other image is still fetched.
        assertEquals("Certificate of Residence", display.text)
        assertNull(display.logo)
        assertEquals(ByteString(png), display.backgroundImage)
    }

    @Test
    fun missingLogoIsLeftOut() = runTest {
        val display = parser.extractDisplay(
            element = displayElement("https://other.example/logo.png"),
            httpClient = client(),
            clientPreferences = preferences
        )
        assertNull(display.logo)
        assertEquals(ByteString(png), display.backgroundImage)
    }

    @Test
    fun invalidLogoUriStillFails() = runTest {
        // Only failures to fetch are tolerated; URIs which are not allowed are still rejected.
        assertFailsWith<IllegalStateException> {
            parser.extractDisplay(
                element = displayElement("http://images.example/logo.png"),
                httpClient = client(),
                clientPreferences = preferences
            )
        }
    }

    @Test
    fun logoTimingOutIsLeftOut() = runTest {
        val display = JsonParsing("Issuer metadata", imageFetchTimeout = 100.milliseconds).extractDisplay(
            element = displayElement("https://slow.example/logo.png"),
            httpClient = client(),
            clientPreferences = preferences
        )
        assertEquals("Certificate of Residence", display.text)
        assertNull(display.logo)
        assertEquals(ByteString(png), display.backgroundImage)
    }

    @Test
    fun timeoutOfCallerIsNotAbsorbed() = runTest {
        // The caller's timeout expires while the logo is being fetched, well before the timeout for fetching it.
        // extractDisplay() must stop with the cancellation instead of carrying on without the logo.
        var outcome: Result<Display>? = null
        assertFailsWith<TimeoutCancellationException> {
            withContext(Dispatchers.Default) {
                withTimeout(200.milliseconds) {
                    outcome = runCatching {
                        parser.extractDisplay(
                            element = displayElement("https://slow.example/logo.png"),
                            httpClient = client(),
                            clientPreferences = preferences
                        )
                    }
                }
            }
        }
        assertIs<TimeoutCancellationException>(outcome?.exceptionOrNull())
    }
}
