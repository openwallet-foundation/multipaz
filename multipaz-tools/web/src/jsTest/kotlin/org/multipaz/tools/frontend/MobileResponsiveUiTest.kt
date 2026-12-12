@file:OptIn(
    kotlin.time.ExperimentalTime::class,
    kotlin.js.ExperimentalWasmJsInterop::class,
)

package org.multipaz.tools.frontend

import emotion.react.css
import kotlinx.browser.document
import kotlinx.browser.window
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.async
import kotlinx.coroutines.await
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.runTest
import kotlinx.io.bytestring.ByteString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.multipaz.asn1.ASN1Integer
import org.multipaz.cbor.Bstr
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.RawCbor
import org.multipaz.cbor.Simple
import org.multipaz.cbor.Tagged
import org.multipaz.cbor.Tstr
import org.multipaz.cbor.buildCborArray
import org.multipaz.cbor.buildCborMap
import org.multipaz.cbor.toDataItem
import org.multipaz.claim.JsonClaim
import org.multipaz.cose.Cose
import org.multipaz.cose.CoseNumberLabel
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.X500Name
import org.multipaz.crypto.X509CertChain
import org.multipaz.document.buildDocumentStore
import org.multipaz.documenttype.knowntypes.DrivingLicense
import org.multipaz.documenttype.knowntypes.EUPersonalID
import org.multipaz.mdoc.credential.KeyBoundMdocCredential
import org.multipaz.mdoc.engagement.DeviceEngagement
import org.multipaz.mdoc.engagement.ReaderEngagement
import org.multipaz.mdoc.engagement.buildDeviceEngagement
import org.multipaz.mdoc.issuersigned.buildIssuerNamespaces
import org.multipaz.mdoc.mso.MobileSecurityObject
import org.multipaz.mdoc.response.DeviceResponse
import org.multipaz.mdoc.response.MdocDocument
import org.multipaz.mdoc.response.buildDeviceResponse
import org.multipaz.mdoc.role.MdocRole
import org.multipaz.mdoc.sessionencryption.SessionEncryption
import org.multipaz.mdoc.util.MdocUtil
import org.multipaz.request.MdocRequestedClaim
import org.multipaz.securearea.CreateKeySettings
import org.multipaz.securearea.SecureAreaRepository
import org.multipaz.securearea.software.SoftwareSecureArea
import org.multipaz.storage.ephemeral.EphemeralStorage
import org.multipaz.tools.frontend.verifier.AnnexAInvocationModal
import org.multipaz.tools.frontend.verifier.AnnexAPhase
import org.multipaz.tools.frontend.verifier.DataElementConfig
import org.multipaz.tools.frontend.verifier.DeviceRequestConfig
import org.multipaz.tools.frontend.verifier.DocRequestConfig
import org.multipaz.tools.frontend.verifier.Iso180135VerifierComponent
import org.multipaz.tools.frontend.verifier.MAX_CONSECUTIVE_POLL_NETWORK_ERRORS
import org.multipaz.tools.frontend.verifier.NamespaceConfig
import org.multipaz.tools.frontend.verifier.ResultViewerPanel
import org.multipaz.tools.frontend.verifier.SelectRequestStep
import org.multipaz.tools.frontend.verifier.VerifierResponseResult
import org.multipaz.tools.frontend.verifier.VerifierTransport
import org.multipaz.tools.frontend.verifier.createVerifierDocTypeRepository
import org.multipaz.tools.frontend.verifier.fetchRelayPollWithRetry
import org.multipaz.tools.frontend.verifier.generateSelfSignedReaderKey
import org.multipaz.tools.frontend.verifier.isRetryablePollException
import org.multipaz.tools.frontend.verifier.isRetryablePollHttpStatus
import org.multipaz.tools.frontend.verifier.openid4vp.OpenId4VpClaimDraft
import org.multipaz.tools.frontend.verifier.openid4vp.OpenId4VpCredentialFormat
import org.multipaz.tools.frontend.verifier.openid4vp.OpenId4VpCredentialQueryDraft
import org.multipaz.tools.frontend.verifier.openid4vp.OpenId4VpPreparedLiveSession
import org.multipaz.tools.frontend.verifier.openid4vp.OpenId4VpRequestAuthMode
import org.multipaz.tools.frontend.verifier.openid4vp.OpenId4VpRequestDraft
import org.multipaz.tools.frontend.verifier.openid4vp.OpenId4VpResultViewerPanel
import org.multipaz.tools.frontend.verifier.openid4vp.OpenId4VpSelectRequestStep
import org.multipaz.tools.frontend.verifier.openid4vp.OpenId4VpSessionEncryptionKey
import org.multipaz.tools.frontend.verifier.openid4vp.OpenId4VpTransportMode
import org.multipaz.tools.frontend.verifier.openid4vp.OpenId4VpUriRequestPassingMode
import org.multipaz.tools.frontend.verifier.openid4vp.OpenId4VpVerificationResult
import org.multipaz.tools.frontend.verifier.openid4vp.OpenId4VpVerificationStatus
import org.multipaz.tools.frontend.verifier.openid4vp.OpenId4VpVerifiedCredentialResult
import org.multipaz.tools.frontend.verifier.openid4vp.OpenId4VpVerifierComponent
import org.multipaz.tools.frontend.verifier.openid4vp.buildOpenId4VpAuthorizationRequest
import org.multipaz.tools.frontend.verifier.openid4vp.createOpenId4VpUriSchemeModalComponent
import org.multipaz.tools.frontend.verifier.openid4vp.draftToDcqlQuery
import org.multipaz.tools.frontend.verifier.openid4vp.runOpenId4VpRelaySession
import org.multipaz.tools.frontend.verifier.pollRetryBackoff
import org.multipaz.tools.frontend.verifier.runAnnexARelaySession
import org.multipaz.tools.frontend.verifier.waitForRetryOrVisibility
import org.multipaz.trustmanagement.TrustResult
import org.multipaz.util.fromBase64Url
import org.multipaz.util.toBase64Url
import org.multipaz.verification.JsonVerifiedPresentation
import org.multipaz.verification.VerifierIdentity
import org.w3c.dom.HTMLAnchorElement
import org.w3c.dom.HTMLButtonElement
import org.w3c.dom.HTMLInputElement
import org.w3c.dom.HTMLSelectElement
import org.w3c.dom.Node
import org.w3c.dom.events.Event
import org.w3c.fetch.Headers
import org.w3c.fetch.Request
import org.w3c.fetch.RequestInit
import org.w3c.fetch.Response
import org.w3c.fetch.ResponseInit
import react.FC
import react.Props
import react.create
import react.dom.client.createRoot
import react.dom.html.ReactHTML.div
import web.cssom.Display
import web.cssom.Padding
import web.cssom.px
import web.dom.Element
import kotlin.js.Promise
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Clock
import kotlin.time.Duration
import kotlin.time.Duration.Companion.days
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds
import kotlin.time.Instant

private class MutableClock(private var currentMs: Long) : Clock {
    override fun now(): Instant = Instant.fromEpochMilliseconds(currentMs)
    fun advanceTo(epochMs: Long) {
        currentMs = epochMs
    }
}

private fun makeResponse(body: String?, status: Short): Response {
    val respInit = js("({})").unsafeCast<ResponseInit>()
    respInit.status = status
    return if (body == null) {
        Response(null, respInit)
    } else {
        Response(body, respInit)
    }
}

private fun makeTypeError(message: String): Throwable =
    js("new TypeError(message)").unsafeCast<Throwable>()

private suspend fun awaitTick(ms: Int = 40) {
    Promise<Unit> { resolve, _ ->
        window.setTimeout({ resolve(Unit) }, ms)
    }.await()
}

private fun findButtonByText(
    root: org.w3c.dom.Element,
    predicate: (HTMLButtonElement) -> Boolean,
): HTMLButtonElement? {
    val btns = root.querySelectorAll("button")
    for (i in 0 until btns.length) {
        val btn = btns.item(i) as? HTMLButtonElement ?: continue
        if (predicate(btn)) return btn
    }
    return null
}

private fun findInputByPlaceholder(
    root: org.w3c.dom.Element,
    placeholderSubstring: String,
): HTMLInputElement? {
    val inputs = root.querySelectorAll("input")
    for (i in 0 until inputs.length) {
        val inp = inputs.item(i) as? HTMLInputElement ?: continue
        if (inp.placeholder.contains(placeholderSubstring)) return inp
    }
    return null
}

private fun triggerControlledInput(input: HTMLInputElement, newVal: String) {
    val inpDyn: dynamic = input
    js(
        "var d = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, 'value');" +
            "d.set.call(inpDyn, newVal);" +
            "inpDyn.dispatchEvent(new Event('input', { bubbles: true }));" +
            "inpDyn.dispatchEvent(new Event('change', { bubbles: true }));"
    )
}

private fun triggerControlledSelect(select: HTMLSelectElement, newVal: String) {
    val selDyn: dynamic = select
    js(
        "var d = Object.getOwnPropertyDescriptor(window.HTMLSelectElement.prototype, 'value');" +
            "d.set.call(selDyn, newVal);" +
            "selDyn.dispatchEvent(new Event('change', { bubbles: true }));"
    )
}

private fun createPhoneMatchMedia(): (String) -> dynamic = { query ->
    val maxPx = Regex("""max-width:\s*(\d+)px""").find(query)?.groupValues?.getOrNull(1)?.toIntOrNull()
    val matches = maxPx != null && maxPx >= COMPACT_PHONE_BREAKPOINT_PX
    val mql = js("({})")
    mql.matches = matches
    mql.media = query
    mql.addEventListener = { _: String, _: dynamic -> Unit }
    mql.removeEventListener = { _: String, _: dynamic -> Unit }
    mql.addListener = { _: dynamic -> Unit }
    mql.removeListener = { _: dynamic -> Unit }
    mql
}

private fun setDocumentVisibilityState(stateBox: Array<String>) {
    js(
        "Object.defineProperty(document, 'visibilityState', {" +
            " configurable: true, get: function() { return stateBox[0]; } })"
    )
}

private fun restoreDocumentVisibilityState(origDescriptor: dynamic) {
    if (origDescriptor != undefined && origDescriptor != null) {
        js("Object.defineProperty(document, 'visibilityState', origDescriptor)")
    } else {
        js("delete document.visibilityState")
    }
}

class MobileResponsiveUiTest {

    @Test
    fun testRelayPollResilienceUnitPositiveAndNegative() = runTest {
        // Status codes: transient gateway/rate-limit retry vs fatal fast-fail
        for (transientCode in listOf(408, 429, 502, 503, 504)) {
            assertTrue(isRetryablePollHttpStatus(transientCode), "Expected $transientCode to be retryable")
        }
        for (fatalCode in listOf(200, 204, 400, 401, 403, 404, 410, 500)) {
            assertFalse(isRetryablePollHttpStatus(fatalCode), "Expected $fatalCode NOT to be retryable")
        }

        // Exception classification
        assertTrue(isRetryablePollException(makeTypeError("Failed to fetch")))
        assertTrue(isRetryablePollException(RuntimeException("Transient socket drop")))
        assertFalse(isRetryablePollException(CancellationException("cancelled")))
        assertFalse(isRetryablePollException(AssertionError("fatal")))
        assertFalse(isRetryablePollException(IllegalStateException("protocol state")))
        assertFalse(isRetryablePollException(IllegalArgumentException("bad arg")))

        // Bounded backoff progression: 500ms, 1000ms, 2000ms, 3000ms, capped at 3000ms
        assertEquals(500.milliseconds, pollRetryBackoff(1))
        assertEquals(1000.milliseconds, pollRetryBackoff(2))
        assertEquals(2000.milliseconds, pollRetryBackoff(3))
        assertEquals(3000.milliseconds, pollRetryBackoff(4))
        assertEquals(3000.milliseconds, pollRetryBackoff(9))

        val originalFetch = window.asDynamic().fetch
        try {
            // Positive: recovers from TypeError, HTTP 503, HTTP 429 before returning HTTP 200
            var attempt = 0
            val recordedDelays = mutableListOf<Duration>()
            var noticesCount = 0
            window.asDynamic().fetch = { _: dynamic, init: dynamic ->
                val reqInit = init.unsafeCast<RequestInit>()
                assertEquals("GET", reqInit.method)
                attempt++
                when (attempt) {
                    1 -> Promise.reject(makeTypeError("Failed to fetch"))
                    2 -> Promise.resolve(makeResponse("gateway", 503))
                    3 -> Promise.resolve(makeResponse("rate limit", 429))
                    else -> Promise.resolve(makeResponse("""{"ok":true}""", 200))
                }
            }
            val recovered = fetchRelayPollWithRetry(
                url = "/api/test/poll",
                headers = Headers().apply { set("Authorization", "Bearer tok") },
                expiresAtEpochMs = 9_999_999_999_999L,
                isCancelled = { false },
                retryDelay = { d -> recordedDelays += d },
                onRetryNotice = { noticesCount++ },
            )
            assertNotNull(recovered)
            assertEquals(200, recovered.statusCode)
            assertTrue(recovered.ok)
            assertEquals("""{"ok":true}""", recovered.body)
            assertEquals(4, attempt)
            assertEquals(1, noticesCount)
            assertEquals(listOf(500.milliseconds, 1000.milliseconds, 2000.milliseconds), recordedDelays)

            // Positive: HTTP 204 returns empty body without reading stream
            window.asDynamic().fetch = { _: dynamic, _: dynamic ->
                Promise.resolve(makeResponse(null, 204))
            }
            val noContent = fetchRelayPollWithRetry(
                url = "/api/test/poll",
                headers = Headers(),
                expiresAtEpochMs = 9_999_999_999_999L,
                isCancelled = { false },
                retryDelay = {},
            )
            assertNotNull(noContent)
            assertEquals(204, noContent.statusCode)
            assertTrue(noContent.ok)
            assertEquals("", noContent.body)

            // Negative: non-retryable HTTP 401, 404, 410, 500 fast-fail in 1 attempt with 0 retries
            for (nonRetryable in listOf(401, 404, 410, 500)) {
                var calls = 0
                var delays = 0
                window.asDynamic().fetch = { _: dynamic, _: dynamic ->
                    calls++
                    Promise.resolve(makeResponse("""{"error":"fatal_$nonRetryable"}""", nonRetryable.toShort()))
                }
                val res = fetchRelayPollWithRetry(
                    url = "/api/test/poll",
                    headers = Headers(),
                    expiresAtEpochMs = 9_999_999_999_999L,
                    isCancelled = { false },
                    retryDelay = { delays++ },
                )
                assertNotNull(res)
                assertEquals(nonRetryable, res.statusCode)
                assertFalse(res.ok)
                assertEquals(1, calls, "HTTP $nonRetryable must not be retried")
                assertEquals(0, delays, "HTTP $nonRetryable must not sleep for retry")
            }

            // Negative: aborts after MAX_CONSECUTIVE_POLL_NETWORK_ERRORS
            var totalFailures = 0
            var backoffCalls = 0
            window.asDynamic().fetch = { _: dynamic, _: dynamic ->
                totalFailures++
                Promise.reject(makeTypeError("Network lost"))
            }
            assertFailsWith<Throwable> {
                fetchRelayPollWithRetry(
                    url = "/api/test/poll",
                    headers = Headers(),
                    expiresAtEpochMs = 9_999_999_999_999L,
                    isCancelled = { false },
                    retryDelay = { backoffCalls++ },
                )
            }
            assertEquals(MAX_CONSECUTIVE_POLL_NETWORK_ERRORS, totalFailures)
            assertEquals(MAX_CONSECUTIVE_POLL_NETWORK_ERRORS - 1, backoffCalls)

            // Negative: aborts immediately when expiresAtEpochMs has elapsed
            val testClock = MutableClock(5_000L)
            var expiredCalls = 0
            var expiredDelays = 0
            window.asDynamic().fetch = { _: dynamic, _: dynamic ->
                expiredCalls++
                testClock.advanceTo(10_000L)
                Promise.reject(makeTypeError("Backgrounded past expiry"))
            }
            assertFailsWith<Throwable> {
                fetchRelayPollWithRetry(
                    url = "/api/test/poll",
                    headers = Headers(),
                    expiresAtEpochMs = 10_000L,
                    isCancelled = { false },
                    retryDelay = { expiredDelays++ },
                    clock = testClock,
                )
            }
            assertEquals(1, expiredCalls)
            assertEquals(0, expiredDelays)
        } finally {
            window.asDynamic().fetch = originalFetch
        }
    }

    @Test
    fun testWaitForRetryOrVisibilityWakesOnVisibleAndRemovesListener() = runTest {
        val origVisibilityDesc = js("Object.getOwnPropertyDescriptor(document, 'visibilityState')")
        val origAdd = document.asDynamic().addEventListener
        val origRemove = document.asDynamic().removeEventListener
        val visibilityState = arrayOf("hidden")
        var activeVisListeners = 0

        try {
            setDocumentVisibilityState(visibilityState)
            document.asDynamic().addEventListener = { type: String, listener: dynamic, options: dynamic ->
                if (type == "visibilitychange") activeVisListeners++
                origAdd.call(document, type, listener, options)
            }
            document.asDynamic().removeEventListener = { type: String, listener: dynamic, options: dynamic ->
                if (type == "visibilitychange") activeVisListeners--
                origRemove.call(document, type, listener, options)
            }

            // 1. Wakes early when tab becomes visible
            val waitJob = async { waitForRetryOrVisibility(30.seconds) }
            awaitTick(30)
            assertFalse(waitJob.isCompleted, "Should still be suspended while tab is hidden")
            assertEquals(1, activeVisListeners, "Expected 1 visibilitychange listener registered")

            visibilityState[0] = "visible"
            document.dispatchEvent(Event("visibilitychange"))
            waitJob.await()
            assertEquals(0, activeVisListeners, "Expected visibilitychange listener to be removed on resume")

            // 2. Removes listener on coroutine cancellation
            visibilityState[0] = "hidden"
            val cancelJob = launch { waitForRetryOrVisibility(30.seconds) }
            awaitTick(30)
            assertEquals(1, activeVisListeners)
            cancelJob.cancel()
            cancelJob.join()
            assertEquals(0, activeVisListeners, "Expected visibilitychange listener to be removed on cancel")
        } finally {
            document.asDynamic().addEventListener = origAdd
            document.asDynamic().removeEventListener = origRemove
            restoreDocumentVisibilityState(origVisibilityDesc)
        }
    }

    @Test
    fun testOpenId4VpAndAnnexARelaySessionsRecoverFromBackgroundPausesAndFailFast() = runTest {
        val readerKey = generateSelfSignedReaderKey(
            id = "resilience-r1",
            label = "Resilience Reader",
            algorithm = Algorithm.ESP256,
            dnsName = "verifier.example.org",
        )
        val identity = VerifierIdentity(
            key = AsymmetricKey.X509CertifiedExplicit(readerKey.certChain, readerKey.privateKey),
            clientId = "x509_san_dns:verifier.example.org",
        )
        val origin = "https://verifier.example.org"
        val originalFetch = window.asDynamic().fetch

        try {
            // ---------- Part A: OpenID4VP REQUEST_URI_POST recovers before and after request_uri_post ----------
            val postDraft = OpenId4VpRequestDraft(
                credentials = listOf(
                    OpenId4VpCredentialQueryDraft(
                        id = "pid",
                        format = OpenId4VpCredentialFormat.DC_SD_JWT,
                        vctValues = listOf(EUPersonalID.EUPID_VCT),
                        claims = listOf(OpenId4VpClaimDraft("given_name", listOf("given_name"))),
                    )
                ),
                transportMode = OpenId4VpTransportMode.URI_SCHEME,
                authMode = OpenId4VpRequestAuthMode.SIGNED,
                uriRequestPassingMode = OpenId4VpUriRequestPassingMode.REQUEST_URI_POST,
                uriScheme = "openid4vp",
                encryptResponse = true,
            )

            suspend fun buildOpenId4VpSession(
                responseUri: String,
                onRelease: suspend () -> Unit = {},
            ): OpenId4VpPreparedLiveSession {
                val encKey = Crypto.createEcPrivateKey(EcCurve.P256)
                val authReq = buildOpenId4VpAuthorizationRequest(
                    draft = postDraft,
                    dcqlQuery = draftToDcqlQuery(postDraft),
                    nonce = "nonce-res-1",
                    state = "state-res-1",
                    origin = origin,
                    responseUri = responseUri,
                    responseEncryptionPublicKey = encKey.publicKey,
                    responseEncryptionKeyId = "enc-res-1",
                    signerIdentities = listOf(identity),
                )
                return OpenId4VpPreparedLiveSession(
                    authorizationRequest = authReq,
                    signerIdentity = identity,
                    encryptionPrivateKeys = listOf(
                        OpenId4VpSessionEncryptionKey("enc-res-1", "enc-res-1", encKey)
                    ),
                    releaseSigningKeys = onRelease,
                )
            }

            var vpPollAttempt = 0
            val vpMethodsCalled = mutableListOf<String>()
            val vpPhases = mutableListOf<String>()
            var vpResponseParams: Map<String, String>? = null
            window.asDynamic().fetch = { input: dynamic, init: dynamic ->
                val url = input.toString()
                val reqUrl = if (url.startsWith("http")) url else "$origin$url"
                val req = if (init == null || init == undefined) Request(reqUrl) else Request(reqUrl, init.unsafeCast<RequestInit>())
                vpMethodsCalled += "${req.method} $url"
                when {
                    req.method == "POST" && url == "/api/openid4vp/sessions" ->
                        Promise.resolve(
                            makeResponse(
                                """{"sessionId":"sess_vp_pause","browserToken":"tok_vp_pause","expiresAtEpochMs":9999999999999}""",
                                201,
                            )
                        )
                    req.method == "GET" && url == "/api/openid4vp/sessions/sess_vp_pause/poll" -> {
                        vpPollAttempt++
                        when (vpPollAttempt) {
                            1 -> Promise.reject(makeTypeError("Failed to fetch")) // Pause BEFORE request_uri_post
                            2 -> Promise.resolve(
                                makeResponse(
                                    """{"event":{"eventId":"ev_1","kind":"request_uri_post","receivedAtEpochMs":1000,"walletMetadata":null,"walletNonce":"wn-1","rawPostParams":{"wallet_nonce":"wn-1"}}}""",
                                    200,
                                )
                            )
                            3 -> Promise.reject(makeTypeError("Failed to fetch")) // Pause AFTER request_uri_post
                            else -> Promise.resolve(
                                makeResponse(
                                    """{"event":{"eventId":"ev_2","kind":"direct_post_response","receivedAtEpochMs":1001,"responseParams":{"response":"jwe.resumed"}}}""",
                                    200,
                                )
                            )
                        }
                    }
                    req.method == "POST" && url == "/api/openid4vp/sessions/sess_vp_pause/request-object" ->
                        Promise.resolve(makeResponse(null, 204))
                    req.method == "DELETE" && url == "/api/openid4vp/sessions/sess_vp_pause" ->
                        Promise.resolve(makeResponse(null, 204))
                    else -> error("Unexpected OpenID4VP fetch: ${req.method} $url")
                }
            }

            runOpenId4VpRelaySession(
                draft = postDraft,
                origin = origin,
                isCancelled = { false },
                onPhaseChange = { vpPhases += it },
                onLaunchUri = {},
                onTrace = {},
                onError = { error("Unexpected OpenID4VP error: $it") },
                onPrepareRequest = { uri -> buildOpenId4VpSession(uri) },
                onResponseReceived = { params, _, encKeys, _ ->
                    vpResponseParams = params
                    encKeys.forEach { it.privateKey.close() }
                },
                retryDelay = {},
            )

            assertEquals(mapOf("response" to "jwe.resumed"), vpResponseParams)
            // Must NOT DELETE prematurely before final response
            val deleteCount = vpMethodsCalled.count { it.startsWith("DELETE ") }
            assertEquals(1, deleteCount)
            assertTrue(vpMethodsCalled.last().startsWith("DELETE "))
            // Second reconnect must restore response_uri waiting phase (not initial scan phase!)
            val postNegotiatePhases = vpPhases.dropWhile { it != "Negotiating request_uri POST with wallet..." }
            assertEquals(
                listOf(
                    "Negotiating request_uri POST with wallet...",
                    "Waiting for wallet response at response_uri...",
                    "Connection paused while switching apps; reconnecting...",
                    "Waiting for wallet response at response_uri...",
                ),
                postNegotiatePhases,
            )

            // ---------- Part B: OpenID4VP negative fast-fail (401/404/410/500) + max retries ----------
            for (fatalStatus in listOf(401, 404, 410, 500)) {
                var pollCalls = 0
                var deleteCalled = false
                var releaseCalled = false
                var errMsg = ""
                var prepared: OpenId4VpPreparedLiveSession? = null
                window.asDynamic().fetch = { input: dynamic, init: dynamic ->
                    val url = input.toString()
                    val req = if (init == null || init == undefined) Request("$origin$url") else Request("$origin$url", init.unsafeCast<RequestInit>())
                    when {
                        req.method == "POST" && url == "/api/openid4vp/sessions" ->
                            Promise.resolve(makeResponse("""{"sessionId":"sess_vp_$fatalStatus","browserToken":"tok","expiresAtEpochMs":9999999999999}""", 201))
                        req.method == "GET" && url.endsWith("/poll") -> {
                            pollCalls++
                            Promise.resolve(makeResponse("""{"error":"err_$fatalStatus"}""", fatalStatus.toShort()))
                        }
                        req.method == "DELETE" -> {
                            deleteCalled = true
                            Promise.resolve(makeResponse(null, 204))
                        }
                        else -> error("Unexpected request: ${req.method} $url")
                    }
                }
                runOpenId4VpRelaySession(
                    draft = postDraft,
                    origin = origin,
                    isCancelled = { false },
                    onPhaseChange = {},
                    onLaunchUri = {},
                    onTrace = {},
                    onError = { errMsg = it },
                    onPrepareRequest = { uri -> buildOpenId4VpSession(uri) { releaseCalled = true }.also { prepared = it } },
                    onResponseReceived = { _, _, encKeys, _ -> encKeys.forEach { it.privateKey.close() } },
                    retryDelay = {},
                )
                assertEquals(1, pollCalls, "OpenID4VP poll HTTP $fatalStatus must fast-fail")
                assertEquals("Relay poll terminated (HTTP $fatalStatus)", errMsg)
                assertTrue(deleteCalled, "Expected DELETE cleanup for HTTP $fatalStatus")
                assertTrue(releaseCalled, "Expected releaseSigningKeys cleanup for HTTP $fatalStatus")
                assertTrue(prepared!!.encryptionPrivateKeys.all { it.privateKey.isDestroyed })
            }

            var vpMaxPollCount = 0
            var vpMaxDelete = false
            var vpMaxErr = ""
            window.asDynamic().fetch = { input: dynamic, init: dynamic ->
                val url = input.toString()
                val req = if (init == null || init == undefined) Request("$origin$url") else Request("$origin$url", init.unsafeCast<RequestInit>())
                when {
                    req.method == "POST" && url == "/api/openid4vp/sessions" ->
                        Promise.resolve(makeResponse("""{"sessionId":"sess_vp_max","browserToken":"tok","expiresAtEpochMs":9999999999999}""", 201))
                    req.method == "GET" && url.endsWith("/poll") -> {
                        vpMaxPollCount++
                        Promise.reject(makeTypeError("Offline"))
                    }
                    req.method == "DELETE" -> {
                        vpMaxDelete = true
                        Promise.resolve(makeResponse(null, 204))
                    }
                    else -> error("Unexpected request: ${req.method} $url")
                }
            }
            runOpenId4VpRelaySession(
                draft = postDraft,
                origin = origin,
                isCancelled = { false },
                onPhaseChange = {},
                onLaunchUri = {},
                onTrace = {},
                onError = { vpMaxErr = it },
                onPrepareRequest = { uri -> buildOpenId4VpSession(uri) },
                onResponseReceived = { _, _, encKeys, _ -> encKeys.forEach { it.privateKey.close() } },
                retryDelay = {},
            )
            assertEquals(MAX_CONSECUTIVE_POLL_NETWORK_ERRORS, vpMaxPollCount)
            assertTrue(vpMaxDelete)
            assertTrue(vpMaxErr.isNotBlank())

            // ---------- Part C: Annex A relay positive recovery (TypeError + 503) & negative checks ----------
            val docTypeRepo = createVerifierDocTypeRepository()
            val annexConfig = DeviceRequestConfig(
                title = "Annex A Resilience Test",
                docRequests = listOf(
                    DocRequestConfig(
                        docType = DrivingLicense.MDL_DOCTYPE,
                        namespaces = listOf(
                            NamespaceConfig(
                                name = DrivingLicense.MDL_NAMESPACE,
                                elements = listOf(
                                    DataElementConfig(
                                        name = "given_name",
                                        intentToRetain = false,
                                    )
                                ),
                            )
                        ),
                    )
                ),
                useCases = emptyList(),
                readerAuthAllKeyRefs = emptyList(),
            )
            val signingCertKey = AsymmetricKey.X509CertifiedExplicit(readerKey.certChain, readerKey.privateKey)

            // Build a credential for wallet-side MdocDocument.fromPresentment
            val now = instantAtEpochSeconds(Clock.System.now().epochSeconds)
            val storage = EphemeralStorage()
            val sa = SoftwareSecureArea.create(storage)
            val saRepo = SecureAreaRepository.Builder().add(sa).build()
            val docStore = buildDocumentStore(storage, saRepo) {}
            val storeDoc = docStore.createDocument()
            val iacaPriv = Crypto.createEcPrivateKey(EcCurve.P256)
            val iacaCert = MdocUtil.generateIacaCertificate(
                iacaKey = AsymmetricKey.AnonymousExplicit(iacaPriv),
                subject = X500Name.fromName("C=US,CN=AnnexA Test IACA"),
                serial = ASN1Integer(11),
                validFrom = now - 2.days,
                validUntil = now + 30.days,
            )
            val dsPriv = Crypto.createEcPrivateKey(EcCurve.P256)
            val dsCert = MdocUtil.generateDsCertificate(
                iacaKey = AsymmetricKey.X509CertifiedExplicit(X509CertChain(listOf(iacaCert)), iacaPriv),
                dsKey = dsPriv.publicKey,
                subject = X500Name.fromName("C=US,CN=AnnexA Test DS"),
                serial = ASN1Integer(12),
                validFrom = now - 2.days,
                validUntil = now + 30.days,
            )
            val dsKey = AsymmetricKey.X509CertifiedExplicit(X509CertChain(listOf(dsCert, iacaCert)), dsPriv)
            val issuerNs = buildIssuerNamespaces(randomProvider = Random(5)) {
                addNamespace(DrivingLicense.MDL_NAMESPACE) {
                    addDataElement("given_name", Tstr("Erika"))
                }
            }
            val mdlCred = KeyBoundMdocCredential.create(
                document = storeDoc,
                asReplacementForIdentifier = null,
                domain = "annex_a_resilience",
                secureArea = sa,
                docType = DrivingLicense.MDL_DOCTYPE,
                createKeySettings = CreateKeySettings(Algorithm.ESP256),
            )
            val mso = MobileSecurityObject(
                version = "1.0",
                docType = DrivingLicense.MDL_DOCTYPE,
                signedAt = now - 1.days,
                validFrom = now - 1.days,
                validUntil = now + 20.days,
                expectedUpdate = now + 20.days,
                digestAlgorithm = Algorithm.SHA256,
                valueDigests = issuerNs.getValueDigests(Algorithm.SHA256),
                deviceKey = mdlCred.getAttestation().publicKey,
            )
            val taggedMso = Cbor.encode(Tagged(Tagged.ENCODED_CBOR, Bstr(Cbor.encode(mso.toDataItem()))))
            val issuerAuth = Cbor.encode(
                Cose.coseSign1Sign(
                    signingKey = dsKey,
                    message = taggedMso,
                    includeMessageInPayload = true,
                    protectedHeaders = mapOf(
                        CoseNumberLabel(Cose.COSE_LABEL_ALG) to Algorithm.ES256.coseAlgorithmIdentifier!!.toDataItem()
                    ),
                    unprotectedHeaders = mapOf(
                        CoseNumberLabel(Cose.COSE_LABEL_X5CHAIN) to dsKey.certChain.toCoseX5Chain()
                    ),
                ).toDataItem()
            )
            mdlCred.certify(
                ByteString(
                    Cbor.encode(
                        buildCborMap {
                            put("nameSpaces", issuerNs.toDataItem())
                            put("issuerAuth", RawCbor(issuerAuth))
                        }
                    )
                )
            )

            var annexLaunchUri = ""
            var walletDeviceKey: org.multipaz.crypto.EcPrivateKey? = null
            var walletSe: SessionEncryption? = null
            var walletTranscript: org.multipaz.cbor.DataItem? = null
            var walletEncryptedStep2B64: String? = null
            var annexPollStep = 0
            val annexCalls = mutableListOf<String>()
            val annexNotices = mutableListOf<String>()
            var annexResult: VerifierResponseResult? = null
            val expSec = Clock.System.now().epochSeconds + 600L

            window.asDynamic().fetch = { input: dynamic, init: dynamic ->
                val url = input.toString()
                val req = if (init == null || init == undefined) Request("$origin$url") else Request("$origin$url", init.unsafeCast<RequestInit>())
                val bodyStr = if (init != null && init != undefined && init.body != null && init.body != undefined) init.body.toString() else null
                annexCalls += "${req.method} $url"
                when {
                    req.method == "POST" && url == "/api/annex-a/sessions" ->
                        Promise.resolve(
                            makeResponse(
                                """{"sessionId":"annex_ok","browserToken":"annex_tok","expiresAtEpochSeconds":$expSec}""",
                                201,
                            )
                        )
                    req.method == "GET" && url == "/api/annex-a/sessions/annex_ok/poll" -> {
                        annexPollStep++
                        when (annexPollStep) {
                            1 -> Promise.reject(makeTypeError("Failed to fetch")) // Background pause before step 1
                            2 -> Promise.resolve(makeResponse(null, 204))
                            3 -> Promise { resolve, reject ->
                                mainScope.launch {
                                    try {
                                        val reBytes = annexLaunchUri.substringAfter("://").fromBase64Url()
                                        val re = ReaderEngagement.fromDataItem(Cbor.decode(reBytes))
                                        val eDevKey = Crypto.createEcPrivateKey(EcCurve.P256)
                                        walletDeviceKey = eDevKey
                                        val devEngBytes = Cbor.encode(buildDeviceEngagement(eDeviceKey = eDevKey.publicKey) {}.toDataItem())
                                        val transcript = buildCborArray {
                                            add(Tagged(Tagged.ENCODED_CBOR, Bstr(devEngBytes)))
                                            add(Cbor.decode(re.eReaderKeyBytes!!.toByteArray()))
                                            add(ReaderEngagement.computeHandover(reBytes))
                                        }
                                        walletTranscript = transcript
                                        walletSe = SessionEncryption(
                                            role = MdocRole.MDOC,
                                            eSelfKey = eDevKey,
                                            remotePublicKey = requireNotNull(re.eReaderKey),
                                            encodedSessionTranscript = Cbor.encode(transcript),
                                        )
                                        val step1Msg = Cbor.encode(
                                            buildCborMap {
                                                put("deviceEngagementBytes", Tagged(Tagged.ENCODED_CBOR, Bstr(devEngBytes)))
                                            }
                                        )
                                        resolve(makeResponse("""{"step":1,"payloadBase64Url":"${step1Msg.toBase64Url()}"}""", 200))
                                    } catch (e: Throwable) {
                                        reject(e)
                                    }
                                }
                            }
                            4 -> Promise.resolve(makeResponse("Service Unavailable", 503)) // Pause before step 2
                            else -> Promise.resolve(makeResponse("""{"step":2,"payloadBase64Url":"${walletEncryptedStep2B64!!}"}""", 200))
                        }
                    }
                    req.method == "POST" && url == "/api/annex-a/sessions/annex_ok/reply" -> Promise { resolve, reject ->
                        mainScope.launch {
                            try {
                                val obj = Json.parseToJsonElement(requireNotNull(bodyStr)).jsonObject
                                val stepNum = obj["step"]!!.jsonPrimitive.content.toInt()
                                if (stepNum == 1) {
                                    val payload = obj["payloadBase64Url"]!!.jsonPrimitive.content.fromBase64Url()
                                    val (decryptedReq, _) = walletSe!!.decryptMessage(payload)
                                    assertNotNull(decryptedReq)
                                    val presented = MdocDocument.fromPresentment(
                                        sessionTranscript = walletTranscript!!,
                                        eReaderKey = null,
                                        credential = mdlCred,
                                        requestedClaims = listOf(
                                            MdocRequestedClaim(
                                                docType = DrivingLicense.MDL_DOCTYPE,
                                                namespaceName = DrivingLicense.MDL_NAMESPACE,
                                                dataElementName = "given_name",
                                                intentToRetain = false,
                                            )
                                        ),
                                    )
                                    val devResp = buildDeviceResponse(
                                        sessionTranscript = walletTranscript!!,
                                        status = DeviceResponse.STATUS_OK,
                                    ) {
                                        addDocument(presented)
                                    }
                                    walletEncryptedStep2B64 = walletSe!!.encryptMessage(
                                        messagePlaintext = Cbor.encode(devResp.toDataItem()),
                                        statusCode = null,
                                    ).toBase64Url()
                                }
                                resolve(makeResponse(null, 204))
                            } catch (e: Throwable) {
                                reject(e)
                            }
                        }
                    }
                    req.method == "DELETE" && url == "/api/annex-a/sessions/annex_ok" ->
                        Promise.resolve(makeResponse(null, 204))
                    else -> error("Unexpected Annex A request: ${req.method} $url")
                }
            }

            try {
                runAnnexARelaySession(
                    scheme = "mdoc",
                    sessionEncryptionCurve = EcCurve.P256,
                    config = annexConfig,
                    allZkSpecs = emptyList(),
                    docTypeRepo = docTypeRepo,
                    runtime = null,
                    trustEntriesCount = 0,
                    origin = origin,
                    resolveSigningKey = { _ -> signingCertKey to false },
                    onConsumeBuiltInKeys = {},
                    isCancelled = { false },
                    onPhaseChange = {},
                    onSessionCreated = { _, _ -> },
                    onReaderEngagementReady = { _, _, uri -> annexLaunchUri = uri },
                    onStatusNotice = { annexNotices += it },
                    onError = { error("Unexpected Annex A error: $it") },
                    onResult = { annexResult = it },
                    retryDelay = {},
                )
            } finally {
                walletDeviceKey?.close()
                iacaPriv.close()
                dsPriv.close()
            }

            assertNotNull(annexResult)
            assertEquals("", annexResult!!.transportError)
            assertNotNull(annexResult!!.deviceResponse)
            assertEquals(DeviceResponse.STATUS_OK, annexResult!!.deviceResponse!!.status)
            assertTrue(annexCalls.none { it.startsWith("DELETE ") }, "Completed Annex A session must not premature DELETE")
            assertTrue(annexNotices.any { it.contains("reconnecting") })
            assertEquals("", annexNotices.last(), "Reconnect banner must clear after poll resumes")

            // Annex A negative fast-fail (401/404/410/500) + max retries
            for (fatalStatus in listOf(401, 404, 410, 500)) {
                var pollCount = 0
                var delCalled = false
                var failPhase: AnnexAPhase? = null
                var failErr = ""
                window.asDynamic().fetch = { input: dynamic, init: dynamic ->
                    val url = input.toString()
                    val req = if (init == null || init == undefined) Request("$origin$url") else Request("$origin$url", init.unsafeCast<RequestInit>())
                    when {
                        req.method == "POST" && url == "/api/annex-a/sessions" ->
                            Promise.resolve(makeResponse("""{"sessionId":"annex_$fatalStatus","browserToken":"tok","expiresAtEpochSeconds":$expSec}""", 201))
                        req.method == "GET" && url.endsWith("/poll") -> {
                            pollCount++
                            Promise.resolve(makeResponse("""{"error":"fatal_$fatalStatus"}""", fatalStatus.toShort()))
                        }
                        req.method == "DELETE" -> {
                            delCalled = true
                            Promise.resolve(makeResponse(null, 204))
                        }
                        else -> error("Unexpected request: ${req.method} $url")
                    }
                }
                runAnnexARelaySession(
                    scheme = "mdoc",
                    sessionEncryptionCurve = EcCurve.P256,
                    config = annexConfig,
                    allZkSpecs = emptyList(),
                    docTypeRepo = docTypeRepo,
                    runtime = null,
                    trustEntriesCount = 0,
                    origin = origin,
                    resolveSigningKey = { _ -> signingCertKey to false },
                    onConsumeBuiltInKeys = {},
                    isCancelled = { false },
                    onPhaseChange = { failPhase = it },
                    onSessionCreated = { _, _ -> },
                    onReaderEngagementReady = { _, _, _ -> },
                    onStatusNotice = {},
                    onError = { failErr = it },
                    onResult = {},
                    retryDelay = {},
                )
                assertEquals(1, pollCount, "Annex A HTTP $fatalStatus must fast-fail")
                assertEquals(AnnexAPhase.FAILED, failPhase)
                assertTrue(failErr.contains("fatal_$fatalStatus"))
                assertTrue(delCalled, "Expected DELETE cleanup for Annex A HTTP $fatalStatus")
            }

            var annexMaxPolls = 0
            var annexMaxDel = false
            var annexMaxPhase: AnnexAPhase? = null
            window.asDynamic().fetch = { input: dynamic, init: dynamic ->
                val url = input.toString()
                val req = if (init == null || init == undefined) Request("$origin$url") else Request("$origin$url", init.unsafeCast<RequestInit>())
                when {
                    req.method == "POST" && url == "/api/annex-a/sessions" ->
                        Promise.resolve(makeResponse("""{"sessionId":"annex_max","browserToken":"tok","expiresAtEpochSeconds":$expSec}""", 201))
                    req.method == "GET" && url.endsWith("/poll") -> {
                        annexMaxPolls++
                        Promise.reject(makeTypeError("Connection dropped"))
                    }
                    req.method == "DELETE" -> {
                        annexMaxDel = true
                        Promise.resolve(makeResponse(null, 204))
                    }
                    else -> error("Unexpected request: ${req.method} $url")
                }
            }
            runAnnexARelaySession(
                scheme = "mdoc",
                sessionEncryptionCurve = EcCurve.P256,
                config = annexConfig,
                allZkSpecs = emptyList(),
                docTypeRepo = docTypeRepo,
                runtime = null,
                trustEntriesCount = 0,
                origin = origin,
                resolveSigningKey = { _ -> signingCertKey to false },
                onConsumeBuiltInKeys = {},
                isCancelled = { false },
                onPhaseChange = { annexMaxPhase = it },
                onSessionCreated = { _, _ -> },
                onReaderEngagementReady = { _, _, _ -> },
                onStatusNotice = {},
                onError = {},
                onResult = {},
                retryDelay = {},
            )
            assertEquals(MAX_CONSECUTIVE_POLL_NETWORK_ERRORS, annexMaxPolls)
            assertEquals(AnnexAPhase.FAILED, annexMaxPhase)
            assertTrue(annexMaxDel)
        } finally {
            window.asDynamic().fetch = originalFetch
            readerKey.privateKey.close()
        }
    }

    @Test
    fun testResponsiveUiCssHelpersEmitMediaRuleAndDvhFallback() = runTest {
        val capturedRules = mutableListOf<String>()
        val origInsertRule = js("CSSStyleSheet.prototype.insertRule")
        js(
            "CSSStyleSheet.prototype.insertRule = function(rule, index) {" +
                " capturedRules.push(String(rule));" +
                " return origInsertRule.apply(this, arguments);" +
                "}"
        )
        val container = document.createElement("div")
        document.body!!.appendChild(container)
        val root = createRoot(container.unsafeCast<Element>())
        try {
            val probe = FC<Props> {
                div {
                    css {
                        maxHeightDvh(92)
                        onMaxWidth(900) {
                            padding = Padding(12.px, 12.px)
                        }
                        onMaxWidth(900) {
                            display = Display.grid
                        }
                    }
                    +"css-probe"
                }
            }
            root.render(probe.create())
            repeat(15) {
                awaitTick(30)
                if (container.textContent?.contains("css-probe") == true) return@repeat
            }

            // Collect all stylesheet rules + <style> element text nodes + spied insertRule strings
            val sheetTexts = mutableListOf<String>()
            val styleNodes = document.querySelectorAll("style")
            for (i in 0 until styleNodes.length) {
                styleNodes.item(i)?.textContent?.takeIf { it.isNotBlank() }?.let { sheetTexts += it }
            }
            val sheets = document.styleSheets
            for (i in 0 until sheets.length) {
                val sheet = sheets.item(i).asDynamic()
                val rules = try {
                    sheet.cssRules
                } catch (_: Throwable) {
                    null
                }
                if (rules != null && rules != undefined) {
                    val len = rules.length as Int
                    for (j in 0 until len) {
                        sheetTexts += (rules[j].cssText as? String).orEmpty()
                    }
                }
            }
            val allCss = (capturedRules + sheetTexts).joinToString("\n")
            assertTrue(
                allCss.contains("92vh") && allCss.contains("92dvh"),
                "Expected maxHeightDvh(92) to emit both 92vh and 92dvh fallbacks in CSS, got:\n$allCss",
            )
            assertTrue(
                allCss.contains("@media (max-width: 900px)") || allCss.contains("@media (max-width:900px)"),
                "Expected onMaxWidth(900) to emit @media (max-width: 900px) rule",
            )
            val mediaRuleText = (capturedRules + sheetTexts).filter {
                it.contains("900px") && it.contains("12px") && it.contains("grid")
            }
            assertTrue(
                mediaRuleText.isNotEmpty(),
                "Expected merged onMaxWidth(900) rule to retain both padding:12px and display:grid:\n$allCss",
            )
        } finally {
            root.unmount()
            container.remove()
            js("CSSStyleSheet.prototype.insertRule = origInsertRule")
        }
    }

    @Test
    fun testCompactPhoneNavigationFiltersSwitchersModalsAndScrollTables() = runTest {
        val originalMatchMedia = window.asDynamic().matchMedia
        val originalFetch = window.asDynamic().fetch
        val originalLocationPath = window.location.pathname + window.location.search + window.location.hash

        try {
            window.asDynamic().matchMedia = createPhoneMatchMedia()
            window.asDynamic().fetch = { input: dynamic, _: dynamic ->
                val url = input.toString()
                val body = when {
                    url.contains("/api/verifier/reader-roots") -> "[]"
                    url.contains("/api/verifier/trusted-issuers") -> """{"entries":[]}"""
                    else -> "{}"
                }
                Promise.resolve(makeResponse(body, 200))
            }

            // 1. App phone header drawer + quick verifier navigation
            window.history.replaceState(null, "", "/cbor")
            val appContainer = document.createElement("div")
            document.body!!.appendChild(appContainer)
            val appRoot = createRoot(appContainer.unsafeCast<Element>())
            try {
                appRoot.render(App.create())
                repeat(20) {
                    awaitTick(40)
                    if (findButtonByText(appContainer) { it.textContent?.trim() == "☰ Tools" } != null) return@repeat
                }
                val toolsBtn = findButtonByText(appContainer) { it.textContent?.trim() == "☰ Tools" }
                assertNotNull(toolsBtn, "Phone nav should show ☰ Tools drawer toggle")
                assertNotNull(
                    findButtonByText(appContainer) { it.textContent?.trim() == "ISO 18013-5 Verifier" },
                    "Phone nav should show quick ISO 18013-5 Verifier pill",
                )
                assertNotNull(
                    findButtonByText(appContainer) { it.textContent?.trim() == "OpenID4VP Verifier" },
                    "Phone nav should show quick OpenID4VP Verifier pill",
                )

                toolsBtn.click()
                repeat(15) {
                    awaitTick(40)
                    if (appContainer.textContent.orEmpty().contains("VERIFIERS & PROTOCOL")) return@repeat
                }
                val drawerOidBtn = findButtonByText(appContainer) { it.textContent?.trim() == "OpenID4VP Verifier" }
                assertNotNull(drawerOidBtn)
                drawerOidBtn.click()
                repeat(20) {
                    awaitTick(40)
                    if (window.location.pathname == "/verifier-openid4vp") return@repeat
                }
                assertEquals("/verifier-openid4vp", window.location.pathname)

                val quickIsoBtn = findButtonByText(appContainer) { it.textContent?.trim() == "ISO 18013-5 Verifier" }
                assertNotNull(quickIsoBtn)
                quickIsoBtn.click()
                repeat(20) {
                    awaitTick(40)
                    if (window.location.pathname == "/verifier") return@repeat
                }
                assertEquals("/verifier", window.location.pathname)
            } finally {
                appRoot.unmount()
                appContainer.remove()
                window.history.replaceState(null, "", originalLocationPath)
            }

            // 2. SelectRequestStep & OpenId4VpSelectRequestStep phone Document Type <select>
            val docTypeRepo = createVerifierDocTypeRepository()
            val mdlDisplayName = DrivingLicense.getDocumentType().displayName

            run {
                val isoSelContainer = document.createElement("div")
                document.body!!.appendChild(isoSelContainer)
                val isoSelRoot = createRoot(isoSelContainer.unsafeCast<Element>())
                try {
                    isoSelRoot.render(
                        SelectRequestStep.create {
                            this.docTypeRepo = docTypeRepo
                            this.multiDocRequests = emptyList()
                            this.longfellowCircuits = emptyList()
                            this.defaultKeyRef = null
                            this.onSelectConfig = {}
                        }
                    )
                    repeat(20) {
                        awaitTick(40)
                        if (isoSelContainer.querySelector("""select[title="Filter by Document Type"]""") != null) return@repeat
                    }
                    val sel = isoSelContainer.querySelector("""select[title="Filter by Document Type"]""") as? HTMLSelectElement
                    assertNotNull(sel, "ISO SelectRequestStep should render compact Document Type <select> on phone")
                    val initialCards = isoSelContainer.querySelectorAll("button").let { btns ->
                        (0 until btns.length).count { btns.item(it)?.textContent?.contains("Configure Request →") == true }
                    }
                    triggerControlledSelect(sel, mdlDisplayName)
                    repeat(15) {
                        awaitTick(40)
                        if (!isoSelContainer.textContent.orEmpty().contains("EU Personal ID")) return@repeat
                    }
                    val filteredCards = isoSelContainer.querySelectorAll("button").let { btns ->
                        (0 until btns.length).count { btns.item(it)?.textContent?.contains("Configure Request →") == true }
                    }
                    assertTrue(filteredCards > 0 && filteredCards < initialCards, "Expected ISO docType filter to narrow cards")
                } finally {
                    isoSelRoot.unmount()
                    isoSelContainer.remove()
                }
            }

            run {
                val oidSelContainer = document.createElement("div")
                document.body!!.appendChild(oidSelContainer)
                val oidSelRoot = createRoot(oidSelContainer.unsafeCast<Element>())
                try {
                    oidSelRoot.render(
                        OpenId4VpSelectRequestStep.create {
                            this.docTypeRepository = docTypeRepo
                            this.onSelectSingleDoc = { _, _ -> }
                            this.onSelectMultiDoc = {}
                            this.onImportInput = {}
                            this.onCreateBlank = {}
                        }
                    )
                    repeat(20) {
                        awaitTick(40)
                        if (oidSelContainer.querySelector("""select[title="Filter by Document Type"]""") != null) return@repeat
                    }
                    val sel = oidSelContainer.querySelector("""select[title="Filter by Document Type"]""") as? HTMLSelectElement
                    assertNotNull(sel, "OpenID4VP SelectRequestStep should render compact Document Type <select> on phone")
                    val initialCards = oidSelContainer.querySelectorAll("button").let { btns ->
                        (0 until btns.length).count { btns.item(it)?.textContent?.contains("Configure OpenID4VP Request →") == true }
                    }
                    triggerControlledSelect(sel, mdlDisplayName)
                    repeat(15) {
                        awaitTick(40)
                        if (!oidSelContainer.textContent.orEmpty().contains("EU Personal ID")) return@repeat
                    }
                    val filteredCards = oidSelContainer.querySelectorAll("button").let { btns ->
                        (0 until btns.length).count { btns.item(it)?.textContent?.contains("Configure OpenID4VP Request →") == true }
                    }
                    assertTrue(filteredCards > 0 && filteredCards < initialCards, "Expected OpenID4VP docType filter to narrow cards")
                } finally {
                    oidSelRoot.unmount()
                    oidSelContainer.remove()
                }
            }

            // 3. Step 2 Switchers on Iso180135VerifierComponent & OpenId4VpVerifierComponent
            run {
                val isoVerContainer = document.createElement("div")
                document.body!!.appendChild(isoVerContainer)
                val isoVerRoot = createRoot(isoVerContainer.unsafeCast<Element>())
                try {
                    isoVerRoot.render(Iso180135VerifierComponent.create())
                    repeat(25) {
                        awaitTick(50)
                        if (findButtonByText(isoVerContainer) { it.textContent?.trim() == "Configure Request →" } != null) return@repeat
                    }
                    // Pick canned request -> defaults to Run pane
                    findButtonByText(isoVerContainer) { it.textContent?.trim() == "Configure Request →" }!!.click()
                    repeat(20) {
                        awaitTick(40)
                        if (findButtonByText(isoVerContainer) { it.textContent?.trim() == "🚀 Run & Preview" } != null) return@repeat
                    }
                    val cfgBtn = findButtonByText(isoVerContainer) { it.textContent?.trim() == "⚙️ Configure Request" }!!
                    val workbenchInpWhileHidden = findInputByPlaceholder(isoVerContainer, "Custom elementIdentifier")
                    assertNotNull(workbenchInpWhileHidden, "Workbench should remain mounted inside DOM when hidden on phone")
                    val wbWrapper = findHiddenAncestor(workbenchInpWhileHidden)
                    assertNotNull(wbWrapper, "Expected Configure wrapper to have display:none when Run pane is active")

                    // Switch to Configure Request, edit local input, switch away and back -> persists
                    cfgBtn.click()
                    repeat(15) {
                        awaitTick(40)
                        if (findHiddenAncestor(findInputByPlaceholder(isoVerContainer, "Custom elementIdentifier")!!) == null) return@repeat
                    }
                    val inp = findInputByPlaceholder(isoVerContainer, "Custom elementIdentifier")!!
                    triggerControlledInput(inp, "persisted_elem")
                    awaitTick(30)

                    findButtonByText(isoVerContainer) { it.textContent?.trim() == "🚀 Run & Preview" }!!.click()
                    awaitTick(30)
                    findButtonByText(isoVerContainer) { it.textContent?.trim() == "⚙️ Configure Request" }!!.click()
                    awaitTick(30)
                    assertEquals("persisted_elem", findInputByPlaceholder(isoVerContainer, "Custom elementIdentifier")!!.value)

                    // Return to Step 1 and pick Blank -> defaults to Configure pane
                    findButtonByText(isoVerContainer) { it.textContent?.trim()?.startsWith("1. Select Request") == true }!!.click()
                    repeat(15) {
                        awaitTick(40)
                        if (findButtonByText(isoVerContainer) { it.textContent?.trim() == "+ Blank Custom Request" } != null) return@repeat
                    }
                    findButtonByText(isoVerContainer) { it.textContent?.trim() == "+ Blank Custom Request" }!!.click()
                    repeat(15) {
                        awaitTick(40)
                        if (findButtonByText(isoVerContainer) { it.textContent?.trim() == "🚀 Run & Preview" } != null) return@repeat
                    }
                    val blankWorkbenchMarker = findButtonByText(isoVerContainer) { it.textContent?.contains("+ Add DocRequest") == true }
                    assertNotNull(blankWorkbenchMarker)
                    assertNull(findHiddenAncestor(blankWorkbenchMarker), "Blank request should default to visible Configure Request pane")
                } finally {
                    isoVerRoot.unmount()
                    isoVerContainer.remove()
                }
            }

            run {
                val oidVerContainer = document.createElement("div")
                document.body!!.appendChild(oidVerContainer)
                val oidVerRoot = createRoot(oidVerContainer.unsafeCast<Element>())
                try {
                    oidVerRoot.render(OpenId4VpVerifierComponent.create())
                    repeat(25) {
                        awaitTick(50)
                        if (findButtonByText(oidVerContainer) { it.textContent?.trim() == "Configure OpenID4VP Request →" } != null) return@repeat
                    }
                    // Pick canned request -> defaults to Run pane
                    findButtonByText(oidVerContainer) { it.textContent?.trim() == "Configure OpenID4VP Request →" }!!.click()
                    repeat(20) {
                        awaitTick(40)
                        if (findButtonByText(oidVerContainer) { it.textContent?.trim() == "🚀 Run & Preview" } != null) return@repeat
                    }
                    val queryIdInpWhileHidden = findInputByPlaceholder(oidVerContainer, "Query ID")
                    assertNotNull(queryIdInpWhileHidden, "OpenID4VP Workbench should stay mounted inside DOM when hidden")
                    assertNotNull(findHiddenAncestor(queryIdInpWhileHidden), "Expected Configure wrapper hidden when Run pane active")

                    findButtonByText(oidVerContainer) { it.textContent?.trim() == "⚙️ Configure Request" }!!.click()
                    repeat(15) {
                        awaitTick(40)
                        if (findHiddenAncestor(findInputByPlaceholder(oidVerContainer, "Query ID")!!) == null) return@repeat
                    }
                    triggerControlledInput(findInputByPlaceholder(oidVerContainer, "Query ID")!!, "edited_qid")
                    awaitTick(30)
                    findButtonByText(oidVerContainer) { it.textContent?.trim() == "🚀 Run & Preview" }!!.click()
                    awaitTick(30)
                    findButtonByText(oidVerContainer) { it.textContent?.trim() == "⚙️ Configure Request" }!!.click()
                    awaitTick(30)
                    assertEquals("edited_qid", findInputByPlaceholder(oidVerContainer, "Query ID")!!.value)

                    // Blank DCQL -> defaults to Configure pane
                    findButtonByText(oidVerContainer) { it.textContent?.trim()?.startsWith("1. Select Request") == true }!!.click()
                    repeat(15) {
                        awaitTick(40)
                        if (findButtonByText(oidVerContainer) { it.textContent?.trim() == "+ Blank DCQL Query" } != null) return@repeat
                    }
                    findButtonByText(oidVerContainer) { it.textContent?.trim() == "+ Blank DCQL Query" }!!.click()
                    repeat(15) {
                        awaitTick(40)
                        if (findButtonByText(oidVerContainer) { it.textContent?.trim() == "🚀 Run & Preview" } != null) return@repeat
                    }
                    val blankAddBtn = findButtonByText(oidVerContainer) { it.textContent?.contains("+ Add Credential") == true }
                    assertNotNull(blankAddBtn)
                    assertNull(findHiddenAncestor(blankAddBtn), "Blank DCQL should default to visible Configure Request pane")
                } finally {
                    oidVerRoot.unmount()
                    oidVerContainer.remove()
                }
            }

            // 4. AnnexAInvocationModal & OpenId4VpUriSchemeModal phone CTA order + collapsible QR toggle
            val readerKey = generateSelfSignedReaderKey(
                id = "modal-r1",
                label = "Modal Reader",
                algorithm = Algorithm.ESP256,
                dnsName = "verifier.example.org",
            )
            val identity = VerifierIdentity(
                key = AsymmetricKey.X509CertifiedExplicit(readerKey.certChain, readerKey.privateKey),
                clientId = "x509_san_dns:verifier.example.org",
            )
            try {
                // AnnexAInvocationModal
                val annexModalContainer = document.createElement("div")
                document.body!!.appendChild(annexModalContainer)
                val annexModalRoot = createRoot(annexModalContainer.unsafeCast<Element>())
                try {
                    window.asDynamic().fetch = { input: dynamic, init: dynamic ->
                        val url = input.toString()
                        val req = if (init == null || init == undefined) Request("https://verifier.example.org$url") else Request("https://verifier.example.org$url", init.unsafeCast<RequestInit>())
                        when {
                            req.method == "POST" && url == "/api/annex-a/sessions" ->
                                Promise.resolve(makeResponse("""{"sessionId":"annex_dom","browserToken":"tok","expiresAtEpochSeconds":9999999999}""", 201))
                            req.method == "GET" && url.endsWith("/poll") ->
                                Promise.resolve(makeResponse(null, 204))
                            req.method == "DELETE" ->
                                Promise.resolve(makeResponse(null, 204))
                            else -> Promise.resolve(makeResponse("{}", 200))
                        }
                    }
                    val dummyKey = AsymmetricKey.X509CertifiedExplicit(readerKey.certChain, readerKey.privateKey)
                    annexModalRoot.render(
                        AnnexAInvocationModal.create {
                            this.isOpen = true
                            this.scheme = "mdoc"
                            this.sessionEncryptionCurve = EcCurve.P256
                            this.config = DeviceRequestConfig(
                                title = "Modal Test",
                                docRequests = listOf(DocRequestConfig(docType = DrivingLicense.MDL_DOCTYPE)),
                                useCases = emptyList(),
                                readerAuthAllKeyRefs = emptyList(),
                            )
                            this.allZkSpecs = emptyList()
                            this.docTypeRepo = docTypeRepo
                            this.runtime = null
                            this.trustEntriesCount = 0
                            this.resolveSigningKey = { _ -> dummyKey to false }
                            this.onConsumeBuiltInKeys = {}
                            this.onResult = {}
                            this.onCancelled = {}
                            this.onClose = {}
                        }
                    )
                    repeat(25) {
                        awaitTick(40)
                        if (annexModalContainer.textContent.orEmpty().contains("Open in Wallet App →")) return@repeat
                    }
                    val openWalletLink = annexModalContainer.querySelector("a") as? HTMLAnchorElement
                    val qrToggle = findButtonByText(annexModalContainer) { it.textContent?.contains("Show QR Code") == true }
                    assertNotNull(openWalletLink, "Expected Open in Wallet App link in AnnexA modal")
                    assertNotNull(qrToggle, "Expected collapsed QR toggle button in AnnexA modal")
                    assertTrue(
                        (openWalletLink.compareDocumentPosition(qrToggle).toInt() and Node.DOCUMENT_POSITION_FOLLOWING.toInt()) != 0,
                        "Expected Open in Wallet App link before Show QR Code toggle",
                    )
                    assertNull(annexModalContainer.querySelector("img"), "QR image must be collapsed initially on phone")
                    qrToggle.click()
                    repeat(15) {
                        awaitTick(40)
                        if (annexModalContainer.querySelector("img") != null) return@repeat
                    }
                    assertNotNull(annexModalContainer.querySelector("img"), "Clicking Show QR Code must reveal QR image")
                } finally {
                    annexModalRoot.unmount()
                    annexModalContainer.remove()
                }

                // OpenId4VpUriSchemeModal (via internal origin factory for Karma http origin)
                val oidModalContainer = document.createElement("div")
                document.body!!.appendChild(oidModalContainer)
                val oidModalRoot = createRoot(oidModalContainer.unsafeCast<Element>())
                try {
                    val draft = OpenId4VpRequestDraft(
                        credentials = listOf(
                            OpenId4VpCredentialQueryDraft(
                                id = "pid",
                                format = OpenId4VpCredentialFormat.DC_SD_JWT,
                                vctValues = listOf(EUPersonalID.EUPID_VCT),
                                claims = listOf(OpenId4VpClaimDraft("given_name", listOf("given_name"))),
                            )
                        ),
                        transportMode = OpenId4VpTransportMode.URI_SCHEME,
                        authMode = OpenId4VpRequestAuthMode.SIGNED,
                        uriRequestPassingMode = OpenId4VpUriRequestPassingMode.REQUEST_URI_GET,
                        uriScheme = "openid4vp",
                        encryptResponse = false,
                    )
                    window.asDynamic().fetch = { input: dynamic, init: dynamic ->
                        val url = input.toString()
                        val req = if (init == null || init == undefined) Request("https://verifier.example.org$url") else Request("https://verifier.example.org$url", init.unsafeCast<RequestInit>())
                        when {
                            req.method == "POST" && url == "/api/openid4vp/sessions" ->
                                Promise.resolve(makeResponse("""{"sessionId":"oid_dom","browserToken":"tok","expiresAtEpochMs":9999999999999}""", 201))
                            req.method == "PUT" && url.endsWith("/request-object") ->
                                Promise.resolve(makeResponse(null, 204))
                            req.method == "GET" && url.endsWith("/poll") ->
                                Promise.resolve(makeResponse("""{"timeout":true}""", 200))
                            req.method == "DELETE" ->
                                Promise.resolve(makeResponse(null, 204))
                            else -> Promise.resolve(makeResponse("{}", 200))
                        }
                    }
                    val testOidModal = createOpenId4VpUriSchemeModalComponent { "https://verifier.example.org" }
                    oidModalRoot.render(
                        testOidModal.create {
                            this.isOpen = true
                            this.draft = draft
                            this.onPrepareRequest = { responseUri ->
                                val authReq = buildOpenId4VpAuthorizationRequest(
                                    draft = draft,
                                    dcqlQuery = draftToDcqlQuery(draft),
                                    nonce = "n-dom",
                                    state = "s-dom",
                                    origin = "https://verifier.example.org",
                                    responseUri = responseUri,
                                    responseEncryptionPublicKey = null,
                                    responseEncryptionKeyId = null,
                                    signerIdentities = listOf(identity),
                                )
                                OpenId4VpPreparedLiveSession(authReq, identity, emptyList())
                            }
                            this.onResponseReceived = { _, _, _, _ -> }
                            this.onClose = {}
                        }
                    )
                    repeat(25) {
                        awaitTick(40)
                        if (oidModalContainer.textContent.orEmpty().contains("Open in Wallet App →")) return@repeat
                    }
                    val openWalletLink = oidModalContainer.querySelector("a") as? HTMLAnchorElement
                    val qrToggle = findButtonByText(oidModalContainer) { it.textContent?.contains("Show QR Code") == true }
                    assertNotNull(openWalletLink, "Expected Open in Wallet App link in OpenID4VP modal")
                    assertNotNull(qrToggle, "Expected collapsed QR toggle button in OpenID4VP modal")
                    assertTrue(
                        (openWalletLink.compareDocumentPosition(qrToggle).toInt() and Node.DOCUMENT_POSITION_FOLLOWING.toInt()) != 0,
                        "Expected Open in Wallet App link before Show QR Code toggle in OpenID4VP modal",
                    )
                    assertNull(oidModalContainer.querySelector("img"), "QR image must be collapsed initially in OpenID4VP modal")
                    qrToggle.click()
                    repeat(15) {
                        awaitTick(40)
                        if (oidModalContainer.querySelector("img") != null) return@repeat
                    }
                    assertNotNull(oidModalContainer.querySelector("img"), "Clicking Show QR Code must reveal QR image in OpenID4VP modal")
                } finally {
                    oidModalRoot.unmount()
                    oidModalContainer.remove()
                }
            } finally {
                readerKey.privateKey.close()
            }

            // 5. Scrollable table wrapper in ResultViewerPanel & OpenId4VpResultViewerPanel
            val now = instantAtEpochSeconds(Clock.System.now().epochSeconds)
            val rvIacaPriv = Crypto.createEcPrivateKey(EcCurve.P256)
            val rvIacaCert = MdocUtil.generateIacaCertificate(
                iacaKey = AsymmetricKey.AnonymousExplicit(rvIacaPriv),
                subject = X500Name.fromName("C=US,CN=ScrollTable Test IACA"),
                serial = ASN1Integer(77),
                validFrom = now - 2.days,
                validUntil = now + 20.days,
            )
            val rvDsPriv = Crypto.createEcPrivateKey(EcCurve.P256)
            val rvDsCert = MdocUtil.generateDsCertificate(
                iacaKey = AsymmetricKey.X509CertifiedExplicit(X509CertChain(listOf(rvIacaCert)), rvIacaPriv),
                dsKey = rvDsPriv.publicKey,
                subject = X500Name.fromName("C=US,CN=ScrollTable Test DS"),
                serial = ASN1Integer(78),
                validFrom = now - 2.days,
                validUntil = now + 20.days,
            )
            val rvDsKey = AsymmetricKey.X509CertifiedExplicit(X509CertChain(listOf(rvDsCert, rvIacaCert)), rvDsPriv)
            try {
                // ResultViewerPanel mdoc claims table wrapper
                val st = buildCborArray { add(Simple.NULL); add(Simple.NULL); add(Simple.NULL) }
                val storage = EphemeralStorage()
                val sa = SoftwareSecureArea.create(storage)
                val saRepo = SecureAreaRepository.Builder().add(sa).build()
                val ds = buildDocumentStore(storage, saRepo) {}
                val dDoc = ds.createDocument()
                val ins = buildIssuerNamespaces(randomProvider = Random(9)) {
                    addNamespace(DrivingLicense.MDL_NAMESPACE) {
                        addDataElement("given_name", Tstr("Alice"))
                    }
                }
                val cred = KeyBoundMdocCredential.create(
                    document = dDoc,
                    asReplacementForIdentifier = null,
                    domain = "rv_scroll_test",
                    secureArea = sa,
                    docType = DrivingLicense.MDL_DOCTYPE,
                    createKeySettings = CreateKeySettings(Algorithm.ESP256),
                )
                val mso = MobileSecurityObject(
                    version = "1.0",
                    docType = DrivingLicense.MDL_DOCTYPE,
                    signedAt = now - 1.days,
                    validFrom = now - 1.days,
                    validUntil = now + 10.days,
                    expectedUpdate = now + 10.days,
                    digestAlgorithm = Algorithm.SHA256,
                    valueDigests = ins.getValueDigests(Algorithm.SHA256),
                    deviceKey = cred.getAttestation().publicKey,
                )
                val taggedMso = Cbor.encode(Tagged(Tagged.ENCODED_CBOR, Bstr(Cbor.encode(mso.toDataItem()))))
                val issuerAuth = Cbor.encode(
                    Cose.coseSign1Sign(
                        signingKey = rvDsKey,
                        message = taggedMso,
                        includeMessageInPayload = true,
                        protectedHeaders = mapOf(
                            CoseNumberLabel(Cose.COSE_LABEL_ALG) to Algorithm.ES256.coseAlgorithmIdentifier!!.toDataItem()
                        ),
                        unprotectedHeaders = mapOf(
                            CoseNumberLabel(Cose.COSE_LABEL_X5CHAIN) to rvDsKey.certChain.toCoseX5Chain()
                        ),
                    ).toDataItem()
                )
                cred.certify(
                    ByteString(
                        Cbor.encode(
                            buildCborMap {
                                put("nameSpaces", ins.toDataItem())
                                put("issuerAuth", RawCbor(issuerAuth))
                            }
                        )
                    )
                )
                val presentedMdoc = MdocDocument.fromPresentment(
                    sessionTranscript = st,
                    eReaderKey = null,
                    credential = cred,
                    requestedClaims = listOf(
                        MdocRequestedClaim(
                            docType = DrivingLicense.MDL_DOCTYPE,
                            namespaceName = DrivingLicense.MDL_NAMESPACE,
                            dataElementName = "given_name",
                            intentToRetain = false,
                        )
                    ),
                )
                val devResp = buildDeviceResponse(sessionTranscript = st, status = DeviceResponse.STATUS_OK) {
                    addDocument(presentedMdoc)
                }.apply { verify(sessionTranscript = st, atTime = now) }

                val isoResContainer = document.createElement("div")
                document.body!!.appendChild(isoResContainer)
                val isoResRoot = createRoot(isoResContainer.unsafeCast<Element>())
                try {
                    isoResRoot.render(
                        ResultViewerPanel.create {
                            this.result = VerifierResponseResult(
                                transport = VerifierTransport.ANNEX_C,
                                timestampEpochMs = now.toEpochMilliseconds(),
                                title = "Scroll Test",
                                deviceResponse = devResp,
                                deviceRequest = null,
                                sessionTranscript = st,
                                docEncryptionKeys = emptyMap(),
                                verificationError = "",
                                transportError = "",
                                rawRequestHex = "",
                                rawResponseHex = "",
                                rawSessionTranscriptHex = "",
                                rawEncryptionInfoHex = "",
                                rawW3cJson = "",
                                readerEngagementUri = "",
                                verificationStatus = "verified",
                            )
                            this.docTypeRepo = docTypeRepo
                            this.runtime = null
                            this.trustEntriesVersion = 1
                            this.hasTrustedIssuers = false
                            this.onOpenTrustedIssuers = {}
                            this.onOpenInParser = {}
                            this.onOpenX509Inspector = {}
                            this.onBackToConfigure = {}
                        }
                    )
                    repeat(20) {
                        awaitTick(40)
                        if (isoResContainer.querySelector("table") != null) return@repeat
                    }
                    val table = isoResContainer.querySelector("table")
                    assertNotNull(table, "Expected claims table in ResultViewerPanel")
                    val wrapper = table.parentElement
                    assertNotNull(wrapper)
                    assertEquals("auto", window.getComputedStyle(wrapper).overflowX)
                } finally {
                    isoResRoot.unmount()
                    isoResContainer.remove()
                }

                // OpenId4VpResultViewerPanel JSON claims table wrapper
                val oidResContainer = document.createElement("div")
                document.body!!.appendChild(oidResContainer)
                val oidResRoot = createRoot(oidResContainer.unsafeCast<Element>())
                try {
                    val jdt = docTypeRepo.getDocumentTypeForJson(EUPersonalID.EUPID_VCT)?.jsonDocumentType
                    val claim = JsonClaim(
                        displayName = "Given Name",
                        attribute = jdt?.claims?.get("given_name"),
                        vct = EUPersonalID.EUPID_VCT,
                        claimPath = Json.parseToJsonElement("""["given_name"]""").let { it as kotlinx.serialization.json.JsonArray },
                        value = Json.parseToJsonElement(""""Alice""""),
                    )
                    val jsonVp = JsonVerifiedPresentation(
                        documentSignerCertChain = rvDsKey.certChain,
                        issuerSignedClaims = listOf(claim),
                        deviceSignedClaims = emptyList(),
                        zkpUsed = false,
                        validFrom = now - 1.days,
                        validUntil = now + 10.days,
                        signedAt = now - 1.days,
                        expectedUpdate = null,
                        vct = EUPersonalID.EUPID_VCT,
                        transactionResponses = null,
                        vpTokenIdentifier = "pid",
                        transactionData = emptyList(),
                        revocationStatus = null,
                        keyBound = true,
                    )
                    oidResRoot.render(
                        OpenId4VpResultViewerPanel.create {
                            this.result = OpenId4VpVerificationResult(
                                status = OpenId4VpVerificationStatus.VERIFIED,
                                protocolLabel = "OpenID4VP",
                                responseModeWire = "dc_api.jwt",
                                wasEncrypted = false,
                                jweDecrypted = false,
                                encryptionSummary = null,
                                apvVerified = null,
                                stateVerified = null,
                                rawResponseText = "{}",
                                verifiedPresentations = listOf(
                                    OpenId4VpVerifiedCredentialResult(
                                        credentialQueryId = "pid",
                                        format = "dc+sd-jwt",
                                        presentation = jsonVp,
                                        trustResult = TrustResult(isTrusted = true),
                                        rawEncodedPresentation = "",
                                        claimsVerified = true,
                                        keyBound = true,
                                        zkpUsed = false,
                                    )
                                ),
                                checkedAt = now,
                                durationMs = 3,
                            )
                            this.runtime = null
                            this.trustEntriesVersion = 1
                            this.hasTrustedIssuers = false
                            this.onOpenTrustedIssuers = {}
                            this.onOpenX509Inspector = {}
                            this.onBackToConfigure = {}
                        }
                    )
                    repeat(20) {
                        awaitTick(40)
                        if (oidResContainer.querySelector("table") != null) return@repeat
                    }
                    val table = oidResContainer.querySelector("table")
                    assertNotNull(table, "Expected claims table in OpenId4VpResultViewerPanel")
                    val wrapper = table.parentElement
                    assertNotNull(wrapper)
                    assertEquals("auto", window.getComputedStyle(wrapper).overflowX)
                } finally {
                    oidResRoot.unmount()
                    oidResContainer.remove()
                }
            } finally {
                rvIacaPriv.close()
                rvDsPriv.close()
            }
        } finally {
            window.asDynamic().matchMedia = originalMatchMedia
            window.asDynamic().fetch = originalFetch
        }
    }
}

private fun instantAtEpochSeconds(sec: Long): Instant = Instant.fromEpochSeconds(sec)

private fun findHiddenAncestor(element: org.w3c.dom.Element): org.w3c.dom.Element? {
    var cur: org.w3c.dom.Element? = element
    while (cur != null) {
        if (window.getComputedStyle(cur).display == "none") return cur
        cur = cur.parentElement
    }
    return null
}
