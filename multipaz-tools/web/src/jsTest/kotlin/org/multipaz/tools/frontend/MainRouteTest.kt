package org.multipaz.tools.frontend

import kotlin.test.Test
import kotlin.test.assertEquals

class MainRouteTest {
    @Test
    fun aboutAndAliasesResolveToAboutTab() {
        assertEquals("about", pathToTab("/about"))
        assertEquals("about", pathToTab("/privacy"))
        assertEquals("about", pathToTab("/server-usage"))
        assertEquals("/about", tabToPath("about"))
    }

    @Test
    fun primaryToolRoutesRemainIntact() {
        assertEquals("cbor-decode", pathToTab("/cbor"))
        assertEquals("iso18013-5-verifier", pathToTab("/verifier"))
        assertEquals("openid4vp-verifier", pathToTab("/verifier-openid4vp"))
        assertEquals("openid4vp-verifier", pathToTab("/openid4vp-verifier"))
        assertEquals("/verifier-openid4vp", tabToPath("openid4vp-verifier"))
        assertEquals("web-wallet", pathToTab("/wallet"))
        assertEquals("web-wallet", pathToTab("/web-wallet"))
        assertEquals("/wallet", tabToPath("web-wallet"))
        assertEquals("pkcs12-decode", pathToTab("/pkcs12"))
        assertEquals("cbor-decode", pathToTab("/nonexistent-route"))
    }
}
