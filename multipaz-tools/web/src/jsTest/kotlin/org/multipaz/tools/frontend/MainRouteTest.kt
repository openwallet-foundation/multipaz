package org.multipaz.tools.frontend

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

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
        assertEquals("openid4vci-issuer", pathToTab("/issuer"))
        assertEquals("openid4vci-issuer", pathToTab("/issuer/"))
        assertEquals("/issuer", tabToPath("openid4vci-issuer"))
        assertEquals("server-admin", pathToTab("/admin"))
        assertEquals("server-admin", pathToTab("/admin/"))
        assertEquals("/admin", tabToPath("server-admin"))
        assertEquals("web-wallet", pathToTab("/wallet"))
        assertEquals("web-wallet", pathToTab("/web-wallet"))
        assertEquals("/wallet", tabToPath("web-wallet"))
        assertEquals("pkcs12-decode", pathToTab("/pkcs12"))
        assertEquals("cbor-decode", pathToTab("/nonexistent-route"))
    }

    @Test
    fun sensitiveShortLinkRoutesIncludeAdminAndAuthorize() {
        assertTrue(isSensitiveShortLinkRoute("/admin"))
        assertTrue(isSensitiveShortLinkRoute("/admin/"))
        assertTrue(isSensitiveShortLinkRoute("/admin/wallets"))
        assertTrue(isSensitiveShortLinkRoute("/issuer/authorize"))
        assertTrue(isSensitiveShortLinkRoute("/issuer/authorize/"))
        assertFalse(isSensitiveShortLinkRoute("/issuer"))
        assertFalse(isSensitiveShortLinkRoute("/cbor"))
    }
}
