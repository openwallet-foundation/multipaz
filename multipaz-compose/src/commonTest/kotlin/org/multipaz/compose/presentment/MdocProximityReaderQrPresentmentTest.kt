package org.multipaz.compose.presentment

import kotlin.test.Test
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class MdocProximityReaderQrPresentmentTest {
    @Test
    fun isCandidateReaderQrUriAcceptsOnlyExactLowercaseOpaqueSchemeWithPayload() {
        assertTrue(isCandidateReaderQrUri("mdocreader:AAAA"))

        assertFalse(isCandidateReaderQrUri("MDOCREADER:AAAA"))
        assertFalse(isCandidateReaderQrUri("mdoc:AAAA"))
        assertFalse(isCandidateReaderQrUri("mdoc://AAAA"))
        assertFalse(isCandidateReaderQrUri("mdocreader:"))
        assertFalse(isCandidateReaderQrUri("mdocreader://"))
        assertFalse(isCandidateReaderQrUri("mdocreader://AAAA"))
        assertFalse(isCandidateReaderQrUri("https://example.com"))
        assertFalse(isCandidateReaderQrUri(""))
    }
}
