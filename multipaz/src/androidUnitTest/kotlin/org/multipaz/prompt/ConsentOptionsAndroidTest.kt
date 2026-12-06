package org.multipaz.prompt

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotEquals

class ConsentOptionsAndroidTest {

    @Test
    fun platformConsentOptionsEqualityAndHashCode() {
        val optsTrueA = PlatformConsentOptions(showOnBiometricPrompt = true)
        val optsTrueB = PlatformConsentOptions(showOnBiometricPrompt = true)
        val optsFalse = PlatformConsentOptions(showOnBiometricPrompt = false)

        assertEquals(optsTrueA, optsTrueB)
        assertEquals(optsTrueA.hashCode(), optsTrueB.hashCode())
        assertNotEquals(optsTrueA, optsFalse)

        assertEquals(
            ConsentOptions(showRequestInDetails = true, platformSpecific = optsTrueA),
            ConsentOptions(showRequestInDetails = true, platformSpecific = optsTrueB),
        )
        assertNotEquals(
            ConsentOptions(showRequestInDetails = true, platformSpecific = optsTrueA),
            ConsentOptions(showRequestInDetails = true, platformSpecific = optsFalse),
        )
    }
}
