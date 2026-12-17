package org.multipaz.device

/**
 * Functional interface for producing a [DeviceAssertion].
 */
fun interface DeviceAssertionMaker {
    /**
     * Creates a [DeviceAssertion] using the [Assertion] returned by [assertionFactory].
     *
     * @param assertionFactory a function given an attestation challenge string that returns the
     *   [Assertion] to be wrapped in the resulting [DeviceAssertion].
     * @return the generated [DeviceAssertion].
     */
    suspend fun makeDeviceAssertion(
        assertionFactory: (attestationChallenge: String) -> Assertion
    ): DeviceAssertion
}