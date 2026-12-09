package org.multipaz.mdoc.zkp.longfellow

import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class WebLongfellowTest {
    @Test
    fun testGetLongfellowZkSystemSpec() = runTest {
        LongfellowZkSystem.initialize()

        val spec = LongfellowNatives.getLongfellowZkSystemSpec(1)
        assertEquals("longfellow-libzk-v1", spec.system)
        assertEquals(1L, spec.numAttributes)
        assertTrue(spec.version > 0L)
        assertTrue(spec.circuitHash.length == 64)
    }
}
