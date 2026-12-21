package org.multipaz.util

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.uuid.Uuid
import platform.Foundation.NSUUID

class UuidUtilIosTest {
    @Test
    fun testToFrom() {
        val uuid = Uuid.random()
        val nsUuid: NSUUID = uuid.toNSUUID()
        assertEquals(uuid.toString().lowercase(), nsUuid.toString().lowercase())
        assertEquals(uuid, nsUuid.toKotlinUuid())
        assertEquals(Uuid.NIL, Uuid.NIL.toNSUUID().toKotlinUuid())
    }
}
