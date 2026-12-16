package org.multipaz.detekt

import io.gitlab.arturbosch.detekt.api.Config
import io.gitlab.arturbosch.detekt.test.compileAndLint
import kotlin.test.Test
import kotlin.test.assertEquals

class NoByteArrayInDataClassTest {
    private val rule = NoByteArrayInDataClass(Config.empty)

    @Test
    fun reportsByteArrayInDataClass() {
        val code = """
            data class Sample(val data: ByteArray)
        """.trimIndent()
        assertEquals(1, rule.compileAndLint(code).size)
    }

    @Test
    fun reportsNullableAndGenericByteArrayInDataClass() {
        val code = """
            data class Sample(
                val optional: ByteArray?,
                val items: List<ByteArray>,
                val indexed: Map<String, kotlin.ByteArray>,
            )
        """.trimIndent()
        assertEquals(3, rule.compileAndLint(code).size)
    }

    @Test
    fun reportsByteArrayBodyPropertyInDataClass() {
        val code = """
            data class Sample(val name: String) {
                var scratch: ByteArray? = null
            }
        """.trimIndent()
        assertEquals(1, rule.compileAndLint(code).size)
    }

    @Test
    fun allowsByteStringInDataClassAndByteArrayInRegularClass() {
        val code = """
            import kotlinx.io.bytestring.ByteString
            data class Value(val data: ByteString, val items: List<ByteString>)
            class SecretHolder(val secret: ByteArray)
        """.trimIndent()
        assertEquals(0, rule.compileAndLint(code).size)
    }
}
