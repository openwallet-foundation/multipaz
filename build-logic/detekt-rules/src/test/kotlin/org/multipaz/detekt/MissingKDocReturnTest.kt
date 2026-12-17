package org.multipaz.detekt

import io.gitlab.arturbosch.detekt.api.Config
import io.gitlab.arturbosch.detekt.test.compileAndLint
import io.gitlab.arturbosch.detekt.test.lint
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class MissingKDocReturnTest {
    private val rule = MissingKDocReturn(Config.empty)

    @Test
    fun reportsMissingAndBlankReturnTags() {
        val code = """
            /** Computes sum. */
            fun add(a: Int, b: Int): Int = a + b

            /**
             * Formats value.
             *
             * @return
             */
            fun format(v: Int): String = v.toString()

            /** Expression body without explicit return type. */
            fun inferred(v: Int) = v.toString()
        """.trimIndent()
        val findings = rule.compileAndLint(code)
        assertEquals(3, findings.size)
        assertTrue(findings[2].message.contains(": Unit"))
    }

    @Test
    fun allowsUnitNothingThrowExpressionAndDocumentedReturns() {
        val code = """
            /** Block Unit function. */
            fun doWork() {}

            /** Explicit Unit return. */
            fun explicitUnit(): Unit {}

            /** Explicit qualified Unit return. */
            fun qualifiedUnit(): kotlin.Unit {}

            /** Explicit Unit on expression body. */
            fun unitExpr(): Unit = Unit

            /** Explicit Nothing return. */
            fun failExplicit(): Nothing = throw IllegalStateException()

            /** Expression-body direct throw (Nothing). */
            fun failExpr() = throw IllegalStateException()

            /**
             * Computes doubled value.
             *
             * @return twice [x].
             */
            fun doubled(x: Int): Int = x * 2
        """.trimIndent()
        assertEquals(0, rule.compileAndLint(code).size)
    }

    @Test
    fun skipsOverrideActualPrivateInternalAndObjectLiteralFunctions() {
        val code = """
            open class Base {
                /**
                 * Value.
                 * @return an integer.
                 */
                open fun value(): Int = 1
            }

            class Sub : Base() {
                /** Sub value. */
                override fun value(): Int = 2

                val callback: Any = object : Any() {
                    /** Anonymous object helper. */
                    fun inner(): Int = 3
                }
            }

            /** Actual value. */
            actual fun actualValue(): Int = 4

            internal class Hidden {
                /** Hidden value. */
                fun hidden(): Int = 5
            }
        """.trimIndent()
        assertEquals(0, rule.lint(code).size)
    }
}
