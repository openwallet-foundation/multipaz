package org.multipaz.detekt

import io.gitlab.arturbosch.detekt.api.Config
import io.gitlab.arturbosch.detekt.test.TestConfig
import io.gitlab.arturbosch.detekt.test.compileAndLint
import io.gitlab.arturbosch.detekt.test.lint
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class MissingKDocParamTest {
    private val rule = MissingKDocParam(Config.empty)

    @Test
    fun reportsMissingAndBlankParamTags() {
        val code = """
            /**
             * Greets someone.
             *
             * @param name
             */
            fun greet(name: String, age: Int) {}
        """.trimIndent()
        val findings = rule.compileAndLint(code)
        assertEquals(1, findings.size)
        assertTrue(findings[0].message.contains("name"))
        assertTrue(findings[0].message.contains("age"))
    }

    @Test
    fun acceptsDescribedAndBracketedParamTagsAndExpectFuns() {
        val code = """
            /**
             * Combines [first] and [second].
             *
             * @param first first input value.
             * @param [second] second input value.
             */
            expect fun combine(first: String, second: Int)

            /**
             * Parameterless helper.
             */
            fun ping() {}
        """.trimIndent()
        assertEquals(0, rule.lint(code).size)
    }

    @Test
    fun skipsOverrideActualPrivateInternalAndNestedFunctions() {
        val code = """
            open class Base {
                /**
                 * Base op.
                 * @param x input value.
                 */
                open fun op(x: Int) {}
            }

            class Sub : Base() {
                /** Overrides without re-listing param. */
                override fun op(x: Int) {}
            }

            /** Actual declaration. */
            actual fun platformOp(x: Int) {}

            private class SecretHolder {
                /** Private class member. */
                fun hidden(x: Int) {}
            }

            /** Public outer. */
            fun outer() {
                /** Local helper. */
                fun local(x: Int) {}
            }

            internal object InternalObj {
                /** Internal object member. */
                fun helper(x: Int) {}
            }

            /** Private function. */
            private fun priv(x: Int) {}
        """.trimIndent()
        assertEquals(0, rule.lint(code).size)
    }

    @Test
    fun respectsSearchProtectedFunctionConfig() {
        val code = """
            open class Base {
                /** Missing param tag on protected method. */
                protected fun helper(x: Int) {}
            }
        """.trimIndent()
        assertEquals(1, rule.compileAndLint(code).size)

        val disabledProtected = MissingKDocParam(
            TestConfig("searchProtectedFunction" to false)
        )
        assertEquals(0, disabledProtected.compileAndLint(code).size)
    }
}
