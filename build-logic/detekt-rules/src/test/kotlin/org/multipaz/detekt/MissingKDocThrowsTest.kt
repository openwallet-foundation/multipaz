package org.multipaz.detekt

import io.gitlab.arturbosch.detekt.api.Config
import io.gitlab.arturbosch.detekt.test.TestConfig
import io.gitlab.arturbosch.detekt.test.compileAndLint
import io.gitlab.arturbosch.detekt.test.lint
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class MissingKDocThrowsTest {
    private val rule = MissingKDocThrows(Config.empty)

    @Test
    fun reportsMissingAnnotationAndDirectThrowExceptions() {
        val code = """
            /** Throws via annotation. */
            @Throws(IllegalArgumentException::class, IllegalStateException::class)
            fun fromAnnotation() {}

            /** Throws directly, including qualified exception and synchronous run block. */
            fun fromBody(flag: Boolean) {
                if (flag) {
                    throw java.lang.IllegalStateException("bad")
                }
                run {
                    throw IllegalArgumentException("worse")
                }
            }
        """.trimIndent()
        val findings = rule.compileAndLint(code)
        assertEquals(2, findings.size)
        assertTrue(findings[0].message.contains("IllegalArgumentException"))
        assertTrue(findings[0].message.contains("IllegalStateException"))
        assertTrue(findings[1].message.contains("IllegalStateException"))
        assertTrue(findings[1].message.contains("IllegalArgumentException"))
    }

    @Test
    fun acceptsThrowsAndExceptionTagsIncludingQualifiedAndBracketedNames() {
        val code = """
            /**
             * Properly documented exceptions.
             *
             * @throws [IllegalArgumentException] when invalid.
             * @exception kotlin.IllegalStateException when closed.
             */
            @Throws(IllegalArgumentException::class, CancellationException::class)
            fun valid(flag: Boolean) {
                if (flag) throw IllegalStateException("closed")
            }
        """.trimIndent()
        assertEquals(0, rule.lint(code).size)
    }

    @Test
    fun handlesNestedExceptionClassesInThrowAndTryCatch() {
        val code = """
            sealed class OuterException(msg: String) : Exception(msg) {
                class Inner : OuterException("inner")
                class Signature : OuterException("sig")
            }

            /**
             * Documented with outer exception class.
             *
             * @throws OuterException on failure.
             */
            fun documentedOuter(flag: Boolean) {
                if (flag) throw OuterException.Inner()
            }

            /**
             * Documented with nested name.
             *
             * @throws OuterException.Inner on inner failure.
             */
            fun documentedNested(flag: Boolean) {
                if (flag) throw OuterException.Inner()
            }

            /**
             * Documented with leaf name.
             *
             * @throws Inner on inner failure.
             */
            fun documentedLeaf(flag: Boolean) {
                if (flag) throw OuterException.Inner()
            }

            /** Caught via outer sealed class. */
            fun caughtByOuter() {
                try {
                    throw OuterException.Signature()
                } catch (_: OuterException) {
                }
            }

            /** Undocumented nested exception throw. */
            fun undocumentedNested(flag: Boolean) {
                if (flag) throw OuterException.Inner()
            }
        """.trimIndent()
        val findings = rule.compileAndLint(code)
        assertEquals(1, findings.size)
        assertTrue(findings[0].message.contains("OuterException.Inner"))
    }

    @Test
    fun ignoresCaughtExceptionsVariableRethrowsCallbacksAndNestedFunctions() {
        val code = """
            /** Handled and deferred throws should not be reported. */
            fun safe(helper: (() -> Unit) -> Unit, action: () -> Unit) {
                try {
                    run {
                        throw IllegalArgumentException("caught")
                    }
                } catch (_: IllegalArgumentException) {
                }

                try {
                    throw IllegalStateException("caught broadly")
                } catch (e: Exception) {
                    throwExceptionHelper(e)
                }

                val deferred = {
                    throw UnsupportedOperationException("not thrown here")
                }
                helper {
                    throw UnsupportedOperationException("callback")
                }

                fun localHelper() {
                    throw IllegalStateException("local")
                }
                localHelper()
                action()
            }

            /** Rethrows a variable inside catch block. */
            fun wrapCatch() {
                try {
                    println("work")
                } catch (e: IllegalStateException) {
                    throw e
                }
            }

            private fun throwExceptionHelper(e: Exception) {
                println(e)
            }
        """.trimIndent()
        assertEquals(0, rule.compileAndLint(code).size)
    }

    @Test
    fun ignoresExceptionsInConfigurableListAndRequiresDescription() {
        val blankDesc = """
            /**
             * Missing description on throws tag.
             *
             * @throws IllegalArgumentException
             */
            fun bad() {
                throw IllegalArgumentException("x")
            }
        """.trimIndent()
        assertEquals(1, rule.compileAndLint(blankDesc).size)

        val customIgnored = MissingKDocThrows(
            TestConfig("ignoredExceptions" to listOf("IllegalStateException"))
        )
        val ignoredCode = """
            /** Custom ignored exception. */
            fun skipped() {
                throw IllegalStateException("x")
            }
        """.trimIndent()
        assertEquals(0, customIgnored.compileAndLint(ignoredCode).size)
    }
}
