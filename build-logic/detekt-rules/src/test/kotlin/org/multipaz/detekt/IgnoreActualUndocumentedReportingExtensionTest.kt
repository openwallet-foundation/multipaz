package org.multipaz.detekt

import io.gitlab.arturbosch.detekt.api.Config
import io.gitlab.arturbosch.detekt.api.Finding
import io.gitlab.arturbosch.detekt.rules.documentation.UndocumentedPublicClass
import io.gitlab.arturbosch.detekt.rules.documentation.UndocumentedPublicFunction
import io.gitlab.arturbosch.detekt.rules.documentation.UndocumentedPublicProperty
import io.gitlab.arturbosch.detekt.test.lint
import org.jetbrains.kotlin.psi.KtNamedDeclaration
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class IgnoreActualUndocumentedReportingExtensionTest {
    private val extension = IgnoreActualUndocumentedReportingExtension()

    private fun runDocRules(code: String): List<Finding> =
        UndocumentedPublicClass(Config.empty).lint(code) +
            UndocumentedPublicFunction(Config.empty).lint(code) +
            UndocumentedPublicProperty(Config.empty).lint(code)

    @Test
    fun runsBeforeBaselineResultMapping() {
        assertTrue(extension.priority > -1)
    }

    @Test
    fun filtersUndocumentedActualDeclarations() {
        val code = """
            actual class ActualClass {
                actual fun actualMethod() {}
                actual val actualProperty: Int = 1
                actual var mutableProperty: String = ""
                actual companion object {
                    actual val companionProp: Int = 2
                }
            }

            actual object ActualObject

            actual interface ActualInterface {
                actual fun interfaceMethod()
            }

            actual enum class ActualEnum {
                FIRST,
                SECOND,
            }

            actual fun topLevelActualFun() {}

            actual val topLevelActualProp: Int = 3
        """.trimIndent()

        val raw = runDocRules(code)
        assertTrue(raw.isNotEmpty(), "Expected raw UndocumentedPublic* findings on actual declarations")

        val transformed = extension.transformFindings(mapOf("comments" to raw))
        assertEquals(emptyList(), transformed["comments"])
    }

    @Test
    fun keepsUndocumentedNonActualDeclarationsIncludingMembersInsideActualClass() {
        val code = """
            actual class ActualClass actual constructor(
                val accidentalPublicProp: Boolean,
            ) {
                fun extraPlatformHelper() {}
                val extraPlatformProp: Int = 0
                class ExtraNestedClass
            }

            class PlatformOnlyClass
            fun platformOnlyFun() {}
            val platformOnlyProp: String = "x"
        """.trimIndent()

        val raw = runDocRules(code)
        val transformed = extension.transformFindings(mapOf("comments" to raw)).getValue("comments")
        val names = transformed.mapNotNull { (it.entity.ktElement as? KtNamedDeclaration)?.name }.toSet()

        assertEquals(
            setOf(
                "accidentalPublicProp",
                "extraPlatformHelper",
                "extraPlatformProp",
                "ExtraNestedClass",
                "PlatformOnlyClass",
                "platformOnlyFun",
                "platformOnlyProp",
            ),
            names,
        )
    }

    @Test
    fun neverFiltersNonDocumentationRulesOnActualDeclarations() {
        val code = """
            actual data class BadActual actual constructor(actual val data: ByteArray)
        """.trimIndent()

        val docFindings = runDocRules(code)
        val ruleFindings = NoByteArrayInDataClass(Config.empty).lint(code)
        val transformed = extension.transformFindings(
            mapOf(
                "comments" to docFindings,
                "multipaz" to ruleFindings,
            )
        )

        assertEquals(emptyList(), transformed["comments"])
        assertEquals(1, transformed.getValue("multipaz").size)
    }
}
