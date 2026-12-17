package org.multipaz.detekt

import io.gitlab.arturbosch.detekt.api.Finding
import io.gitlab.arturbosch.detekt.api.ReportingExtension
import io.gitlab.arturbosch.detekt.api.RuleSetId
import io.gitlab.arturbosch.detekt.api.UnstableApi
import org.jetbrains.kotlin.com.intellij.psi.util.PsiTreeUtil
import org.jetbrains.kotlin.lexer.KtTokens
import org.jetbrains.kotlin.psi.KtClass
import org.jetbrains.kotlin.psi.KtElement
import org.jetbrains.kotlin.psi.KtEnumEntry
import org.jetbrains.kotlin.psi.KtModifierListOwner

/**
 * Filters `UndocumentedPublic*` Detekt findings on Kotlin Multiplatform `actual` declarations.
 *
 * KDoc belongs on `expect` declarations in `commonMain` rather than being duplicated across every
 * platform's `actual` implementation. Non-documentation rules (such as `ForbiddenImport` and
 * `NoByteArrayInDataClass`), non-`actual` declarations inside platform source sets, and
 * non-`actual` members declared inside an `actual` class remain enforced.
 */
@OptIn(UnstableApi::class)
class IgnoreActualUndocumentedReportingExtension : ReportingExtension {
    override val id: String = "IgnoreActualUndocumentedReportingExtension"

    // Run strictly before Detekt's built-in BaselineResultMapping (priority = -1) so `actual`
    // declarations are filtered prior to baseline matching or generation.
    override val priority: Int = 100

    override fun transformFindings(
        findings: Map<RuleSetId, List<Finding>>,
    ): Map<RuleSetId, List<Finding>> {
        var changed = false
        val transformed = findings.mapValues { (_, list) ->
            val filtered = list.filterNot { finding ->
                finding.issue.id in UNDOCUMENTED_RULE_IDS &&
                    isActualDeclaration(finding.entity.ktElement)
            }
            if (filtered.size != list.size) {
                changed = true
            }
            filtered
        }
        return if (changed) transformed else findings
    }

    private fun isActualDeclaration(element: KtElement?): Boolean {
        if (element == null) return false
        if ((element as? KtModifierListOwner)?.hasModifier(KtTokens.ACTUAL_KEYWORD) == true) {
            return true
        }
        // Enum entries inside an `actual enum class` cannot carry `actual` directly in Kotlin.
        if (element is KtEnumEntry) {
            val enclosingClass = PsiTreeUtil.getParentOfType(element, KtClass::class.java, true)
            if (enclosingClass?.hasModifier(KtTokens.ACTUAL_KEYWORD) == true) {
                return true
            }
        }
        return false
    }

    private companion object {
        val UNDOCUMENTED_RULE_IDS = setOf(
            "UndocumentedPublicClass",
            "UndocumentedPublicFunction",
            "UndocumentedPublicProperty",
        )
    }
}
