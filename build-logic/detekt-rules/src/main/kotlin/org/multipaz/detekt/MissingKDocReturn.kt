package org.multipaz.detekt

import io.gitlab.arturbosch.detekt.api.CodeSmell
import io.gitlab.arturbosch.detekt.api.Config
import io.gitlab.arturbosch.detekt.api.Debt
import io.gitlab.arturbosch.detekt.api.Entity
import io.gitlab.arturbosch.detekt.api.Issue
import io.gitlab.arturbosch.detekt.api.Rule
import io.gitlab.arturbosch.detekt.api.Severity
import io.gitlab.arturbosch.detekt.api.config
import org.jetbrains.kotlin.psi.KtNamedFunction
import org.jetbrains.kotlin.psi.KtThrowExpression

/**
 * Reports documented public (and optionally `protected`) non-`override`, non-`actual` functions
 * that return a value (including expression-body functions without an explicit `: Unit` or
 * `: Nothing` type) without a described `@return` KDoc tag.
 */
class MissingKDocReturn(config: Config = Config.empty) : Rule(config) {
    override val issue = Issue(
        id = javaClass.simpleName,
        severity = Severity.Maintainability,
        description = "Documented public functions returning a value must include a @return tag " +
            "with a description.",
        debt = Debt.FIVE_MINS,
    )

    private val searchProtectedFunction: Boolean by config(defaultValue = true)

    override fun visitNamedFunction(function: KtNamedFunction) {
        super.visitNamedFunction(function)
        if (!function.shouldCheckKDocTags(searchProtectedFunction)) return
        val docComment = function.docComment ?: return

        val typeRef = function.typeReference
        val requiresReturnDoc = if (typeRef != null) {
            val normalizedType = typeRef.typeElement?.text?.replace(Regex("\\s+"), "")
            normalizedType !in UNIT_AND_NOTHING_TYPES
        } else {
            function.hasBody() &&
                !function.hasBlockBody() &&
                function.bodyExpression !is KtThrowExpression
        }
        if (!requiresReturnDoc) return

        val hasReturnDoc = docComment.allTagsNamed("return").any { it.hasDescription() }
        if (hasReturnDoc) return

        val message = if (typeRef == null) {
            "Function '${function.name}' has an expression body without an explicit return type " +
                "and is missing a described @return KDoc tag (add ': Unit' or use a block " +
                "body if it returns Unit)."
        } else {
            "Function '${function.name}' returns '${typeRef.text}' and is missing a described " +
                "@return KDoc tag."
        }
        report(
            CodeSmell(
                issue = issue,
                entity = Entity.atName(function),
                message = message,
            )
        )
    }

    private companion object {
        val UNIT_AND_NOTHING_TYPES = setOf("Unit", "kotlin.Unit", "Nothing", "kotlin.Nothing")
    }
}
