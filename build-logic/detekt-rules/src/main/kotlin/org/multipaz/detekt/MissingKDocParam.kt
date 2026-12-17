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

/**
 * Reports documented public (and optionally `protected`) non-`override`, non-`actual` functions
 * that are missing a described `@param` KDoc tag for one or more value parameters.
 */
class MissingKDocParam(config: Config = Config.empty) : Rule(config) {
    override val issue = Issue(
        id = javaClass.simpleName,
        severity = Severity.Maintainability,
        description = "Documented public functions must include a @param tag with a description " +
            "for each value parameter.",
        debt = Debt.FIVE_MINS,
    )

    private val searchProtectedFunction: Boolean by config(defaultValue = true)

    override fun visitNamedFunction(function: KtNamedFunction) {
        super.visitNamedFunction(function)
        if (!function.shouldCheckKDocTags(searchProtectedFunction)) return
        val docComment = function.docComment ?: return

        val paramNames = function.valueParameters
            .mapNotNull { param -> param.name?.takeIf { it.isNotBlank() && it != "_" } }
        if (paramNames.isEmpty()) return

        val documentedParams = docComment.allTagsNamed("param")
            .filter { it.hasDescription() }
            .mapNotNull { it.normalizedSubjectName() }
            .toSet()

        val missing = paramNames.filter { it !in documentedParams }
        if (missing.isNotEmpty()) {
            report(
                CodeSmell(
                    issue = issue,
                    entity = Entity.atName(function),
                    message = "Function '${function.name}' is missing described @param KDoc tags " +
                        "for: ${missing.joinToString(", ")}.",
                )
            )
        }
    }
}
