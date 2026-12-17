package org.multipaz.detekt

import io.gitlab.arturbosch.detekt.api.CodeSmell
import io.gitlab.arturbosch.detekt.api.Config
import io.gitlab.arturbosch.detekt.api.Debt
import io.gitlab.arturbosch.detekt.api.Entity
import io.gitlab.arturbosch.detekt.api.Issue
import io.gitlab.arturbosch.detekt.api.Rule
import io.gitlab.arturbosch.detekt.api.Severity
import io.gitlab.arturbosch.detekt.api.config
import org.jetbrains.kotlin.com.intellij.psi.util.PsiTreeUtil
import org.jetbrains.kotlin.psi.KtCallExpression
import org.jetbrains.kotlin.psi.KtClassLiteralExpression
import org.jetbrains.kotlin.psi.KtClassOrObject
import org.jetbrains.kotlin.psi.KtDotQualifiedExpression
import org.jetbrains.kotlin.psi.KtExpression
import org.jetbrains.kotlin.psi.KtLabeledExpression
import org.jetbrains.kotlin.psi.KtLambdaArgument
import org.jetbrains.kotlin.psi.KtLambdaExpression
import org.jetbrains.kotlin.psi.KtNameReferenceExpression
import org.jetbrains.kotlin.psi.KtNamedFunction
import org.jetbrains.kotlin.psi.KtThrowExpression
import org.jetbrains.kotlin.psi.KtTreeVisitorVoid
import org.jetbrains.kotlin.psi.KtTryExpression
import org.jetbrains.kotlin.psi.KtUserType
import org.jetbrains.kotlin.psi.KtValueArgument
import org.jetbrains.kotlin.psi.KtValueArgumentList

/**
 * Reports documented public (and optionally `protected`) non-`override`, non-`actual` functions
 * that declare `@Throws(...)` or contain direct uncaught `throw Type(...)` statements without a
 * corresponding described `@throws` (or `@exception`) KDoc tag.
 */
class MissingKDocThrows(config: Config = Config.empty) : Rule(config) {
    override val issue = Issue(
        id = javaClass.simpleName,
        severity = Severity.Maintainability,
        description = "Documented public functions with @Throws annotations or direct uncaught " +
            "throw expressions must document each exception with a @throws KDoc tag.",
        debt = Debt.FIVE_MINS,
    )

    private val searchProtectedFunction: Boolean by config(defaultValue = true)
    private val ignoredExceptions: List<String> by config(
        defaultValue = listOf("CancellationException")
    )

    private data class ExceptionRef(
        val displayName: String,
        val matchNames: Set<String>,
    )

    override fun visitNamedFunction(function: KtNamedFunction) {
        super.visitNamedFunction(function)
        if (!function.shouldCheckKDocTags(searchProtectedFunction)) return
        val docComment = function.docComment ?: return

        val ignored = ignoredExceptions.map { it.trim() }.filter { it.isNotEmpty() }.toSet()
        val requiredByDisplayName = linkedMapOf<String, ExceptionRef>()
        for (ref in collectThrowsAnnotationExceptions(function)) {
            if (ref.matchNames.none { it in ignored }) {
                requiredByDisplayName.putIfAbsent(ref.displayName, ref)
            }
        }
        for (ref in collectDirectThrownExceptions(function.bodyExpression)) {
            if (ref.matchNames.none { it in ignored }) {
                requiredByDisplayName.putIfAbsent(ref.displayName, ref)
            }
        }
        if (requiredByDisplayName.isEmpty()) return

        val documentedThrows = buildSet {
            for (tag in docComment.allTagsNamed("throws", "exception")) {
                if (!tag.hasDescription()) continue
                val subject = tag.normalizedSubjectName() ?: continue
                buildExceptionRef(subject)?.let { addAll(it.matchNames) }
                subject.substringAfterLast('.').trim().takeIf { it.isNotEmpty() }?.let { add(it) }
            }
        }

        val missing = requiredByDisplayName.values
            .filter { ref -> ref.matchNames.none { it in documentedThrows } }
            .map { it.displayName }

        if (missing.isNotEmpty()) {
            report(
                CodeSmell(
                    issue = issue,
                    entity = Entity.atName(function),
                    message = "Function '${function.name}' is missing described @throws KDoc " +
                        "tags for: ${missing.joinToString(", ")}.",
                )
            )
        }
    }

    private fun collectThrowsAnnotationExceptions(function: KtNamedFunction): List<ExceptionRef> {
        val result = mutableListOf<ExceptionRef>()
        for (entry in function.annotationEntries) {
            if (entry.shortName?.asString() != "Throws") continue
            val argList = entry.valueArgumentList ?: continue
            val literals = PsiTreeUtil.findChildrenOfType(
                argList,
                KtClassLiteralExpression::class.java,
            )
            for (literal in literals) {
                buildExceptionRef(literal.receiverExpression?.text)?.let { result.add(it) }
            }
        }
        return result
    }

    private fun collectDirectThrownExceptions(body: KtExpression?): List<ExceptionRef> {
        if (body == null) return emptyList()
        val thrown = mutableListOf<ExceptionRef>()
        val caughtStack = mutableListOf<Set<String>>()

        body.accept(
            object : KtTreeVisitorVoid() {
                override fun visitNamedFunction(function: KtNamedFunction) {
                    // Do not traverse nested/local functions.
                }

                override fun visitClassOrObject(classOrObject: KtClassOrObject) {
                    // Do not traverse local classes or object literals.
                }

                override fun visitLambdaExpression(lambdaExpression: KtLambdaExpression) {
                    val calleeName = enclosingSynchronousCallName(lambdaExpression)
                    if (calleeName != null && calleeName in INLINE_LAMBDA_HELPERS) {
                        super.visitLambdaExpression(lambdaExpression)
                    }
                }

                override fun visitTryExpression(expression: KtTryExpression) {
                    val caughtTypes = expression.catchClauses.mapNotNull { clause ->
                        val typeElement = clause.catchParameter?.typeReference?.typeElement
                        val rawType = when (typeElement) {
                            is KtUserType -> typeElement.text?.substringBefore('<')
                            else -> typeElement?.text?.substringBefore('<')
                        }?.trim()
                        buildExceptionRef(rawType)?.displayName
                            ?: rawType?.substringAfterLast('.')?.trim()?.takeIf { it.isNotEmpty() }
                    }.toSet()

                    caughtStack.add(caughtTypes)
                    try {
                        expression.tryBlock.accept(this)
                    } finally {
                        caughtStack.removeAt(caughtStack.lastIndex)
                    }

                    for (clause in expression.catchClauses) {
                        clause.catchBody?.accept(this)
                    }
                    expression.finallyBlock?.let { it.finalExpression.accept(this) }
                }

                override fun visitThrowExpression(expression: KtThrowExpression) {
                    val exceptionRef = extractThrownExceptionRef(expression.thrownExpression)
                    if (exceptionRef != null && !isCaught(exceptionRef, caughtStack)) {
                        thrown.add(exceptionRef)
                    }
                }
            }
        )
        return thrown
    }

    private fun extractThrownExceptionRef(expr: KtExpression?): ExceptionRef? {
        val rawTarget: String? = when (expr) {
            is KtCallExpression -> expr.calleeExpression?.text
            is KtDotQualifiedExpression -> {
                val call = expr.selectorExpression as? KtCallExpression ?: return null
                val callee = call.calleeExpression?.text?.trim()?.takeIf { it.isNotEmpty() }
                    ?: return null
                val receiverChain = extractSimpleDottedName(expr.receiverExpression)
                if (receiverChain != null) "$receiverChain.$callee" else callee
            }
            else -> null
        }
        return buildExceptionRef(rawTarget)
    }

    private fun extractSimpleDottedName(expr: KtExpression?): String? = when (expr) {
        is KtNameReferenceExpression -> expr.getReferencedName()
        is KtDotQualifiedExpression -> {
            val left = extractSimpleDottedName(expr.receiverExpression)
            val right = (expr.selectorExpression as? KtNameReferenceExpression)?.getReferencedName()
            if (left != null && right != null) "$left.$right" else right
        }
        else -> null
    }

    private fun buildExceptionRef(rawQualifiedText: String?): ExceptionRef? {
        val cleaned = rawQualifiedText?.trim()?.takeIf { it.isNotEmpty() } ?: return null
        val parts = cleaned.split('.').map { it.trim() }
        if (parts.any { it.isEmpty() }) return null
        val leaf = parts.last()
        if (leaf.firstOrNull()?.isUpperCase() != true) return null

        val trailingUpper = mutableListOf<String>()
        for (i in parts.indices.reversed()) {
            val seg = parts[i]
            if (seg.firstOrNull()?.isUpperCase() == true) {
                trailingUpper.add(seg)
            } else {
                break
            }
        }
        trailingUpper.reverse()

        val displayName = trailingUpper.joinToString(".")
        val matchNames = linkedSetOf<String>()
        for (len in 1..trailingUpper.size) {
            matchNames.add(trailingUpper.subList(0, len).joinToString("."))
        }
        matchNames.add(leaf)
        return ExceptionRef(displayName = displayName, matchNames = matchNames)
    }

    private fun isCaught(exceptionRef: ExceptionRef, caughtStack: List<Set<String>>): Boolean =
        caughtStack.any { caughtTypes ->
            exceptionRef.matchNames.any { it in caughtTypes } ||
                "Exception" in caughtTypes ||
                "RuntimeException" in caughtTypes ||
                "Throwable" in caughtTypes
        }

    private fun enclosingSynchronousCallName(lambda: KtLambdaExpression): String? {
        val argParent = when (val parent = lambda.parent) {
            is KtLabeledExpression -> parent.parent
            else -> parent
        }
        val call = when (argParent) {
            is KtLambdaArgument -> argParent.parent as? KtCallExpression
            is KtValueArgument -> (argParent.parent as? KtValueArgumentList)?.parent as? KtCallExpression
            else -> null
        }
        return call?.calleeExpression?.text?.substringAfterLast('.')?.trim()
    }

    private companion object {
        val INLINE_LAMBDA_HELPERS = setOf(
            "run",
            "let",
            "apply",
            "also",
            "with",
            "use",
            "synchronized",
            "withLock",
            "withContext",
            "coroutineScope",
            "supervisorScope",
            "withTimeout",
            "withTimeoutOrNull",
            "memScoped",
            "usePinned",
            "withUnsafeByteArray",
            "forEach",
            "forEachIndexed",
            "map",
            "mapNotNull",
            "flatMap",
            "filter",
            "buildList",
            "buildMap",
            "buildSet",
            "buildString",
            "buildByteString",
            "buildCborMap",
            "buildCborArray",
            "putCborMap",
            "putCborArray",
            "addCborMap",
            "addCborArray",
            "transaction",
            "inTransaction",
            "retry",
        )
    }
}
