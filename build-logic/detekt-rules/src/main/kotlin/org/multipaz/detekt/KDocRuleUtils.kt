package org.multipaz.detekt

import org.jetbrains.kotlin.com.intellij.psi.PsiElement
import org.jetbrains.kotlin.kdoc.psi.api.KDoc
import org.jetbrains.kotlin.kdoc.psi.impl.KDocTag
import org.jetbrains.kotlin.lexer.KtTokens
import org.jetbrains.kotlin.psi.KtClassOrObject
import org.jetbrains.kotlin.psi.KtFunction
import org.jetbrains.kotlin.psi.KtLambdaExpression
import org.jetbrains.kotlin.psi.KtModifierListOwner
import org.jetbrains.kotlin.psi.KtNamedFunction
import org.jetbrains.kotlin.psi.KtObjectDeclaration
import org.jetbrains.kotlin.psi.KtProperty

/**
 * Returns `true` when [this] named function has a KDoc block and is a visible non-`override`,
 * non-`actual` API whose `@param` / `@return` / `@throws` tags should be validated.
 */
internal fun KtNamedFunction.shouldCheckKDocTags(searchProtectedFunction: Boolean): Boolean {
    if (funKeyword == null || isLocal || docComment == null) return false
    if (hasModifier(KtTokens.OVERRIDE_KEYWORD) || hasModifier(KtTokens.ACTUAL_KEYWORD)) return false
    if (!isVisibleModifierOwner(searchProtectedFunction)) return false

    var current: PsiElement? = parent
    while (current != null) {
        when (current) {
            is KtFunction, is KtLambdaExpression, is KtProperty -> return false
            is KtClassOrObject -> {
                if ((current as? KtObjectDeclaration)?.isObjectLiteral() == true) return false
                if (!current.isVisibleModifierOwner(searchProtectedFunction)) return false
            }
        }
        current = current.parent
    }
    return true
}

private fun KtModifierListOwner.isVisibleModifierOwner(allowProtected: Boolean): Boolean {
    if (hasModifier(KtTokens.PRIVATE_KEYWORD) || hasModifier(KtTokens.INTERNAL_KEYWORD)) {
        return false
    }
    if (hasModifier(KtTokens.PROTECTED_KEYWORD) && !allowProtected) {
        return false
    }
    return true
}

internal fun KDoc.allTagsNamed(vararg names: String): List<KDocTag> =
    getAllSections().flatMap { section ->
        names.flatMap { name -> section.findTagsByName(name) }
    }

internal fun KDocTag.normalizedSubjectName(): String? =
    getSubjectName()
        ?.trim()
        ?.removeSurrounding("[", "]")
        ?.trim()
        ?.takeIf { it.isNotEmpty() }

internal fun KDocTag.hasDescription(): Boolean = getContent().isNotBlank()
