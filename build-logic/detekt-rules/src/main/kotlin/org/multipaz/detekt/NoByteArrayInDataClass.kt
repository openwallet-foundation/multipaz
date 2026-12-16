package org.multipaz.detekt

import io.gitlab.arturbosch.detekt.api.CodeSmell
import io.gitlab.arturbosch.detekt.api.Config
import io.gitlab.arturbosch.detekt.api.Debt
import io.gitlab.arturbosch.detekt.api.Entity
import io.gitlab.arturbosch.detekt.api.Issue
import io.gitlab.arturbosch.detekt.api.Rule
import io.gitlab.arturbosch.detekt.api.Severity
import org.jetbrains.kotlin.psi.KtClass
import org.jetbrains.kotlin.psi.KtNullableType
import org.jetbrains.kotlin.psi.KtTypeElement
import org.jetbrains.kotlin.psi.KtTypeReference
import org.jetbrains.kotlin.psi.KtUserType

/**
 * Reports `data class` declarations that hold `ByteArray` values (directly or within generic
 * type arguments). Compiler-generated `equals`, `hashCode`, and `toString` on arrays use
 * reference identity rather than structural equality.
 */
class NoByteArrayInDataClass(config: Config = Config.empty) : Rule(config) {
    override val issue = Issue(
        id = javaClass.simpleName,
        severity = Severity.Defect,
        description = "Data classes must not contain ByteArray properties because array " +
            "equals/hashCode/toString use reference identity. Use ByteString instead, or use " +
            "SecureByteString or a regular class for secret key material.",
        debt = Debt.TEN_MINS,
    )

    override fun visitClass(klass: KtClass) {
        super.visitClass(klass)
        if (!klass.isData()) return

        for (param in klass.primaryConstructorParameters) {
            val typeRef = param.typeReference ?: continue
            if (containsByteArrayType(typeRef)) {
                report(
                    CodeSmell(
                        issue = issue,
                        entity = Entity.from(param),
                        message = "Data class '${klass.name}' has parameter '${param.name}' " +
                            "of type '${typeRef.text}'. Use ByteString instead of ByteArray " +
                            "(or SecureByteString / a regular class for secret key material).",
                    )
                )
            }
        }

        for (prop in klass.getProperties()) {
            val typeRef = prop.typeReference ?: continue
            if (containsByteArrayType(typeRef)) {
                report(
                    CodeSmell(
                        issue = issue,
                        entity = Entity.from(prop),
                        message = "Data class '${klass.name}' has property '${prop.name}' " +
                            "of type '${typeRef.text}'. Use ByteString instead of ByteArray " +
                            "(or SecureByteString / a regular class for secret key material).",
                    )
                )
            }
        }
    }

    private fun containsByteArrayType(typeRef: KtTypeReference): Boolean =
        containsByteArrayInElement(typeRef.typeElement)

    private fun containsByteArrayInElement(typeElement: KtTypeElement?): Boolean {
        return when (typeElement) {
            null -> false
            is KtNullableType -> containsByteArrayInElement(typeElement.innerType)
            is KtUserType -> {
                val refName = typeElement.referencedName
                val qualifierText = typeElement.qualifier?.text
                val isByteArray = refName == "ByteArray" &&
                    (qualifierText == null || qualifierText == "kotlin")
                if (isByteArray) {
                    true
                } else {
                    typeElement.typeArguments.any { projection ->
                        val innerRef = projection.typeReference
                        innerRef != null && containsByteArrayType(innerRef)
                    }
                }
            }
            else -> false
        }
    }
}
