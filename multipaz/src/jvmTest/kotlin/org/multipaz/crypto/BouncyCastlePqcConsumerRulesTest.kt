package org.multipaz.crypto

import kotlinx.coroutines.test.runTest
import kotlinx.io.bytestring.encodeToByteString
import org.multipaz.testUtilSetupCryptoProvider
import java.io.File
import java.lang.reflect.Modifier
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class BouncyCastlePqcConsumerRulesTest {

    @BeforeTest
    fun setup() = testUtilSetupCryptoProvider()

    private data class ConsumerRule(
        val condition: String?,
        val kind: String,
        val className: String,
        val members: List<String>,
    )

    private fun resolveProjectFile(relativeToMultipaz: String): File {
        val direct = File(relativeToMultipaz)
        if (direct.isFile) {
            return direct
        }
        val fromRoot = File("multipaz", relativeToMultipaz)
        check(fromRoot.isFile) {
            "Could not locate $relativeToMultipaz from working directory ${File("").absolutePath}"
        }
        return fromRoot
    }

    private fun parseConsumerRules(proText: String): List<ConsumerRule> {
        val stripped = proText
            .lineSequence()
            .map { line -> line.substringBefore('#').trim() }
            .filter { it.isNotEmpty() }
            .joinToString("\n")

        assertFalse(stripped.contains("-dontwarn"), "consumer-rules.pro must not contain -dontwarn")

        val rules = mutableListOf<ConsumerRule>()
        var pendingIf: String? = null
        var i = 0
        while (i < stripped.length) {
            while (i < stripped.length && stripped[i].isWhitespace()) i++
            if (i >= stripped.length) break

            if (stripped.startsWith("-if ", i)) {
                check(pendingIf == null) { "Consecutive -if directives without a -keep rule" }
                val lineEnd = stripped.indexOf('\n', i).let { if (it == -1) stripped.length else it }
                pendingIf = stripped.substring(i, lineEnd).trim()
                i = lineEnd
                continue
            }

            if (stripped.startsWith("-keep", i)) {
                val braceOpen = stripped.indexOf('{', i)
                val nextRule = stripped.indexOf("\n-", i)
                val hasBlock = braceOpen != -1 && (nextRule == -1 || braceOpen < nextRule)
                val headerEnd = if (hasBlock) braceOpen else if (nextRule != -1) nextRule else stripped.length
                val headerTokens = stripped.substring(i, headerEnd).trim().split(Regex("\\s+"))
                check(headerTokens.size == 3 && headerTokens[0] == "-keep") {
                    "Unexpected -keep header: $headerTokens"
                }
                val kind = headerTokens[1]
                check(kind == "class" || kind == "interface") { "Unexpected class kind '$kind'" }
                val className = headerTokens[2]

                val members = if (hasBlock) {
                    val braceClose = stripped.indexOf('}', braceOpen + 1)
                    check(braceClose != -1) { "Unclosed '{' for $className" }
                    i = braceClose + 1
                    stripped.substring(braceOpen + 1, braceClose)
                        .split(';')
                        .map { it.trim().replace(Regex("\\s+"), " ") }
                        .filter { it.isNotEmpty() }
                } else {
                    i = headerEnd
                    emptyList()
                }

                rules.add(ConsumerRule(pendingIf, kind, className, members))
                pendingIf = null
                continue
            }

            error("Unexpected directive in consumer-rules.pro near: ${stripped.substring(i).take(80)}")
        }
        check(pendingIf == null) { "Trailing -if without a following -keep rule: $pendingIf" }
        return rules
    }

    private fun resolveJavaType(typeName: String): Class<*> = when (typeName) {
        "void" -> Void.TYPE
        "boolean" -> Boolean::class.javaPrimitiveType!!
        "int" -> Int::class.javaPrimitiveType!!
        "byte[]" -> ByteArray::class.java
        else -> Class.forName(typeName)
    }

    private fun verifyMemberAgainstRuntimeClass(clazz: Class<*>, memberSpec: String) {
        if ('(' !in memberSpec) {
            val tokens = memberSpec.split(' ')
            check(tokens.size == 5 && tokens[0] == "public" && tokens[1] == "static" && tokens[2] == "final") {
                "Unexpected field rule '$memberSpec' on ${clazz.name}"
            }
            val expectedType = resolveJavaType(tokens[3])
            val fieldName = tokens[4]
            val field = clazz.getField(fieldName)
            assertTrue(Modifier.isPublic(field.modifiers), "${clazz.name}.$fieldName must be public")
            assertTrue(Modifier.isStatic(field.modifiers), "${clazz.name}.$fieldName must be static")
            assertTrue(Modifier.isFinal(field.modifiers), "${clazz.name}.$fieldName must be final")
            assertEquals(expectedType, field.type, "Field type mismatch for ${clazz.name}.$fieldName")
            return
        }

        val sigOpen = memberSpec.indexOf('(')
        val sigClose = memberSpec.lastIndexOf(')')
        check(sigOpen != -1 && sigClose > sigOpen) { "Malformed member rule '$memberSpec' on ${clazz.name}" }
        val prefixTokens = memberSpec.substring(0, sigOpen).trim().split(' ')
        val paramsRaw = memberSpec.substring(sigOpen + 1, sigClose).trim()
        val paramClasses = if (paramsRaw.isEmpty()) {
            emptyArray()
        } else {
            paramsRaw.split(',').map { resolveJavaType(it.trim()) }.toTypedArray()
        }

        if (prefixTokens.size == 2 && prefixTokens[0] == "public" && prefixTokens[1] == "<init>") {
            val ctor = clazz.getConstructor(*paramClasses)
            assertTrue(Modifier.isPublic(ctor.modifiers), "Constructor on ${clazz.name} must be public")
            return
        }

        check(prefixTokens.firstOrNull() == "public") {
            "Expected public modifier in '$memberSpec' on ${clazz.name}"
        }
        val isStatic = prefixTokens.getOrNull(1) == "static"
        val returnTypeIdx = if (isStatic) 2 else 1
        check(prefixTokens.size == returnTypeIdx + 2) {
            "Unexpected method header '$memberSpec' on ${clazz.name}"
        }
        val expectedReturn = resolveJavaType(prefixTokens[returnTypeIdx])
        val methodName = prefixTokens[returnTypeIdx + 1]
        val method = clazz.getMethod(methodName, *paramClasses)
        assertTrue(Modifier.isPublic(method.modifiers), "${clazz.name}.$methodName must be public")
        assertEquals(isStatic, Modifier.isStatic(method.modifiers), "Static mismatch on ${clazz.name}.$methodName")
        assertEquals(expectedReturn, method.returnType, "Return type mismatch on ${clazz.name}.$methodName")
    }

    @Test
    fun testConsumerRulesCoverBouncyCastlePqcReflection() {
        val rulesFile = resolveProjectFile("consumer-rules.pro")
        val sourceFile = resolveProjectFile("src/javaSharedMain/kotlin/org/multipaz/crypto/BouncyCastlePqc.kt")
        val rulesText = rulesFile.readText()
        val sourceText = sourceFile.readText()

        assertFalse(
            rulesText.contains("org.bouncycastle.jce.provider") ||
                rulesText.contains("org.bouncycastle.jcajce.provider"),
            "consumer-rules.pro must not keep JCA/JCE BouncyCastleProvider SPIs",
        )

        val rules = parseConsumerRules(rulesText)
        assertTrue(rules.isNotEmpty(), "consumer-rules.pro must not be empty")

        for (rule in rules) {
            assertEquals(
                "-if class org.multipaz.crypto.BouncyCastlePqc",
                rule.condition,
                "Rule for ${rule.className} must be gated with -if class org.multipaz.crypto.BouncyCastlePqc",
            )
            assertTrue(
                rule.className.startsWith("org.bouncycastle."),
                "Unexpected non-BouncyCastle rule for ${rule.className}",
            )
        }

        val rulesByClass = rules.associateBy { it.className }
        assertEquals(rules.size, rulesByClass.size, "Duplicate class rules in consumer-rules.pro")

        val referencedClasses = Regex(""""(org\.bouncycastle\.[^"]+)"""")
            .findAll(sourceText)
            .map { it.groupValues[1] }
            .toSet()
        assertTrue(referencedClasses.isNotEmpty(), "Expected Bouncy Castle class literals in BouncyCastlePqc.kt")
        for (className in referencedClasses) {
            assertTrue(
                className in rulesByClass,
                "Missing consumer-rules.pro entry for reflected class $className",
            )
        }

        val reflectedFields = Regex("""->\s*"(ml_[^"]+)"""")
            .findAll(sourceText)
            .map { it.groupValues[1] }
            .toSet()
        assertEquals(
            setOf("ml_dsa_44", "ml_dsa_65", "ml_dsa_87", "ml_kem_512", "ml_kem_768", "ml_kem_1024"),
            reflectedFields,
        )
        for (fieldName in reflectedFields) {
            // Both standard org.bouncycastle.crypto.* and legacy org.bouncycastle.pqc.crypto.*.
            val expectedRuleCount = 2
            val matchingRules = rules.count { rule ->
                rule.members.any { it.endsWith(" $fieldName") }
            }
            assertEquals(
                expectedRuleCount,
                matchingRules,
                "Expected $expectedRuleCount rules preserving reflected field $fieldName",
            )
        }

        val reflectedMethods = Regex("""\.getMethod\(\s*"([^"]+)"""")
            .findAll(sourceText)
            .map { it.groupValues[1] }
            .toSet()
        assertTrue(reflectedMethods.isNotEmpty(), "Expected getMethod() calls in BouncyCastlePqc.kt")
        val keptMethodNames = rules.flatMap { rule ->
            rule.members.mapNotNull { member ->
                if ('(' !in member) null else member.substringBefore('(').substringAfterLast(' ')
            }
        }.toSet()
        for (methodName in reflectedMethods) {
            assertTrue(
                methodName in keptMethodNames,
                "Missing consumer-rules.pro member rule for reflected method $methodName",
            )
        }

        // Verify every non-legacy (BC 1.87+) class and member signature resolves at runtime.
        for (rule in rules) {
            if (rule.className.startsWith("org.bouncycastle.pqc.crypto.")) {
                continue
            }
            val clazz = Class.forName(rule.className)
            assertEquals(
                rule.kind == "interface",
                clazz.isInterface,
                "Class/interface kind mismatch for ${rule.className}",
            )
            for (member in rule.members) {
                verifyMemberAgainstRuntimeClass(clazz, member)
            }
        }

        // Verify 1:1 parity between BC 1.87+ PQC rules and legacy BC <= 1.83 rules.
        val legacyRules = rules.filter { it.className.startsWith("org.bouncycastle.pqc.crypto.") }
        val pqcStandardRules = rules.filter {
            !it.className.startsWith("org.bouncycastle.pqc.crypto.") &&
                it.className.substringAfterLast('.').let { simple ->
                    simple.startsWith("MLDSA") || simple.startsWith("MLKEM")
                }
        }
        assertEquals(
            pqcStandardRules.size,
            legacyRules.size,
            "Expected 1:1 parity between standard and legacy PQC rules",
        )
        fun normalizePqcPackages(text: String): String = text
            .replace("org.bouncycastle.pqc.crypto.mldsa.", "org.bouncycastle.pqc.")
            .replace("org.bouncycastle.pqc.crypto.mlkem.", "org.bouncycastle.pqc.")
            .replace(Regex("""org\.bouncycastle\.crypto\.(params|generators|signers|kems)\.(ML(?:DSA|KEM))""")) {
                "org.bouncycastle.pqc.${it.groupValues[2]}"
            }
        val normalizedStandard = pqcStandardRules.associate { rule ->
            normalizePqcPackages(rule.className) to (rule.kind to rule.members.map(::normalizePqcPackages))
        }
        val normalizedLegacy = legacyRules.associate { rule ->
            normalizePqcPackages(rule.className) to (rule.kind to rule.members.map(::normalizePqcPackages))
        }
        assertEquals(normalizedStandard, normalizedLegacy)
    }

    @Test
    fun testBouncyCastlePqcOperationsWork() = runTest {
        val message = "test message".encodeToByteString()
        val context = "ctx".encodeToByteString()

        Crypto.createMlDsaPrivateKey(Algorithm.ML_DSA_65).use { mlDsaKey ->
            val sigNoCtx = Crypto.sign(mlDsaKey, Algorithm.ML_DSA_65, message)
            Crypto.checkSignature(mlDsaKey.publicKey, message, Algorithm.ML_DSA_65, sigNoCtx)

            val sigWithCtx = Crypto.sign(mlDsaKey, Algorithm.ML_DSA_65, message, context)
            Crypto.checkSignature(mlDsaKey.publicKey, message, Algorithm.ML_DSA_65, sigWithCtx, context)
        }

        Crypto.createMlKemPrivateKey(Algorithm.ML_KEM_768).use { mlKemKey ->
            Crypto.kemEncapsulate(mlKemKey.publicKey).use { encaps ->
                Crypto.kemDecapsulate(mlKemKey, encaps.ciphertext).use { decaps ->
                    assertEquals(encaps.sharedSecret, decaps)
                }
            }
            val randomness = ByteArray(32) { 0x42 }
            Crypto.kemEncapsulateDerand(mlKemKey.publicKey, randomness).use { encaps ->
                Crypto.kemDecapsulate(mlKemKey, encaps.ciphertext).use { decaps ->
                    assertEquals(encaps.sharedSecret, decaps)
                }
            }
        }

        for (alg in listOf(Algorithm.MLKEM768_P256, Algorithm.MLKEM768_X25519)) {
            Crypto.createHybridKemPrivateKey(alg).use { hybridKey ->
                Crypto.kemEncapsulate(hybridKey.publicKey).use { encaps ->
                    Crypto.kemDecapsulate(hybridKey, encaps.ciphertext).use { decaps ->
                        assertEquals(encaps.sharedSecret, decaps)
                    }
                }
            }
        }
    }
}
