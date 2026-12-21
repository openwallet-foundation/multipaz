import org.gradle.api.DefaultTask
import org.gradle.api.file.DirectoryProperty
import org.gradle.api.provider.Property
import org.gradle.api.tasks.Input
import org.gradle.api.tasks.OutputDirectory
import org.gradle.api.tasks.TaskAction
import java.util.Properties

plugins {
    id("java-library")
    id("org.jetbrains.kotlin.jvm")
    alias(libs.plugins.kotlinSerialization)
    alias(libs.plugins.ktor)
}

abstract class GenerateBuildInfoTask : DefaultTask() {
    @get:Input
    abstract val versionName: Property<String>

    @get:Input
    abstract val gitSha: Property<String>

    @get:Input
    abstract val builtAt: Property<String>

    @get:OutputDirectory
    abstract val outputDir: DirectoryProperty

    @TaskAction
    fun generate() {
        val dir = outputDir.get().asFile
        dir.mkdirs()
        val props = Properties()
        props.setProperty("version", versionName.get())
        props.setProperty("gitSha", gitSha.get())
        props.setProperty("builtAt", builtAt.get())
        val outFile = File(dir, "build-info.properties")
        outFile.bufferedWriter(Charsets.UTF_8).use { writer ->
            for (key in listOf("version", "gitSha", "builtAt")) {
                val escapedValue = props.getProperty(key)
                    .replace("\\", "\\\\")
                    .replace("\n", "\\n")
                    .replace("\r", "\\r")
                writer.write("$key=$escapedValue\n")
            }
        }
    }
}

val generateBuildInfo by tasks.registering(GenerateBuildInfoTask::class) {
    val envGitSha = providers.environmentVariable("GITHUB_SHA")
        .map { it.trim() }
        .filter { it.isNotEmpty() }
    val fallbackGitSha = providers.exec {
        workingDir = rootProject.projectDir
        commandLine("git", "rev-parse", "HEAD")
        isIgnoreExitValue = true
    }.standardOutput.asText.map { it.trim().ifEmpty { "unknown" } }

    val envBuiltAt = providers.environmentVariable("BUILD_TIMESTAMP")
        .map { it.trim() }
        .filter { it.isNotEmpty() }
    val fallbackBuiltAt = providers.exec {
        workingDir = rootProject.projectDir
        commandLine("git", "show", "-s", "--format=%cI", "HEAD")
        isIgnoreExitValue = true
    }.standardOutput.asText.map { it.trim().ifEmpty { "unknown" } }

    versionName.set(providers.provider { rootProject.extra["projectVersionName"].toString() })
    gitSha.set(envGitSha.orElse(fallbackGitSha))
    builtAt.set(envBuiltAt.orElse(fallbackBuiltAt))
    outputDir.set(layout.buildDirectory.dir("generated/resources/buildInfo"))
}

sourceSets.named("main") {
    resources.srcDir(generateBuildInfo)
}

application {
    mainClass.set("org.multipaz.tools.server.Main")
}

kotlin {
    jvmToolchain(21)
}

java {
    sourceCompatibility = JavaVersion.VERSION_21
    targetCompatibility = JavaVersion.VERSION_21
}

dependencies {
    implementation(project(":multipaz"))
    implementation(project(":multipaz-doctypes"))
    implementation(project(":multipaz-issuer"))
    implementation(project(":multipaz-utopia"))
    implementation(project(":multipaz-jpeg2000"))
    implementation(libs.kotlinx.datetime)
    implementation(libs.kotlinx.serialization.json)
    implementation(libs.kotlinx.io.bytestring)
    implementation(libs.bouncy.castle.bcprov)
    implementation(libs.sqlite.jdbc)
    implementation(libs.ktor.server.netty)
    implementation(libs.ktor.server.logging)
    implementation(libs.logback.classic)

    testImplementation(libs.kotlin.test)
    testImplementation(libs.kotlinx.coroutines.test)
    testImplementation(libs.ktor.server.test.host)
    testImplementation(libs.ktor.client.core)
}

val disableWebTargets = project.properties["disable.web.targets"]?.toString()?.toBoolean() ?: false

if (!disableWebTargets) {
    evaluationDependsOn(":multipaz-tools:web")

    val jsBrowserDistribution = project(":multipaz-tools:web").tasks.named("jsBrowserDistribution")

    tasks.named<ProcessResources>("processResources") {
        dependsOn(jsBrowserDistribution)
        from(project(":multipaz-tools:web").layout.buildDirectory.dir("dist/js/productionExecutable")) {
            into("static")
        }
    }
}

ktor {
}
