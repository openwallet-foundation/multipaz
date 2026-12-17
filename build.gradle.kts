import org.apache.commons.io.output.ByteArrayOutputStream
import org.jetbrains.dokka.gradle.DokkaExtension
import org.jetbrains.dokka.gradle.engine.parameters.VisibilityModifier
import org.jetbrains.dokka.gradle.engine.plugins.DokkaHtmlPluginParameters
import org.jetbrains.kotlin.gradle.targets.js.nodejs.NodeJsRootExtension
import org.jetbrains.kotlin.gradle.targets.js.nodejs.NodeJsRootPlugin
import org.jetbrains.kotlin.gradle.targets.js.yarn.YarnPlugin
import org.jetbrains.kotlin.gradle.targets.js.yarn.YarnRootExtension
import org.jetbrains.kotlin.gradle.targets.wasm.yarn.WasmYarnPlugin
import org.jetbrains.kotlin.gradle.targets.wasm.yarn.WasmYarnRootExtension

buildscript {
    dependencies {
        // Override AGP 8.13.x's bundled R8 (8.13.x) so R8 can parse Kotlin 2.4 metadata.
        classpath(libs.r8)
    }
}

plugins {
    // this is necessary to avoid the plugins to be loaded multiple times
    // in each subproject's classloader
    alias(libs.plugins.androidApplication) apply false
    alias(libs.plugins.androidLibrary) apply false
    alias(libs.plugins.jetbrainsCompose) apply false
    alias(libs.plugins.compose.compiler) apply false
    alias(libs.plugins.kotlinMultiplatform) apply false
    alias(libs.plugins.jetbrains.kotlin.jvm) apply false
    alias(libs.plugins.navigation.safe.args) apply false
    alias(libs.plugins.parcelable) apply false
    alias(libs.plugins.buildconfig) apply false
    alias(libs.plugins.skie) apply false
    alias(libs.plugins.detekt) apply false

    id("org.jetbrains.dokka") version "2.3.1"
}

// For `versionCode` we just use the number of commits.
val projectVersionCode: Int by extra {
    val stdout = ByteArrayOutputStream()
    rootProject.exec {
        commandLine("git", "rev-list", "HEAD", "--count")
        standardOutput = stdout
    }
    @Suppress("DEPRECATION") // toString() is deprecated.
    stdout.toString().trim().toInt()
}

// The version number of the project.
//
// For a tagged release, projectVersionNext should be blank and the next commit
// following the release should bump it to the next version number.
//
val projectVersionLast = "0.103.0"
val projectVersionNext = "0.104.0"

private fun runCommand(args: List<String>): String {
    val stdout = ByteArrayOutputStream()
    rootProject.exec {
        commandLine(args)
        standardOutput = stdout
    }
    return stdout.toString().trim()
}

val xcodeDeveloperPath: String by extra {
    if (System.getProperty("os.name").lowercase().contains("mac")) {
        System.getenv("DEVELOPER_DIR")?.takeIf { it.isNotBlank() }
            ?: runCommand(listOf("xcode-select", "-p"))
    } else {
        "/Applications/Xcode.app/Contents/Developer"
    }
}

// Generate a project version meeting the requirements of Semantic Versioning 2.0.0
// according to https://semver.org/
//
// Essentially, for tagged releases use the version number e.g. "0.91.0". Otherwise use
// the next version number with a pre-release string set to "pre.N.H" where N is the
// number of commits since the last version and H is the short commit hash of the
// where we cut the pre-release from. Example: 0.91.0-pre.48.574b479c
//
val projectVersionName: String by extra {
    val isSnapshot = providers.gradleProperty("snapshot").map { it.toBoolean() }.getOrElse(false)
    if (isSnapshot) {
        projectVersionNext + "-SNAPSHOT"
    } else if (projectVersionNext.isEmpty()) {
        projectVersionLast
    } else {
        val numCommitsSinceTag = runCommand(listOf("git", "rev-list", "${projectVersionLast}..", "--count"))
        val commitHash = runCommand(listOf("git", "rev-parse", "--short", "HEAD"))
        projectVersionNext + "-pre.${numCommitsSinceTag}.${commitHash}"
    }
}

tasks.register("printVersionName") {
    doLast {
        println(projectVersionName)
    }
}

// Define a shared staging directory in the root build/ folder
val stagingRepoDir = layout.buildDirectory.dir("staging-repo")

// Aggregate task to zip everything up
tasks.register<Zip>("createPortalBundle") {
    group = "publishing"
    description = "Creates a signed ZIP bundle for Maven Central portal upload."

    // 1. Depend on all subprojects' publishing tasks targeting our staging repo
    val publishTasks = subprojects.flatMap { subproject ->
        subproject.tasks.withType<PublishToMavenRepository>().matching {
            it.repository.name == "PortalStaging"
        }
    }
    dependsOn(publishTasks)

    // 2. Zip the shared root staging directory
    from(stagingRepoDir) {
        exclude("**/maven-metadata*.xml")
    }

    archiveFileName.set("multipaz-publish-bundle-${projectVersionName}.zip")
    destinationDirectory.set(layout.buildDirectory.dir("distributions"))
}

subprojects {
    plugins.withType<MavenPublishPlugin> {
        apply(plugin = "signing")

        configure<PublishingExtension> {
            repositories {
                maven {
                    name = "PortalStaging"
                    url = uri(rootProject.layout.buildDirectory.dir("staging-repo"))
                }
                maven {
                    name = "CentralSnapshots"
                    url = uri("https://central.sonatype.com/repository/maven-snapshots/")
                    credentials {
                        username = providers.gradleProperty("mavenCentralUsername").orNull
                        password = providers.gradleProperty("mavenCentralPassword").orNull
                    }
                }
            }

            // Create a unique empty Javadoc JAR for EVERY publication
            publications.withType<MavenPublication>().configureEach {
                val publicationName = name
                val emptyJavadocJar = tasks.register<Jar>("emptyJavadocJar${publicationName.replaceFirstChar { it.uppercase() }}") {
                    archiveClassifier.set("javadoc")
                    // Isolate the output directory so the .asc signature files don't collide
                    destinationDirectory.set(layout.buildDirectory.dir("emptyJavadocs/$publicationName"))
                }
                artifact(emptyJavadocJar)
            }
        }

        configure<SigningExtension> {
            val signingKey = providers.gradleProperty("signingKey")
            val signingPassword = providers.gradleProperty("signingPassword")

            val hasKeys = signingKey.isPresent && signingPassword.isPresent
            val isPortalBuild = gradle.startParameter.taskNames.any { it.contains("createPortalBundle") }

            // Only sign if the developer has configured keys OR is explicitly building a portal bundle
            if (hasKeys) {
                useInMemoryPgpKeys(signingKey.get(), signingPassword.get())
                sign(extensions.getByType<PublishingExtension>().publications)
            } else if (isPortalBuild) {
                useGpgCmd()
                sign(extensions.getByType<PublishingExtension>().publications)
            } else {
                // Silently skip signing to allow local development for contributors without keys
                println("Skipping artifact signing for ${project.name}: No signing keys configured.")
            }
        }
    }
}

val detektModules = listOf(
    ":multipaz",
    ":multipaz-bthci",
    ":multipaz-cbor-rpc",
    ":multipaz-compose",
    ":multipaz-csa",
    ":multipaz-dcapi-credman",
    ":multipaz-dcapi-ios",
    ":multipaz-doctypes",
    ":multipaz-facenet",
    ":multipaz-jpeg2000",
    ":multipaz-longfellow",
    ":multipaz-nci",
    ":multipaz-utopia",
)

subprojects {
    if (path in detektModules) {
        apply(plugin = "io.gitlab.arturbosch.detekt")

        extensions.configure<io.gitlab.arturbosch.detekt.extensions.DetektExtension> {
            config.setFrom(files("$rootDir/config/detekt/detekt.yml"))
            baseline = file("$projectDir/config/detekt/baseline.xml")
            val mainSourceDirs = file("src").listFiles()
                ?.filter { it.isDirectory && (it.name == "main" || it.name.endsWith("Main")) }
                ?.flatMap { listOf(File(it, "kotlin"), File(it, "java")) }
                ?.filter { it.isDirectory }
                ?.sortedBy { it.path }
                ?: emptyList()
            source.setFrom(mainSourceDirs)
        }

        tasks.withType<io.gitlab.arturbosch.detekt.Detekt>()
            .matching { it.name == "detektMetadataCommonMain" }
            .configureEach {
                dependsOn(tasks.matching { it.name == "kspCommonMainKotlinMetadata" })
            }

        dependencies {
            add("detektPlugins", "org.multipaz:detekt-rules")
        }
    }
}

dependencies {
    dokka(project(":multipaz"))
    dokka(project(":multipaz-compose"))
    dokka(project(":multipaz-dcapi-credman"))
    dokka(project(":multipaz-dcapi-ios"))
    dokka(project(":multipaz-doctypes"))
    dokka(project(":multipaz-utopia"))
    dokka(project(":multipaz-longfellow"))
    dokka(project(":multipaz-cbor-rpc"))
    dokka(project(":multipaz-android-legacy"))
    dokka(project(":multipaz-jpeg2000"))
    dokka(project(":multipaz-facenet"))
    dokka(project(":multipaz-bthci"))
    dokka(project(":multipaz-nci"))
}

subprojects {
    plugins.withId("org.jetbrains.dokka") {
        extensions.configure<DokkaExtension> {
            dokkaSourceSets.configureEach {
                documentedVisibilities(
                    VisibilityModifier.Public,
                    VisibilityModifier.Protected
                )
            }
        }
        dependencies {
            "dokkaPlugin"("org.multipaz:dokka-known-subclasses-plugin:1.0.0")
        }
    }
}

allprojects {
    plugins.withId("org.jetbrains.dokka") {
        extensions.configure<DokkaExtension> {
            pluginsConfiguration.withType<DokkaHtmlPluginParameters>().configureEach {
                footerMessage.set(
                    "Copyright Linux Foundation Europe &middot; " +
                            """<a class="footer--link" href="https://linuxfoundation.eu/en/policies" """ +
                            """target="_blank" rel="noopener noreferrer">Terms of use, trademark policy &amp; other policies</a>"""
                )
            }
        }
    }
}

val iosSimulatorDevice = providers.gradleProperty("ios.simulator.device").orNull
if (!iosSimulatorDevice.isNullOrBlank()) {
    subprojects {
        tasks.withType<org.jetbrains.kotlin.gradle.targets.native.tasks.KotlinNativeSimulatorTest>().configureEach {
            standalone.set(false)
            device.set(iosSimulatorDevice)
        }
    }
}

plugins.withType<NodeJsRootPlugin> {
    the<NodeJsRootExtension>().versions.mocha.version = "12.0.3"
}

plugins.withType<YarnPlugin> {
    the<YarnRootExtension>().apply {
        resolution("ws", "8.23.2")
    }
}

plugins.withType<WasmYarnPlugin> {
    the<WasmYarnRootExtension>().apply {
        resolution("ws", "8.23.2")
    }
}
