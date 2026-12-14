@file:OptIn(ExperimentalWasmDsl::class)

import org.gradle.kotlin.dsl.project
import com.google.devtools.ksp.gradle.KspAATask
import org.jetbrains.kotlin.gradle.ExperimentalKotlinGradlePluginApi
import org.jetbrains.kotlin.gradle.ExperimentalWasmDsl
import org.jetbrains.kotlin.gradle.dsl.JvmTarget
import org.multipaz.lokalize.util.OutputFormat

plugins {
    alias(libs.plugins.kotlinMultiplatform)
    alias(libs.plugins.androidLibrary)
    alias(libs.plugins.ksp)
    alias(libs.plugins.kotlinSerialization)
    id("maven-publish")
    id("org.jetbrains.dokka") version "2.3.1"
    id("org.multipaz.lokalize.convention")
}

val projectVersionCode: Int by rootProject.extra
val projectVersionName: String by rootProject.extra
val xcodeDeveloperPath: String by rootProject.extra

val disableWebTargets = project.properties["disable.web.targets"]?.toString()?.toBoolean() ?: false

kotlin {
    jvmToolchain(21)

    compilerOptions {
        optIn.add("kotlin.time.ExperimentalTime")
        freeCompilerArgs.add("-Xexpect-actual-classes")
    }

    androidTarget {
        @OptIn(ExperimentalKotlinGradlePluginApi::class)
        compilerOptions {
            jvmTarget.set(JvmTarget.JVM_17)
        }
    }

    jvm()

    if (!disableWebTargets) {
        js {
            outputModuleName = "multipaz-utopia"
            browser {
            }
            binaries.executable()
        }

        wasmJs {
            outputModuleName = "multipaz-utopia"
            browser {
            }
            binaries.executable()
        }
    }

    listOf(
        iosX64(),
        iosArm64(),
        iosSimulatorArm64()
    ).forEach {
        val platform = when (it.name) {
            "iosX64" -> "iphonesimulator"
            "iosArm64" -> "iphoneos"
            "iosSimulatorArm64" -> "iphonesimulator"
            else -> error("Unsupported target ${it.name}")
        }
        it.binaries.all {
            linkerOpts(
                "-L${xcodeDeveloperPath}/Toolchains/XcodeDefault.xctoolchain/usr/lib/swift/${platform}/",
                "-Wl,-rpath,/usr/lib/swift",
                "-lsqlite3"
            )
        }
    }

    // Apply default hierarchy template to automatically create webMain source set
    applyDefaultHierarchyTemplate()

    sourceSets {
        val commonMain by getting {
            kotlin.srcDir("build/generated/ksp/metadata/commonMain/kotlin")
            dependencies {
                implementation(project(":multipaz"))
                implementation(project(":multipaz-doctypes"))
                implementation(libs.kotlinx.datetime)
                implementation(libs.kotlinx.io.bytestring)
                implementation(libs.kotlinx.serialization.json)
            }
        }

        val commonTest by getting {
            dependencies {
                implementation(libs.kotlin.test)
                implementation(libs.kotlinx.coroutines.test)
            }
        }

        val jvmMain by getting {
            dependencies {
                implementation(libs.tink)
            }
        }

        val jvmTest by getting {
            dependencies {
            }
        }

        if (!disableWebTargets) {
            val webMain by getting {
                dependencies {
                    implementation(libs.kotlinx.browser)
                }
            }

            val jsTest by getting {
                dependencies {
                    implementation(libs.kotlin.wrappers.web)
                }
            }
        }
    }
}

dependencies {
    add("kspCommonMainMetadata", project(":multipaz-cbor-rpc"))
    add("kspJvmTest", project(":multipaz-cbor-rpc"))
}

tasks.all {
    if (name == "compileDebugKotlinAndroid" || name == "compileReleaseKotlinAndroid" ||
        name == "androidReleaseSourcesJar" || name == "iosArm64SourcesJar" ||
        name == "iosSimulatorArm64SourcesJar" || name == "iosX64SourcesJar" ||
        name == "jsSourcesJar" || name == "wasmJsSourcesJar"  || name == "jvmSourcesJar" || name == "sourcesJar") {
        dependsOn("kspCommonMainKotlinMetadata")
    }
}

tasks.withType<KspAATask>().configureEach {
    if (name != "kspCommonMainKotlinMetadata") {
        dependsOn("kspCommonMainKotlinMetadata")
    }
}

tasks["compileKotlinIosX64"].dependsOn("kspCommonMainKotlinMetadata")
tasks["compileKotlinIosArm64"].dependsOn("kspCommonMainKotlinMetadata")
tasks["compileKotlinIosSimulatorArm64"].dependsOn("kspCommonMainKotlinMetadata")
tasks["compileKotlinJvm"].dependsOn("kspCommonMainKotlinMetadata")
if (!disableWebTargets) {
    tasks["compileKotlinJs"].dependsOn("kspCommonMainKotlinMetadata")
    tasks["compileKotlinWasmJs"].dependsOn("kspCommonMainKotlinMetadata")
}

group = "org.multipaz"

android {
    namespace = "org.multipaz.utopia"
    compileSdk {
        version = release(libs.versions.android.compileSdk.get().toInt()) {
            minorApiLevel = libs.versions.android.compileSdkMinor.get().toInt()
        }
    }

    defaultConfig {
        minSdk = 26
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

}

// Source strings live under src/commonMain/lokalize/ rather than src/commonMain/resources/
// because KMP would auto-bundle the latter into the JVM JAR as Java resources,
// colliding with multipaz-doctypes's identically named values-*/strings.json entries
// during Android's mergeJavaResource step in downstream consumers (issue #1714).
// Nothing reads these JSONs at runtime — they are build-time inputs to the lokalize
// plugin only; runtime translations are baked into GeneratedTranslations as constants.
//
// The Kotlin rendered from those JSONs is checked in under src/commonMain/generated/ rather than
// generated into build/ on every compile, so that downstreams on non-Gradle build systems see a
// source tree that compiles as-is (issue #1811). It is a pure function of the committed
// values*/strings.json, and lokalizeCheckGenerated (wired into `check`) fails the build if the two
// drift apart. After editing strings, run:
//
//     ./gradlew :multipaz-utopia:generateMultipazStrings
//
lokalize {
    outputFormat.set(OutputFormat.JSON)
    resourcesDir.set("src/commonMain/lokalize")
    generatedTranslationsPackageName.set("org.multipaz.utopia.generated")
    stringKeysPackageName.set("org.multipaz.utopia.localization")
}

version = projectVersionName

publishing {
    repositories {
        maven {
            url = uri(rootProject.layout.buildDirectory.dir("staging-repo"))
        }
    }
    publications.withType(MavenPublication::class) {
        pom {
            name.set("multipaz-utopia")
            description.set("Multipaz SDK utopia module")
            url.set("https://github.com/openwallet-foundation/multipaz")
            licenses {
                license {
                    name.set("Apache-2.0")
                    url.set("https://opensource.org/licenses/Apache-2.0")
                    distribution.set("repo")
                }
            }
            developers {
                developer {
                    id.set("zeuthen")
                    name.set("David Zeuthen")
                    email.set("zeuthen@google.com")
                }
            }
            scm {
                connection.set("scm:git:git://github.com/openwallet-foundation/multipaz.git")
                developerConnection.set("scm:git:ssh://github.com/openwallet-foundation/multipaz.git")
                url.set("https://github.com/openwallet-foundation/multipaz")
            }
        }
    }
}

