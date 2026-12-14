@file:OptIn(ExperimentalWasmDsl::class)

import com.google.devtools.ksp.gradle.KspAATask
import org.gradle.api.tasks.testing.logging.TestExceptionFormat
import org.gradle.kotlin.dsl.implementation
import org.gradle.kotlin.dsl.dependencies
import org.gradle.kotlin.dsl.get
import org.jetbrains.kotlin.gradle.ExperimentalKotlinGradlePluginApi
import org.jetbrains.kotlin.gradle.ExperimentalWasmDsl
import org.jetbrains.kotlin.gradle.dsl.JvmTarget
import org.jetbrains.kotlin.konan.target.HostManager

plugins {
    alias(libs.plugins.kotlinMultiplatform)
    alias(libs.plugins.androidLibrary)
    alias(libs.plugins.ksp)
    alias(libs.plugins.buildconfig)
    alias(libs.plugins.skie)
    alias(libs.plugins.kotlinSerialization)
    id("maven-publish")
    id("org.jetbrains.dokka") version "2.3.1"
}

val projectVersionCode: Int by rootProject.extra
val projectVersionName: String by rootProject.extra
val xcodeDeveloperPath: String by rootProject.extra

val disableWebTargets = project.properties["disable.web.targets"]?.toString()?.toBoolean() ?: false

buildConfig {
    packageName("org.multipaz.util")
    buildConfigField("VERSION", projectVersionName)
    useKotlinOutput { internalVisibility = true }
}

kotlin {
    jvmToolchain(21)

    compilerOptions {
        optIn.add("kotlin.time.ExperimentalTime")
        freeCompilerArgs.add("-Xexpect-actual-classes")
    }

    jvm()

    androidTarget {
        @OptIn(ExperimentalKotlinGradlePluginApi::class)
        compilerOptions {
            jvmTarget.set(JvmTarget.JVM_17)
        }

        publishLibraryVariants("release")
    }

    if (!disableWebTargets) {
        js {
            outputModuleName = "multipaz"
            browser {
            }
            binaries.executable()
        }

        wasmJs {
            outputModuleName = "multipaz"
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
        if (HostManager.hostIsMac) {
            it.compilations.getByName("main") {
                val SwiftBridge by cinterops.creating {
                    definitionFile.set(project.file("nativeInterop/cinterop/SwiftBridge-$platform.def"))
                    includeDirs.headerFilterOnly("$rootDir/multipaz/SwiftBridge/build/Release-$platform/include")
                    extraOpts("-linker-option", "-L${xcodeDeveloperPath}/Toolchains/XcodeDefault.xctoolchain/usr/lib/swift/${platform}/")

                    val interopTask = tasks[interopProcessingTaskName]
                    val capitalizedPlatform = platform.replaceFirstChar {
                        if (it.isLowerCase()) it.titlecase()
                        else it.toString()
                    }
                    interopTask.dependsOn(":multipaz:SwiftBridge:build${capitalizedPlatform}")
                    interopTask.inputs.file("$rootDir/multipaz/SwiftBridge/build/Release-$platform/include/SwiftBridge/SwiftBridge-Swift.h")
                    interopTask.inputs.file("$rootDir/multipaz/SwiftBridge/build/Release-$platform/libSwiftBridge.a")
                    val allBuildDirs = rootProject.subprojects.map { subproject ->
                        subproject.layout.buildDirectory.dir("kotlin-native-ic-cache")
                    }
                    interopTask.doLast {
                        // Kotlin/Native's static compiler cache records hash=0.0 for unpacked
                        // directory cinterop klibs and does not automatically invalidate cached
                        // static archives when SwiftBridge.swift changes.
                        allBuildDirs.forEach { dirProvider ->
                            val icCacheDir = dirProvider.get().asFile
                            if (icCacheDir.exists()) {
                                icCacheDir.walkTopDown()
                                    .filter { it.isDirectory && it.name.endsWith("multipaz-cinterop-SwiftBridge-cache") }
                                    .forEach { it.deleteRecursively() }
                            }
                        }
                    }
                }

                it.binaries.all {
                    // Linker options required to link to the library.
                    linkerOpts(
                        "-L${xcodeDeveloperPath}/Toolchains/XcodeDefault.xctoolchain/usr/lib/swift/${platform}/",
                        "-L$rootDir/multipaz/SwiftBridge/build/Release-${platform}/",
                        "-lSwiftBridge",
                        "-Wl,-rpath,/usr/lib/swift",
                        "-lsqlite3"
                    )
                }
            }
        }
    }

    // we want some extra dependsOn calls to create
    // javaSharedMain to share between JVM and Android,
    // but otherwise want to follow default hierarchy.
    applyDefaultHierarchyTemplate()

    sourceSets {
        val commonMain by getting {
            kotlin.srcDir("build/generated/ksp/metadata/commonMain/kotlin")
            dependencies {
                implementation(libs.kotlinx.io.bytestring)
                implementation(libs.kotlinx.io.core)
                implementation(libs.kotlinx.datetime)
                implementation(libs.kotlinx.coroutines.core)
                implementation(libs.kotlinx.serialization.json)
                implementation(libs.ktor.client.core)
                implementation(libs.skie.annotations)
                api(libs.kotlinx.io.bytestring)
                api(libs.kotlinx.io.core)
                api(libs.kotlinx.datetime)
                api(libs.kotlinx.coroutines.core)
                api(libs.kotlinx.serialization.json)
                api(libs.ktor.client.core)
                api(libs.skie.annotations)
            }
        }

        val commonTest by getting {
            kotlin.srcDir("build/generated/ksp/metadata/commonTest/kotlin")
            dependencies {
                implementation(libs.bouncy.castle.bcprov)
                implementation(libs.bouncy.castle.bcpkix)
                implementation(libs.kotlin.test)
                implementation(libs.kotlinx.coroutines.test)
                implementation(libs.ktor.client.mock)
                implementation(project(":multipaz-doctypes"))
                implementation(project(":multipaz-utopia"))
            }
        }

        val javaSharedMain by creating {
            dependsOn(commonMain)
            dependencies {
            }
        }

        val jvmMain by getting {
            dependsOn(javaSharedMain)
            dependencies {
                implementation(libs.ktor.client.java)
                implementation(libs.android.keyattestation)
                compileOnly(libs.jna)
            }
        }

        val androidMain by getting {
            dependsOn(javaSharedMain)
            dependencies {
                implementation(libs.androidx.biometrics)
                implementation(libs.androidx.lifecycle.viewmodel)
            }
        }

        val iosMain by getting {
            dependencies {
                // This dependency is needed for SqliteStorage implementation.
                // KMP-compatible version is still alpha and it is not compatible with
                // other androidx packages, particularly androidx.work that we use in wallet.
                // TODO: once compatibility issues are resolved, SqliteStorage and this
                // dependency can be moved into commonMain.
                implementation(libs.androidx.sqlite)
                implementation(libs.androidx.sqlite.framework)
            }
        }

        val androidUnitTest by getting {
            dependencies {
                implementation(libs.bouncy.castle.bcprov)
                implementation(libs.bouncy.castle.bcpkix)
            }
        }

        val jvmTest by getting {
            dependencies {
                implementation(libs.hsqldb)
                implementation(libs.mysql)
                implementation(libs.postgresql)
                implementation(libs.nimbus.oauth2.oidc.sdk)
                implementation(libs.kotlinx.serialization.json)
                implementation(libs.tink)
                implementation(libs.jna)
            }
        }

        val androidInstrumentedTest by getting {
            dependsOn(commonTest)
            dependencies {
                implementation(libs.bouncy.castle.bcprov)
                implementation(libs.bouncy.castle.bcpkix)
                implementation(project(":multipaz-doctypes"))
                implementation(libs.androidx.sqlite)
                implementation(libs.androidx.sqlite.framework)
                implementation(libs.androidx.sqlite.bundled)
                implementation(libs.androidx.test.junit)
                implementation(libs.androidx.espresso.core)
                implementation(libs.kotlin.test)
                implementation(libs.kotlinx.coroutines.test)
                implementation(libs.kotlinx.coroutines.android)
                implementation(libs.ktor.client.mock)
                implementation(project(":multipaz-csa"))
            }
        }

        val iosTest by getting {
            dependencies {
                implementation(libs.androidx.sqlite)
                implementation(libs.androidx.sqlite.framework)
                implementation(libs.androidx.sqlite.bundled)
            }
        }

        if (!disableWebTargets) {
            val webMain by getting {
                dependencies {
                    implementation(libs.kotlin.wrappers.web)
                    implementation(libs.kotlin.wrappers.browser)
                    implementation(libs.kotlinx.browser)
                }
            }
            val jsMain by getting {
                dependencies {
                    implementation(libs.kotlin.wrappers.browser)
                }
            }
            val wasmJsMain by getting {
            }
        }
    }
}

dependencies {
    add("kspCommonMainMetadata", project(":multipaz-cbor-rpc"))
    add("kspJvmTest", project(":multipaz-cbor-rpc"))
    constraints {
        add("jvmMainImplementation", libs.bouncy.castle.bcprov) {
            because("Upgrade transitive Bouncy Castle from android-keyattestation to address known CVEs")
        }
        add("jvmMainImplementation", libs.bouncy.castle.bcpkix) {
            because("Upgrade transitive Bouncy Castle from android-keyattestation to address known CVEs")
        }
        add("jvmMainImplementation", libs.guava) {
            because("Upgrade transitive Guava from android-keyattestation to address GHSA-xxph-c9ww-hj94")
        }
    }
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
    dependsOn("generateBuildConfigClasses")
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

tasks.withType<Test> {
    testLogging {
        exceptionFormat = TestExceptionFormat.FULL
    }
}
android {
    namespace = "org.multipaz"
    compileSdk {
        version = release(libs.versions.android.compileSdk.get().toInt()) {
            minorApiLevel = libs.versions.android.compileSdkMinor.get().toInt()
        }
    }

    defaultConfig {
        minSdk = 26
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        consumerProguardFiles("consumer-rules.pro")
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    packaging {
        resources {
            excludes += listOf("/META-INF/{AL2.0,LGPL2.1}")
            excludes += listOf("/META-INF/versions/9/OSGI-INF/MANIFEST.MF", "/META-INF/versions/11/OSGI-INF/MANIFEST.MF", "/META-INF/LICENSE.md")
        }
    }

    publishing {
        singleVariant("release") {
            withSourcesJar()
        }
    }

    testOptions {
        unitTests.isReturnDefaultValues = true
    }
}

group = "org.multipaz"
version = projectVersionName

publishing {
    repositories {
        maven {
            url = uri(rootProject.layout.buildDirectory.dir("staging-repo"))
        }
    }
    publications.withType(MavenPublication::class) {
        pom {
            name.set("multipaz")
            description.set("Multipaz SDK core module")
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

