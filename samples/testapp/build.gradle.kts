@file:OptIn(ExperimentalWasmDsl::class)

import com.google.devtools.ksp.gradle.KspAATask
import org.gradle.kotlin.dsl.implementation
import org.jetbrains.kotlin.gradle.ExperimentalKotlinGradlePluginApi
import org.jetbrains.kotlin.gradle.ExperimentalWasmDsl
import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    alias(libs.plugins.kotlinMultiplatform)
    alias(libs.plugins.androidApplication)
    alias(libs.plugins.jetbrainsCompose)
    alias(libs.plugins.compose.compiler)
    alias(libs.plugins.kotlinSerialization)
    alias(libs.plugins.buildconfig)
    alias(libs.plugins.ksp)
    alias(libs.plugins.skie)
}

val projectVersionCode: Int by rootProject.extra
val projectVersionName: String by rootProject.extra

val disableWebTargets = project.properties["disable.web.targets"]?.toString()?.toBoolean() ?: false

// If changing it here, it must also be changed in XCode "Signing and Capabilities", under
// "Associated Domains"
val applinkHost = providers.gradleProperty("applinkHost").orElse("tools.multipaz.org").get()

buildConfig {
    packageName("org.multipaz.testapp")
    buildConfigField(
        "TEST_APP_UPDATE_URL",
        providers.environmentVariable("TEST_APP_UPDATE_URL").orElse("").get()
    )
    buildConfigField(
        "TEST_APP_UPDATE_WEBSITE_URL",
        providers.environmentVariable("TEST_APP_UPDATE_WEBSITE_URL").orElse("").get()
    )
    buildConfigField("APPLINK_HOST", applinkHost)
    useKotlinOutput { internalVisibility = false }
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
            allWarningsAsErrors = true
        }
    }

    if (!disableWebTargets) {
        wasmJs {
            browser {
            }
            binaries.executable()
        }
    }

    listOf(
        iosX64(),
        iosArm64(),
        iosSimulatorArm64()
    ).forEach { iosTarget ->
        iosTarget.binaries.all {
            linkerOpts("-Wl,-rpath,/usr/lib/swift", "-lsqlite3")
        }
        iosTarget.binaries.framework {
            freeCompilerArgs += listOf(
                // This is how we specify the minimum iOS version as 26.0
                "-Xoverride-konan-properties=" +
                        "osVersionMin.ios_arm64=26.0;" +
                        "osVersionMin.ios_simulator_arm64=26.0;" +
                        "osVersionMin.ios_x64=26.0",
                // Uncomment the following to get Garbage Collection logging when using the framework:
                //
                // "-Xruntime-logs=gc=info"
            )
            baseName = "Multipaz"
            isStatic = true
            export(project(":multipaz"))
            export(project(":multipaz-facenet"))
            export(project(":multipaz-facenet-test-data"))
            export(project(":multipaz-doctypes"))
            export(project(":multipaz-utopia"))
            export(project(":multipaz-longfellow"))
            export(project(":multipaz-dcapi-ios"))
            export(project(":multipaz-swiftui"))
            export(libs.ktor.client.darwin)
            export(libs.kotlinx.io.bytestring)
            export(libs.kotlinx.datetime)
            export(libs.kotlinx.coroutines.core)
            export(libs.kotlinx.serialization.json)
            export(libs.ktor.client.core)
        }
    }

    applyDefaultHierarchyTemplate()

    sourceSets {
        val iosMain by getting {
            dependencies {
                implementation(libs.ktor.client.darwin)
                implementation(libs.androidx.sqlite)
                implementation(libs.androidx.sqlite.framework)

                api(project(":multipaz"))
                api(project(":multipaz-facenet"))
                api(project(":multipaz-facenet-test-data"))
                api(project(":multipaz-doctypes"))
                api(project(":multipaz-utopia"))
                api(project(":multipaz-longfellow"))
                api(project(":multipaz-dcapi-ios"))
                api(project(":multipaz-swiftui"))
                api(libs.ktor.client.darwin)
                api(libs.kotlinx.io.bytestring)
                api(libs.kotlinx.datetime)
                api(libs.kotlinx.coroutines.core)
                api(libs.kotlinx.serialization.json)
                api(libs.ktor.client.core)
            }
        }

        val iosX64Main by getting {
            dependencies {}
        }

        val iosArm64Main by getting {
            dependencies {}
        }

        val iosSimulatorArm64Main by getting {
            dependencies {}
        }

        val androidMain by getting {
            dependencies {
                implementation(project(":multipaz-bthci"))
                implementation(project(":multipaz-dcapi-credman"))
                implementation(compose.preview)
                implementation(libs.androidx.activity.compose)
                implementation(libs.bouncy.castle.bcprov)
                implementation(libs.androidx.biometrics)
                implementation(libs.ktor.client.android)
                implementation(libs.process.phoenix)
                implementation(libs.accompanist.drawablepainter)
            }
        }

        val jvmMain by getting {
            dependencies {
                implementation(project(":multipaz-bthci"))
                implementation(project(":multipaz-nci"))
                implementation(compose.desktop.currentOs)
                implementation(libs.kotlinx.coroutines.swing)
                implementation(libs.bouncy.castle.bcprov)
                implementation(libs.ktor.client.java)
                implementation(libs.jna)
                implementation(libs.sqlite.jdbc)
            }
        }

        if (!disableWebTargets) {
            val wasmJsMain by getting {
                dependencies {
                    implementation(libs.ktor.client.js)
                }
            }
        }

        val commonMain by getting {
            kotlin.srcDir("build/generated/ksp/metadata/commonMain/kotlin")
            dependencies {
                implementation(compose.runtime)
                implementation(compose.foundation)
                implementation(compose.material3)
                implementation(compose.ui)
                implementation(compose.components.resources)
                implementation(compose.components.uiToolingPreview)
                implementation(compose.materialIconsExtended)
                implementation(libs.jetbrains.navigationevent.compose)
                implementation(libs.jetbrains.navigation.compose)
                implementation(libs.jetbrains.navigation.runtime)
                implementation(libs.jetbrains.lifecycle.viewmodel.compose)
                implementation(libs.ktor.client.core)
                implementation(libs.ktor.network)
                implementation(libs.semver)

                implementation(project(":multipaz"))
                implementation(project(":multipaz-facenet"))
                implementation(project(":multipaz-facenet-test-data"))
                implementation(project(":multipaz-compose"))
                implementation(project(":multipaz-doctypes"))
                implementation(project(":multipaz-utopia"))
                implementation(project(":multipaz-longfellow"))
                implementation(project(":multipaz-swiftui"))
                implementation(libs.kotlinx.datetime)
                implementation(libs.kotlinx.io.core)
                implementation(libs.ktor.client.core)
                implementation(libs.ktor.client.cio)
                implementation(libs.kotlinx.serialization.json)
                implementation(libs.ktor.client.content.negotiation)
                implementation(libs.ktor.serialization.kotlinx.json)
                implementation(libs.coil.compose)
                implementation(libs.coil.ktor3)
                implementation(libs.haze)
                implementation(libs.haze.materials)
            }
        }

        val commonTest by getting {
            dependencies {
                implementation(libs.kotlin.test)
                implementation(libs.kotlinx.coroutines.test)
            }
        }
    }
}

android {
    namespace = "org.multipaz.testapp"
    compileSdk {
        version = release(libs.versions.android.compileSdk.get().toInt()) {
            minorApiLevel = libs.versions.android.compileSdkMinor.get().toInt()
        }
    }

    sourceSets["main"].manifest.srcFile("src/androidMain/AndroidManifest.xml")
    sourceSets["main"].res.srcDirs("src/androidMain/res")

    defaultConfig {
        applicationId = "org.multipaz.testapp"
        manifestPlaceholders["applinkHost"] = applinkHost
        minSdk = 29
        targetSdk = libs.versions.android.targetSdk.get().toInt()
        versionCode = projectVersionCode
        versionName = projectVersionName
    }
    packaging {
        resources {
            excludes += "/META-INF/{AL2.0,LGPL2.1}"
            excludes += listOf("/META-INF/versions/9/OSGI-INF/MANIFEST.MF", "/META-INF/versions/11/OSGI-INF/MANIFEST.MF", "/META-INF/LICENSE.md")
        }
    }
    signingConfigs {
        // Public, non-secret development signing key checked in so locally built APKs and
        // CI-published TestApp APKs share a single certificate registered in
        // https://tools.multipaz.org/.well-known/assetlinks.json.
        create("devkey") {
            storeFile = file("devkey.keystore")
            storePassword = "devkey"
            keyAlias = "devkey-alias"
            keyPassword = "devkey"
        }
    }
    buildTypes {
        getByName("debug") {
            signingConfig = signingConfigs.getByName("devkey")
        }
        getByName("release") {
            isMinifyEnabled = true
            isShrinkResources = true
            setProguardFiles(
                listOf(
                    getDefaultProguardFile("proguard-android-optimize.txt"),
                    "proguard-rules.pro"
                )
            )
            signingConfig = signingConfigs.getByName("devkey")
        }
    }
    flavorDimensions.addAll(listOf("standard"))
    productFlavors {
        create("blue") {
            dimension = "standard"
            isDefault = true
        }
        create("red") {
            dimension = "standard"
            applicationId = "org.multipaz.testapp.red"
        }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    buildFeatures {
        compose = true
    }
    dependencies {
        debugImplementation(compose.uiTooling)
    }
}

dependencies {
    add("kspCommonMainMetadata", project(":multipaz-cbor-rpc"))
}

tasks.withType<org.jetbrains.kotlin.gradle.tasks.KotlinCompile>().all {
    if (name != "kspCommonMainKotlinMetadata") {
        dependsOn("kspCommonMainKotlinMetadata")
    }
}

tasks.withType<KspAATask>().configureEach {
    dependsOn("generateBuildConfigClasses")
    if (name != "kspCommonMainKotlinMetadata") {
        dependsOn("kspCommonMainKotlinMetadata")
    }
}

tasks["compileKotlinJvm"].dependsOn("kspCommonMainKotlinMetadata")
tasks["compileKotlinIosX64"].dependsOn("kspCommonMainKotlinMetadata")
tasks["compileKotlinIosArm64"].dependsOn("kspCommonMainKotlinMetadata")
tasks["compileKotlinIosSimulatorArm64"].dependsOn("kspCommonMainKotlinMetadata")
if (!disableWebTargets) {
    tasks["compileKotlinWasmJs"].dependsOn("kspCommonMainKotlinMetadata")
}

compose.desktop {
    application {
        mainClass = "org.multipaz.testapp.MainKt"
    }
}

tasks.register("prepareJvmRun") {
    dependsOn("jvmJar")
    val jvmCompilation = kotlin.targets.getByName("jvm").compilations.getByName("main")
    val runtimeClasspath = jvmCompilation.runtimeDependencyFiles
    val jvmJarTask = tasks.named<org.gradle.jvm.tasks.Jar>("jvmJar")
    val launcherProvider = javaToolchains.launcherFor {
        languageVersion.set(JavaLanguageVersion.of(21))
    }
    val outDir = layout.buildDirectory.dir("jvm-run")
    if (runtimeClasspath != null) {
        inputs.files(runtimeClasspath)
    }
    inputs.files(jvmJarTask)
    outputs.dir(outDir)
    doLast {
        val dir = outDir.get().asFile
        dir.mkdirs()
        val javaBin = launcherProvider.get().executablePath.asFile.absolutePath
        dir.resolve("java-executable.txt").writeText(javaBin)
        val cp = (listOf(jvmJarTask.get().archiveFile.get().asFile) + runtimeClasspath?.files.orEmpty())
            .joinToString(File.pathSeparator) { it.absolutePath }
        val escapedCp = cp.replace("\\", "\\\\").replace("\"", "\\\"")
        dir.resolve("jvm.args").writeText("-cp \"$escapedCp\"\norg.multipaz.testapp.MainKt\n")
    }
}

