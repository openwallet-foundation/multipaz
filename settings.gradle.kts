rootProject.name = "MultipazProject"
enableFeaturePreview("TYPESAFE_PROJECT_ACCESSORS")

pluginManagement {
    includeBuild("build-logic")
    repositories {
        google {
            mavenContent {
                includeGroupAndSubgroups("androidx")
                includeGroupAndSubgroups("com.android")
                includeGroupAndSubgroups("com.google")
            }
        }
        mavenCentral()
        gradlePluginPortal()
    }
}

// Separate includeBuild so that non-plugin dependencies (e.g. dokkaPlugin) from
// build-logic can be resolved via composite build substitution.
includeBuild("build-logic") {
    dependencySubstitution {
        substitute(module("org.multipaz:dokka-known-subclasses-plugin"))
            .using(project(":dokka-known-subclasses-plugin"))
        substitute(module("org.multipaz:detekt-rules"))
            .using(project(":detekt-rules"))
    }
}

dependencyResolutionManagement {
    repositories {
        google {
            mavenContent {
                includeGroupAndSubgroups("androidx")
                includeGroupAndSubgroups("com.android")
                includeGroupAndSubgroups("com.google")
            }
        }
        mavenCentral()
        maven("https://jitpack.io") {
            mavenContent {
                includeGroup("com.github.yuriy-budiyev")
            }
        }
        // Koog repository for Lokalize plugin worker dependencies
        maven("https://packages.jetbrains.team/maven/p/kt/koog")
    }
}

plugins {
    id("org.gradle.toolchains.foojay-resolver-convention") version("1.0.0")
}

include(":multipaz-cbor-rpc")
include(":multipaz")
include(":multipaz:SwiftBridge")
include(":multipaz-bthci")
include(":multipaz-nci")
include(":multipaz-dcapi-credman")
include(":multipaz-dcapi-ios")
include(":multipaz-doctypes")
include(":multipaz-utopia")
include(":multipaz-android-legacy")
include(":multipaz-csa")
include(":multipaz-issuer")
include(":multipaz-longfellow")
include(":multipaz-jpeg2000")
include(":multipaz-facenet")
include(":multipaz-facenet-test-data")
include(":multipazctl")
include(":mpzpass")
include(":multipaz-dcapi-credman:matcherTest")
include(":multipaz-compose")
include(":samples:testapp")
include(":samples:legacytestapp")
include(":samples:SwiftTestApp")
include(":multipaz-swiftui")
include(":multipaz-tools:web")
include(":multipaz-tools:server")

