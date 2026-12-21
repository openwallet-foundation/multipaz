import org.jetbrains.kotlin.gradle.targets.js.webpack.KotlinWebpackConfig

plugins {
    alias(libs.plugins.kotlinMultiplatform)
    alias(libs.plugins.kotlinSerialization)
}

val disableWebTargets = project.properties["disable.web.targets"]?.toString()?.toBoolean() ?: false

kotlin {
    if (!disableWebTargets) {
        js(IR) {
            browser {
                commonWebpackConfig {
                    cssSupport { enabled.set(true) }
                    outputFileName = "multipaz-tools.js"
                }
                runTask {
                    devServerProperty.set(
                        KotlinWebpackConfig.DevServer(
                            port = 3000,
                            open = false,
                            static = mutableListOf(
                                file("src/jsMain/resources").path
                            )
                        )
                    )
                }
                testTask {
                    useKarma {
                        if (System.getenv("CI") == "true") {
                            useChromeHeadlessNoSandbox()
                        } else {
                            useChromeHeadless()
                        }
                    }
                }
            }
            binaries.executable()
        }

        sourceSets {
            val jsMain by getting {
                dependencies {
                    implementation(project(":multipaz"))
                    implementation(project(":multipaz-doctypes"))
                    implementation(project(":multipaz-utopia"))
                    implementation(project(":multipaz-longfellow"))
                    implementation(libs.kotlinx.coroutines.core)
                    implementation(libs.kotlinx.datetime)
                    implementation(libs.kotlinx.serialization.json)
                    implementation(libs.kotlin.wrappers.react)
                    implementation(libs.kotlin.wrappers.react.dom)
                    implementation(libs.kotlin.wrappers.emotion.react.js)
                    implementation(npm("jsqr", "1.4.0"))
                }
            }
            val jsTest by getting {
                dependencies {
                    implementation(kotlin("test"))
                    implementation(libs.kotlinx.coroutines.test)
                }
            }
        }
    }
}
