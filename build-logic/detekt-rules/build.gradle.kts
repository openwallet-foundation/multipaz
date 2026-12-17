plugins {
    kotlin("jvm") version "2.4.21"
}

group = "org.multipaz"
version = "1.0.0"

java {
    toolchain {
        languageVersion.set(JavaLanguageVersion.of(21))
    }
}

dependencies {
    compileOnly("io.gitlab.arturbosch.detekt:detekt-api:1.23.8")
    testImplementation(kotlin("test"))
    testImplementation("io.gitlab.arturbosch.detekt:detekt-test:1.23.8")
    testImplementation("io.gitlab.arturbosch.detekt:detekt-rules-documentation:1.23.8")
}

tasks.test {
    useJUnitPlatform()
}
