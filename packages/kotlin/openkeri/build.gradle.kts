import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    kotlin("jvm")
    `java-library`
}

// For each platform, a directory with JNA's name for it (linux-x86-64, darwin-aarch64,
// win32-x86-64) that holds the shared library of openkeri-c. packages/kotlin/native.sh fills in
// the one of this machine.
val native = layout.buildDirectory.dir("native")

sourceSets.main { resources.srcDir(native) }

kotlin {
    explicitApi()
    compilerOptions { jvmTarget = JvmTarget.JVM_11 }
}

java {
    sourceCompatibility = JavaVersion.VERSION_11
    targetCompatibility = JavaVersion.VERSION_11
    withSourcesJar()
}

dependencies {
    api("org.jetbrains.kotlinx:kotlinx-serialization-json:1.9.0")
    implementation("net.java.dev.jna:jna:5.19.1")
    testImplementation(kotlin("test-junit"))
}

tasks.processTestResources { from(rootDir.resolve("../cases.json")) }

// The library is in the main jar, and not in the one with the sources.
tasks.named<Jar>("sourcesJar") { exclude("*/*openkeri_c*") }

tasks.test {
    testLogging { events("passed", "failed", "skipped") }
}
