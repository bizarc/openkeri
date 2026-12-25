import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    id("com.android.library")
    kotlin("android")
    id("com.vanniktech.maven.publish")
}

// The code and the tests are those of the JVM library.
val shared = rootDir.resolve("openkeri/src")

val cases = tasks.register<Copy>("cases") {
    from(rootDir.resolve("../cases.json"))
    into(layout.buildDirectory.dir("cases"))
}

// The Android plugin takes a directory here, and not the task that fills it.
tasks.matching { it.name.matches(Regex("process.*AndroidTestJavaRes")) }.configureEach { dependsOn(cases) }

android {
    namespace = "io.github.bizarc.openkeri"
    compileSdk = 35

    defaultConfig {
        minSdk = 24
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        consumerProguardFiles("consumer-rules.pro")
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_11
        targetCompatibility = JavaVersion.VERSION_11
    }

    sourceSets {
        getByName("main") {
            kotlin.srcDir(shared.resolve("main/kotlin"))
            // One directory for each ABI: packages/kotlin/native-android.sh fills them in.
            jniLibs.srcDir(layout.buildDirectory.dir("native"))
        }
        getByName("androidTest") {
            kotlin.srcDir(shared.resolve("test/kotlin"))
            resources.srcDir(layout.buildDirectory.dir("cases").get().asFile)
        }
    }
}

kotlin {
    explicitApi()
    compilerOptions { jvmTarget = JvmTarget.JVM_11 }
}

dependencies {
    api("org.jetbrains.kotlinx:kotlinx-serialization-json:1.9.0")
    implementation("net.java.dev.jna:jna:5.19.1@aar")
    androidTestImplementation(kotlin("test-junit"))
    androidTestImplementation("androidx.test:runner:1.6.2")
}

mavenPublishing {
    publishToMavenCentral(automaticRelease = true)
    // Maven Central asks for a signature. A trial on this machine has no key.
    if (providers.gradleProperty("signingInMemoryKey").isPresent) signAllPublications()
    pom {
        name = "openkeri-android"
        description = "KERI, ACDC and CESR for Android: the JSON interface of the openkeri library."
        url = "https://github.com/bizarc/openkeri"
        licenses {
            license {
                name = "Apache-2.0"
                url = "https://www.apache.org/licenses/LICENSE-2.0"
            }
        }
        developers {
            developer {
                id = "bizarc"
                url = "https://github.com/bizarc"
            }
        }
        scm {
            url = "https://github.com/bizarc/openkeri"
            connection = "scm:git:https://github.com/bizarc/openkeri.git"
        }
    }
}
