pluginManagement {
    repositories {
        google()
        mavenCentral()
        gradlePluginPortal()
    }
}

dependencyResolutionManagement {
    repositories {
        google()
        mavenCentral()
    }
}

rootProject.name = "openkeri-kotlin"

include(":openkeri")

// The Android library needs the Android SDK, and the JVM library does not.
if (System.getenv("ANDROID_HOME") != null) {
    include(":openkeri-android")
}
