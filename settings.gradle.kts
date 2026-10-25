pluginManagement {
    repositories {
        exclusiveContent {
            forRepository { mavenLocal() }
            filter { includeGroupByRegex("ru\\.lukesv\\.shared.*") }
        }
        gradlePluginPortal()
    }
}

plugins {
    id("ru.lukesv.shared.settings") version "0.0.0-SNAPSHOT"
}

rootProject.name = "auth"

include(
    "app",
    "shared",
)
