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
    id("ru.lukesv.shared.dependencies") version "1.0.0"
}

rootProject.name = "auth"

include("app", "shared")
