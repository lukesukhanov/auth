plugins {
    id("ru.lukesv.shared.service")
}

dependencies {
    implementation(projects.shared)
    implementation(libs.shared.redis.starter)
    testImplementation(libs.testcontainers)
}
