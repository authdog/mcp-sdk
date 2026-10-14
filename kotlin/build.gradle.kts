plugins {
    kotlin("jvm") version "1.9.10"
    kotlin("plugin.serialization") version "1.9.10"
    `maven-publish`
}

group = "com.authdog"
version = "0.1.0"

repositories {
    mavenCentral()
}

dependencies {
    implementation("org.jetbrains.kotlinx:kotlinx-serialization-json:1.6.0")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-core:1.7.3")
    // JOSE: JWK parsing and RSA/ECDSA signature verification (see README, "Local JWT verification")
    implementation("com.nimbusds:nimbus-jose-jwt:9.37.3")

    testImplementation("org.jetbrains.kotlin:kotlin-test")
    testImplementation("org.jetbrains.kotlinx:kotlinx-coroutines-test:1.7.3")
    testImplementation("io.mockk:mockk:1.13.7")
    testImplementation("org.junit.jupiter:junit-jupiter:5.10.0")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
}

tasks.test {
    useJUnitPlatform()
}

kotlin {
    jvmToolchain(17)
}

publishing {
    publications {
        create<MavenPublication>("maven") {
            artifactId = "authdog-mcp-sdk"
            from(components["java"])

            pom {
                name.set("Authdog MCP Kotlin SDK")
                description.set("Kotlin SDK for verifying Authdog bearer tokens in Model Context Protocol (MCP) servers")
                url.set("https://github.com/authdog/mcp-sdk")

                licenses {
                    license {
                        name.set("MIT License")
                        url.set("https://opensource.org/licenses/MIT")
                    }
                }

                developers {
                    developer {
                        id.set("authdog")
                        name.set("Authdog Team")
                        email.set("support@authdog.com")
                    }
                }
            }
        }
    }
}
