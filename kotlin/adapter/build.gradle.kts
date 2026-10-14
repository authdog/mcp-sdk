plugins {
    // The official Kotlin MCP SDK 0.15.0 is compiled with Kotlin 2.4 (stdlib 2.4.0),
    // which Kotlin 1.9.10 cannot read. Only this module uses the newer plugin.
    kotlin("jvm") version "2.4.0"
    `maven-publish`
}

group = "com.authdog"
version = "0.1.0"

repositories {
    mavenCentral()
}

val mcpSdkVersion = "0.15.0"
val ktorVersion = "3.5.1"

dependencies {
    api("com.authdog:authdog-mcp-sdk:0.1.0")
    // compileOnly + test: users bring their own MCP SDK / Ktor, matching their server.
    compileOnly("io.modelcontextprotocol:kotlin-sdk-server:$mcpSdkVersion")
    compileOnly("io.ktor:ktor-server-core:$ktorVersion")
    compileOnly("io.ktor:ktor-server-auth:$ktorVersion")

    testImplementation("io.modelcontextprotocol:kotlin-sdk-server:$mcpSdkVersion")
    testImplementation("io.ktor:ktor-server-core:$ktorVersion")
    testImplementation("io.ktor:ktor-server-auth:$ktorVersion")
    testImplementation("io.ktor:ktor-server-test-host:$ktorVersion")
    testImplementation("org.jetbrains.kotlin:kotlin-test")
    testImplementation("org.junit.jupiter:junit-jupiter:5.10.0")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
    testRuntimeOnly("org.slf4j:slf4j-simple:2.0.13")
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
            artifactId = "authdog-mcp-sdk-ktor"
            from(components["java"])
        }
    }
}
