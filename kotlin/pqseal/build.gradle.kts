plugins {
    id("com.android.library")
    `maven-publish`
    id("org.jetbrains.dokka")
    signing
}

// An app that includes this build gets the library with the name
// "dev.eaceto.libs:pqseal".
group = "dev.eaceto.libs"

// The release workflow gives the version: -PpqsealVersion=1.0.0
version = providers.gradleProperty("pqsealVersion").getOrElse("0.0.0-SNAPSHOT")

android {
    namespace = "dev.eaceto.libs.pqseal"
    compileSdk = 37

    defaultConfig {
        minSdk = 37
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
    }

    buildTypes {
        debug {
            // Measure the coverage of the tests only on request: -Pcoverage
            val coverage = providers.gradleProperty("coverage").isPresent
            enableUnitTestCoverage = coverage
            enableAndroidTestCoverage = coverage
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    // The tests in src/sharedTest run on the computer and on the device. The
    // providers of the algorithms are different in the two places.
    sourceSets {
        getByName("test") {
            kotlin.directories.add("src/sharedTest/kotlin")
            resources.directories.add("../../spec/vectors")
        }
        getByName("androidTest") {
            kotlin.directories.add("src/sharedTest/kotlin")
            resources.directories.add("../../spec/vectors")
        }
    }

    // The Maven publication has the release build and its sources.
    publishing {
        singleVariant("release") {
            withSourcesJar()
        }
    }

    testOptions {
        unitTests.all { it.testLogging { events("failed") } }
    }
}

// The release build has its own tests on the computer: src/testRelease. They
// make sure that the release build has no setting for keys in software. By
// default, only the debug build has such tests.
androidComponents {
    beforeVariants(selector().withBuildType("release")) { variant ->
        variant.hostTests[com.android.build.api.variant.HostTestBuilder.UNIT_TEST_TYPE]?.enable = true
    }
}

kotlin {
    explicitApi()
}

// `./gradlew :pqseal:dokkaGeneratePublicationHtml` makes the documentation
// of the public API in the folder build/dokka/html.
dokka {
    moduleName = "pqseal"
}

dependencies {
    implementation("org.bouncycastle:bcprov-jdk18on:1.87")

    testImplementation("junit:junit:4.13.2")
    testImplementation("org.json:json:20250517")

    androidTestImplementation("junit:junit:4.13.2")
    androidTestImplementation("androidx.test:runner:1.7.0")
    androidTestImplementation("androidx.test.ext:junit:1.3.0")
    androidTestImplementation("org.jetbrains.kotlinx:kotlinx-coroutines-core:1.11.0")
}

// The Maven publication of the library: "dev.eaceto.libs:pqseal:<version>".
//
// `./gradlew :pqseal:publishReleasePublicationToGitHubPackagesRepository`
// sends it to the Maven registry of the GitHub repository. That needs the
// environment variables GITHUB_ACTOR and GITHUB_TOKEN.
// `./gradlew :pqseal:publishReleasePublicationToLocalRepository` writes it
// to the folder build/repository, to examine it.
val repository = providers.gradleProperty("pqsealRepository").getOrElse("eaceto/pq-seal")

publishing {
    publications {
        register<MavenPublication>("release") {
            artifactId = "pqseal"
            afterEvaluate { from(components["release"]) }
            pom {
                name = "PQ-Seal"
                description = "Signs, verifies, encrypts and decrypts data with hybrid post-quantum keys in the Android Keystore."
                url = "https://github.com/$repository"
                licenses {
                    license {
                        name = "MIT License"
                        url = "https://opensource.org/license/mit"
                    }
                }
                scm {
                    url = "https://github.com/$repository"
                    connection = "scm:git:https://github.com/$repository.git"
                }
            }
        }
    }
    repositories {
        maven {
            name = "GitHubPackages"
            url = uri("https://maven.pkg.github.com/$repository")
            credentials {
                username = providers.environmentVariable("GITHUB_ACTOR").orNull
                password = providers.environmentVariable("GITHUB_TOKEN").orNull
            }
        }
        maven {
            name = "Local"
            url = uri(layout.buildDirectory.dir("repository"))
        }
    }
}

// Each file of the publication gets an OpenPGP signature if the environment
// variable PQSEAL_SIGNING_KEY has a private key in the ASCII-armored
// format. PQSEAL_SIGNING_PASSWORD has the password of that key.
signing {
    val key = providers.environmentVariable("PQSEAL_SIGNING_KEY").orNull
    if (!key.isNullOrBlank()) {
        useInMemoryPgpKeys(key, providers.environmentVariable("PQSEAL_SIGNING_PASSWORD").orNull)
        sign(publishing.publications["release"])
    }
}
