plugins {
    id("com.android.library")
    id("org.jetbrains.kotlin.android")
    id("maven-publish")
}

android {
    namespace = "com.sendoracloud.sdk"
    compileSdk = 34
    defaultConfig {
        minSdk = 26
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        consumerProguardFiles("consumer-rules.pro")
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions { jvmTarget = "17" }
    buildFeatures { buildConfig = false }
    testOptions {
        unitTests.isReturnDefaultValues = true
    }
    publishing {
        singleVariant("release") {
            withSourcesJar()
        }
    }
}

// Dependency locking (s58.346) — writes gradle.lockfile so osv-scanner can
// resolve pinned transitive versions and flag CVEs in the Android deps. All
// direct versions are exact-pinned, so the resolved graph is deterministic and
// JitPack resolves the same versions from the same repos. Regenerate on any dep
// change: `ANDROID_HOME=~/Library/Android/sdk ./gradlew dependencies --write-locks`.
dependencyLocking {
    lockAllConfigurations()
}

// ADR-033 B9 live run (LiveLifecycleTest + LiveStagingTest, skipped unless SENDORA_LIVE=1).
// The test JVM inherits the build's environment; these are forwarded explicitly so the contract does not hang on
// that default, and a live run is NEVER up-to-date (env vars are not task inputs — a cached pass would replay
// without one request reaching staging). The values are never declared as inputs, so no key reaches a cache key.
tasks.withType<Test>().configureEach {
    listOf("SENDORA_LIVE", "SENDORA_API", "SENDORA_PK", "SENDORA_LOG_AUTH", "SENDORA_LIVE_NONCE", "SENDORA_LIVE_RESULT", "SENDORA_ORG_ID")
        .forEach { k -> System.getenv(k)?.let { v -> environment(k, v) } }
    outputs.upToDateWhen { System.getenv("SENDORA_LIVE") != "1" }
    // ⚠ s58.415: the conformance suite READS the shared table (packages/shared, outside this project). Without it as a
    // declared input, a changed table left this task UP-TO-DATE and the pre-push Android gate replayed a stale pass
    // (found while folding the ADR-037 rows). Every repo file a test reads belongs here.
    // A fileTree, not inputs.dir: the public mirror (JitPack) has no packages/shared, and a missing tree is empty.
    inputs.files(fileTree(rootProject.file("../shared/src/auth-machine")), fileTree(rootProject.file("../shared/src/types")))
        .withPropertyName("sharedAuthMachineFixture").withPathSensitivity(PathSensitivity.RELATIVE)
}

dependencies {
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.8.1")
    implementation("androidx.lifecycle:lifecycle-process:2.8.0")
    implementation("androidx.security:security-crypto:1.1.0-alpha06")
    // Credential Manager — passkey register + authenticate (API 28+ at runtime;
    // SDK keeps minSdk = 26 by gating Build.VERSION.SDK_INT in SendoraCloudPasskeys).
    implementation("androidx.credentials:credentials:1.3.0")
    implementation("androidx.credentials:credentials-play-services-auth:1.3.0")
    // Google Block Store (s58.415, zero guest-loss, operator decision D3) — a GUEST's session (and the held /
    // quarantined guests) is backed up here so it survives a reinstall and moves to a new phone. 16.4.0 = the latest
    // release on Google Maven when added (resolved via `latest.release`, 2026-10-26). Best effort: a device without
    // Play services just has no backup. `SendoraCloudConfig.guestCloudBackup = false` opts out.
    implementation("com.google.android.gms:play-services-auth-blockstore:16.4.0")
    // Geofencing (s58.22) — Google Play Services Location for region monitoring.
    // Host app must also include this; declared `compileOnly` so SDK doesn't
    // force-pull a Google Play dependency on customers that don't need geofences.
    compileOnly("com.google.android.gms:play-services-location:21.3.0")
    // Play Install Referrer (Wave 51) — surfaces the URL-encoded referrer
    // string Play Store attached to the install. Used by reportInstallIfNeeded
    // to call /attribution/install-referrer for deterministic attribution
    // (utm / gclid / fbclid / ttclid / sendora_link_id) when the referrer is
    // available. `compileOnly` so the dep is opt-in — host app adds it when
    // they want install-referrer support; SDK falls back to /attribution/install
    // otherwise.
    compileOnly("com.android.installreferrer:installreferrer:2.2")
    testImplementation("junit:junit:4.13.2")
    testImplementation("org.jetbrains.kotlinx:kotlinx-coroutines-test:1.8.1")
    // Real org.json on the unit-test classpath. The mockable android.jar stubs
    // every org.json method to throw, so without this the envelope-parsing
    // tests would exercise nothing.
    testImplementation("org.json:json:20231013")
}

afterEvaluate {
    publishing {
        publications {
            create<MavenPublication>("release") {
                from(components["release"])
                groupId = "com.sendoracloud"
                artifactId = "sdk-android"
                // Keep in lockstep with internal/SdkVersion.kt SDK_VERSION (ADR-023 §7).
                version = "4.33.0"
                pom {
                    name.set("Sendora Cloud Android SDK")
                    description.set("Deep linking, attribution, and event tracking for Android.")
                    url.set("https://sendoracloud.com/sdks")
                    licenses {
                        license {
                            name.set("Apache-2.0")
                            url.set("https://www.apache.org/licenses/LICENSE-2.0")
                        }
                    }
                    developers {
                        developer {
                            id.set("sendora")
                            name.set("Sendora")
                            email.set("hello@sendoracloud.com")
                        }
                    }
                    scm {
                        url.set("https://github.com/sendoracloud/sdk-android")
                    }
                }
            }
        }
    }
}
