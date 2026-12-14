plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "com.caplagroup.interconnect"
    compileSdk = 35

    defaultConfig {
        applicationId = "com.caplagroup.interconnect"
        minSdk = 26
        targetSdk = 35
        versionCode = 1
        versionName = "0.0.0-phase0"
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro",
            )
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions {
        jvmTarget = "17"
    }
}

dependencies {
    implementation("androidx.core:core-ktx:1.13.1")
    implementation("androidx.appcompat:appcompat:1.7.0")
    implementation("com.google.android.material:material:1.12.0")
    implementation("androidx.activity:activity-ktx:1.9.2")

    // Local trust + secret storage (Phase 1/3).
    implementation("androidx.security:security-crypto:1.1.0-alpha06")

    // mTLS client + streaming uploads (Phase 3).
    implementation("com.squareup.okhttp3:okhttp:4.12.0")

    // Transfer-scoped background work for large uploads (Phase 3).
    implementation("androidx.work:work-runtime-ktx:2.9.1")

    // Phase 3: shared PAKE/crypto core built from the Go module via gomobile.
    // implementation(files("../../mobile/interconnect.aar"))
}
