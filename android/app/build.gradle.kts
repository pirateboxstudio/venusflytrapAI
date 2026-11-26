plugins {
    id("com.android.application")
}

android {
    namespace = "org.devicewatch.agent"
    compileSdk = 34

    defaultConfig {
        applicationId = "org.devicewatch.agent"
        minSdk = 26
        targetSdk = 34
        versionCode = 1
        versionName = "0.1.0"
    }

    buildTypes {
        release {
            isMinifyEnabled = false
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_11
        targetCompatibility = JavaVersion.VERSION_11
    }
}
