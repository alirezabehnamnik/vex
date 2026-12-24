import java.util.Properties
import javax.inject.Inject
import org.gradle.process.ExecOperations
import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

val tauriProperties = Properties().apply {
    val propFile = file("tauri.properties")
    if (propFile.exists()) {
        propFile.inputStream().use { load(it) }
    }
}

val engines = file("engines")

android {
    compileSdk = 36
    ndkVersion = "28.0.13004108"
    namespace = "ir.reyden.vex"
    defaultConfig {
        applicationId = "ir.reyden.vex"
        minSdk = 29
        targetSdk = 36
        versionCode = tauriProperties.getProperty("tauri.android.versionCode", "1").toInt()
        versionName = tauriProperties.getProperty("tauri.android.versionName", "1.0")
        ndk {
            abiFilters += "arm64-v8a"
        }
    }
    // The names Tauri's command line asks for.
    flavorDimensions += "abi"
    productFlavors {
        create("universal") { dimension = "abi" }
        create("arm64") { dimension = "abi" }
    }
    sourceSets {
        getByName("main") {
            assets.directories.add("$engines/assets")
            jniLibs.directories.add("$engines/jniLibs")
        }
    }
    packaging {
        jniLibs {
            // Android runs a program only from the folder it unpacks libraries to,
            // and Xray is a program.
            useLegacyPackaging = true
            keepDebugSymbols += listOf("**/libxray.so", "**/libbox.so")
        }
    }
    buildTypes {
        getByName("debug") {
            manifestPlaceholders["usesCleartextTraffic"] = "true"
        }
        getByName("release") {
            manifestPlaceholders["usesCleartextTraffic"] = "false"
            isMinifyEnabled = false
            // Until there is a release key.
            signingConfig = signingConfigs.getByName("debug")
        }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    buildFeatures {
        buildConfig = true
    }
}

kotlin {
    compilerOptions {
        jvmTarget = JvmTarget.JVM_17
    }
}

abstract class RustBuild : DefaultTask() {
    @get:Inject
    abstract val exec: ExecOperations

    @get:Internal
    abstract val root: DirectoryProperty

    @get:Input
    abstract val release: Property<Boolean>

    @TaskAction
    fun build() {
        val npm = if (System.getProperty("os.name").startsWith("Windows")) "npm.cmd" else "npm"
        val script = listOf("run", "--", "tauri", "android", "android-studio-script", "--target", "aarch64")
        exec.exec {
            workingDir(root)
            commandLine(listOf(npm) + script + if (release.get()) listOf("--release") else emptyList())
        }
    }
}

for (type in listOf("Debug", "Release")) {
    val rust = tasks.register<RustBuild>("rustBuild$type") {
        root = layout.projectDirectory.dir("../../../..")
        release = type == "Release"
    }
    tasks.configureEach {
        if (name == "mergeUniversal${type}JniLibFolders" || name == "mergeArm64${type}JniLibFolders") {
            dependsOn(rust)
        }
    }
}

dependencies {
    implementation(files("engines/libbox.aar"))
    implementation("androidx.webkit:webkit:1.14.0")
    implementation("androidx.appcompat:appcompat:1.7.1")
    implementation("androidx.activity:activity-ktx:1.10.1")
    implementation("com.google.android.material:material:1.12.0")
    implementation("androidx.lifecycle:lifecycle-process:2.10.0")
}

apply(from = file("tauri.build.gradle.kts"))
