buildscript {
    repositories {
        // A mirror of Google's Maven. Artifacts from it are checked against gradle/verification-metadata.xml.
        maven("https://maven.aliyun.com/repository/google")
        mavenCentral()
    }
    dependencies {
        classpath("com.android.tools.build:gradle:9.1.1")
        classpath("org.jetbrains.kotlin:kotlin-gradle-plugin:2.2.10")
    }
}

val output: String? = System.getenv("VEX_ANDROID_BUILD")

allprojects {
    repositories {
        maven("https://maven.aliyun.com/repository/google")
        mavenCentral()
    }
    // One of the projects is a folder inside cargo's registry.
    if (output != null) {
        layout.buildDirectory = file("$output/${project.name}")
    }
}

tasks.register<Delete>("clean") {
    delete(layout.buildDirectory)
}
