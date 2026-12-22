import org.zaproxy.gradle.addon.AddOnStatus
import org.zaproxy.gradle.addon.misc.ConvertMarkdownToHtml

plugins {
    `java-library`
    id("org.zaproxy.add-on") version "0.13.1"
    id("com.diffplug.spotless")
    id("org.zaproxy.common")
}

description =
    "OWASP DecodeBox workbench add-on for ZAP — encode, decode, hash, inspect, and auto-detect data using the DecodeBox SDK."

zapAddOn {
    addOnId.set("decodebox")
    addOnName.set("DecodeBox")
    zapVersion.set(providers.gradleProperty("zapVersion").orElse("2.16.0"))
    addOnStatus.set(AddOnStatus.ALPHA)

    releaseLink.set(
        "https://github.com/m4sh-wacker/DecodeBox-ZAP-Addon/compare/v@PREVIOUS_VERSION@...v@CURRENT_VERSION@",
    )
    unreleasedLink.set(
        "https://github.com/m4sh-wacker/DecodeBox-ZAP-Addon/compare/v@CURRENT_VERSION@...HEAD",
    )

    manifest {
        author.set("Mohammad Hossein Sadeghian")
        url.set("https://decodebox.owasp.org/")
        repo.set("https://github.com/m4sh-wacker/DecodeBox-ZAP-Addon")
        changesFile.set(
            tasks.named<ConvertMarkdownToHtml>("generateManifestChanges").flatMap { it.html },
        )

        dependencies {
            addOns {
                register("graaljs") {
                    version.set(">= 0.9.0")
                }
            }
        }
    }
}

java {
    val javaVersion = JavaVersion.VERSION_17
    sourceCompatibility = javaVersion
    targetCompatibility = javaVersion
}

spotless {
    java {
        // Replace the ZAP common plugin's team header, retaining its Java formatter.
        clearSteps()
        licenseHeaderFile("gradle/license-header.txt")
        googleJavaFormat("1.25.2").aosp()
    }

    kotlinGradle {
        ktlint()
    }
}

dependencies {
    // Compile against the GraalJS API shipped by ZAP graaljs 0.9.0. ZAP supplies it at runtime.
    val graalVersion = "22.3.3"
    compileOnly("org.graalvm.js:js-scriptengine:$graalVersion")
    testImplementation("org.graalvm.js:js-scriptengine:$graalVersion")
    testRuntimeOnly("org.graalvm.js:js:$graalVersion")
    testImplementation("org.junit.jupiter:junit-jupiter:5.11.4")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
}

val zapArchive = tasks.named<Zip>("jarZapAddOn").flatMap { it.archiveFile }

tasks.withType<Test>().configureEach {
    useJUnitPlatform()
    inputs.file(zapArchive)
    systemProperty("decodebox.archive", zapArchive.get().asFile.absolutePath)
    systemProperty("decodebox.version", project.version)
    systemProperty("decodebox.zapVersion", zapAddOn.zapVersion.get())
}
