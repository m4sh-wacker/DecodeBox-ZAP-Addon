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
    kotlinGradle {
        ktlint()
    }
}

dependencies {
    testImplementation("org.junit.jupiter:junit-jupiter:5.11.4")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
    // Match the JavaScript engine shipped by the minimum supported GraalJS add-on (0.9.0).
    testRuntimeOnly("org.graalvm.js:js:22.3.3")
    testRuntimeOnly("org.graalvm.js:js-scriptengine:22.3.3")
}

tasks.withType<Test>().configureEach {
    useJUnitPlatform()
    val addOn = tasks.named<Zip>("jarZapAddOn").flatMap { it.archiveFile }
    inputs.file(addOn)
    systemProperty("decodebox.test.addOn", addOn.get().asFile.absolutePath)
}
