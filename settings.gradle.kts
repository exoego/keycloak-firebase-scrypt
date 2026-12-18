rootProject.name = "keycloak-firebase-scrypt"

// The CodSpeed fork of JMH reports the benchmark results to CodSpeed. It is a Git submodule, so a clone without
// submodules builds as before, and the jmh task then uses the upstream JMH.
if (file("third-party/codspeed-jvm/jmh-fork/settings.gradle.kts").exists()) {
    includeBuild("third-party/codspeed-jvm/jmh-fork") {
        dependencySubstitution {
            substitute(module("org.openjdk.jmh:jmh-core")).using(project(":jmh-core"))
            substitute(module("org.openjdk.jmh:jmh-generator-annprocess")).using(project(":jmh-generator-annprocess"))
            substitute(module("org.openjdk.jmh:jmh-generator-bytecode")).using(project(":jmh-generator-bytecode"))
            substitute(module("org.openjdk.jmh:jmh-generator-reflection")).using(project(":jmh-generator-reflection"))
            substitute(module("org.openjdk.jmh:jmh-generator-asm")).using(project(":jmh-generator-asm"))
        }
    }
}
